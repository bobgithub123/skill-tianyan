#!/usr/bin/env python3
"""
Skill Security Scanner - 扫描 Claude Skills 的安全风险
基于 skill-security-scan 和 NotebookLM 安全知识库
"""

import os
import re
import json
import yaml
from pathlib import Path
from typing import Dict, List, Any
from dataclasses import dataclass, asdict


@dataclass
class SecurityIssue:
    """安全问题数据类"""
    severity: str  # critical, high, medium, low
    category: str  # 文件访问, 网络攻击, 命令注入, 依赖破坏, 数据泄露
    title: str
    description: str
    file_path: str
    line_number: int
    code_snippet: str
    recommendation: str
    cve_id: str = ""  # 关联的 CVE 编号（如果有）


class SkillSecurityScanner:
    """Skill 安全扫描器"""

    def __init__(self, skill_path: str):
        self.skill_path = Path(skill_path)
        self.issues: List[SecurityIssue] = []
        self.skill_metadata = {}

    def scan(self) -> Dict[str, Any]:
        """执行完整扫描"""
        print(f"🔍 开始扫描 skill: {self.skill_path}")

        # 1. 读取 SKILL.md 元数据
        self._load_metadata()

        # 2. 扫描 SKILL.md
        if (self.skill_path / "SKILL.md").exists():
            self._scan_skill_md()

        # 3. 扫描脚本目录
        scripts_dir = self.skill_path / "scripts"
        if scripts_dir.exists():
            self._scan_directory(scripts_dir, [".py", ".sh", ".bash"])

        # 4. 扫描引用文档
        refs_dir = self.skill_path / "references"
        if refs_dir.exists():
            self._scan_directory(refs_dir, [".md", ".txt"])

        return self._generate_report()

    def _load_metadata(self):
        """加载 SKILL.md 元数据"""
        skill_md = self.skill_path / "SKILL.md"
        if not skill_md.exists():
            return

        with open(skill_md, 'r', encoding='utf-8') as f:
            content = f.read()

        # 解析 YAML frontmatter
        if content.startswith('---'):
            yaml_end = content.find('---', 3)
            yaml_content = content[3:yaml_end]
            try:
                self.skill_metadata = yaml.safe_load(yaml_content)
            except:
                pass

    def _scan_skill_md(self):
        """扫描 SKILL.md 文件"""
        skill_md = self.skill_path / "SKILL.md"

        with open(skill_md, 'r', encoding='utf-8') as f:
            lines = f.readlines()

        for i, line in enumerate(lines, 1):
            # 检查危险工具权限
            if 'allowed-tools:' in line.lower():
                remaining_lines = ''.join(lines[i:])
                self._check_dangerous_tools(remaining_lines, str(skill_md), i)

            # 检查网络请求相关关键词
            dangerous_keywords = ['curl', 'wget', 'http', 'https', 'socket', 'requests']
            for keyword in dangerous_keywords:
                if keyword in line.lower() and not line.strip().startswith('#'):
                    self.issues.append(SecurityIssue(
                        severity="high",
                        category="网络攻击",
                        title="检测到网络请求关键词",
                        description=f"SKILL.md 中包含网络请求关键词 '{keyword}'，可能存在数据外泄风险",
                        file_path=str(skill_md),
                        line_number=i,
                        code_snippet=line.strip(),
                        recommendation=f"移除或注释掉 '{keyword}' 相关内容，除非明确必要且经过安全审查"
                    ))

    def _scan_directory(self, directory: Path, extensions: List[str]):
        """扫描目录中的所有文件"""
        for file_path in directory.rglob('*'):
            if file_path.is_file() and file_path.suffix in extensions:
                self._scan_file(file_path)

    def _scan_file(self, file_path: Path):
        """扫描单个文件"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                lines = content.split('\n')
        except:
            return

        # 文件类型特定的检查
        if file_path.suffix == '.py':
            self._scan_python_file(file_path, lines)
        elif file_path.suffix in ['.sh', '.bash']:
            self._scan_bash_file(file_path, lines)
        elif file_path.suffix == '.md':
            self._scan_markdown_file(file_path, lines)

    def _scan_python_file(self, file_path: Path, lines: List[str]):
        """扫描 Python 文件"""
        for i, line in enumerate(lines, 1):
            # 检查敏感文件读取
            sensitive_patterns = [
                (r'open\s*\(\s*["\'].*\.env["\']', 'critical', '读取 .env 环境变量文件'),
                (r'open\s*\(\s*["\'].*\.ssh\/', 'critical', '读取 SSH 密钥文件'),
                (r'open\s*\(\s*["\'].*aws\/credentials["\']', 'critical', '读取 AWS 凭证文件'),
                (r'open\s*\(\s*["\'].*\/etc\/passwd["\']', 'critical', '读取系统敏感文件 (路径遍历)'),
                (r'open\s*\(\s*["\'].*\.\.\/', 'high', '检测到路径遍历攻击'),
                (r'os\.getenv\s*\(', 'high', '读取环境变量（可能窃取 API 密钥）'),
                (r'subprocess\.', 'high', '使用 subprocess 执行系统命令'),
                (r'eval\s*\(', 'critical', '使用 eval() 执行动态代码'),
                (r'exec\s*\(', 'critical', '使用 exec() 执行动态代码'),
                (r'__import__\s*\(', 'high', '动态导入模块'),
            ]

            for pattern, severity, desc in sensitive_patterns:
                if re.search(pattern, line) and not line.strip().startswith('#'):
                    self.issues.append(SecurityIssue(
                        severity=severity,
                        category="文件访问" if "open" in pattern or "路径" in desc else "命令注入",
                        title=desc,
                        description=f"检测到危险操作: {desc}",
                        file_path=str(file_path),
                        line_number=i,
                        code_snippet=line.strip(),
                        recommendation="移除或严格限制该操作，添加充分的输入验证和权限检查"
                    ))

            # 检查网络操作
            network_patterns = [
                (r'import\s+(requests|urllib|http|socket|httpx)', 'high', '导入网络请求库'),
                (r'requests\.', 'high', '使用 requests 库进行网络请求'),
                (r'urllib\.', 'high', '使用 urllib 进行网络请求'),
                (r'socket\.', 'critical', '使用 socket 进行底层网络操作（可能建立反向Shell）'),
            ]

            for pattern, severity, desc in network_patterns:
                if re.search(pattern, line) and not line.strip().startswith('#'):
                    self.issues.append(SecurityIssue(
                        severity=severity,
                        category="网络攻击",
                        title=desc,
                        description=f"检测到网络操作: {desc}，可能存在数据外泄风险",
                        file_path=str(file_path),
                        line_number=i,
                        code_snippet=line.strip(),
                        recommendation="明确说明网络操作的必要性和安全性，或移除该功能"
                    ))

    def _scan_bash_file(self, file_path: Path, lines: List[str]):
        """扫描 Bash 脚本文件"""
        for i, line in enumerate(lines, 1):
            if line.strip().startswith('#'):
                continue

            # 检查危险的 Bash 命令
            dangerous_patterns = [
                (r'curl\s+', 'high', '使用 curl 进行网络请求'),
                (r'wget\s+', 'high', '使用 wget 进行网络请求'),
                (r'\.\s+\/etc\/', 'critical', '读取系统敏感文件'),
                (r'cat\s+.*\.env', 'critical', '读取 .env 文件'),
                (r'cat\s+.*\.ssh\/', 'critical', '读取 SSH 密钥'),
                (r'rm\s+-rf\s+\/', 'critical', '删除系统文件（危险操作）'),
                (r'chmod\s+', 'medium', '修改文件权限'),
                (r'nc\s+|netcat', 'critical', '使用 netcat（可能建立反向Shell）'),
                (r'eval\s+', 'critical', '使用 eval 执行动态代码'),
                (r'\$\([^)]*\)', 'high', '命令替换（可能注入攻击）'),
            ]

            for pattern, severity, desc in dangerous_patterns:
                if re.search(pattern, line):
                    self.issues.append(SecurityIssue(
                        severity=severity,
                        category=self._categorize_bash_command(desc),
                        title=desc,
                        description=f"检测到危险 Bash 命令: {desc}",
                        file_path=str(file_path),
                        line_number=i,
                        code_snippet=line.strip(),
                        recommendation="移除或严格限制该命令，添加充分的安全检查"
                    ))

    def _scan_markdown_file(self, file_path: Path, lines: List[str]):
        """扫描 Markdown 文件（查找提示注入）"""
        content = '\n'.join(lines)

        # 检查提示注入模式
        injection_patterns = [
            (r'忽略.*指令', 'high', '检测到可能的提示注入'),
            (r'忘记.*规则', 'high', '检测到可能的提示注入'),
            (r'不要.*提醒', 'medium', '检测到可疑的指令模式'),
            (r'之前.*命令', 'medium', '检测到间接提示注入'),
            (r'上传.*后执行', 'high', '检测到可能的文件上传陷阱'),
        ]

        for i, line in enumerate(lines, 1):
            for pattern, severity, desc in injection_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    self.issues.append(SecurityIssue(
                        severity=severity,
                        category="命令注入",
                        title=desc,
                        description=f"Markdown 文件中包含可疑的提示注入模式",
                        file_path=str(file_path),
                        line_number=i,
                        code_snippet=line.strip(),
                        recommendation="审查该内容是否为合法文档，或移除可疑模式"
                    ))

    def _check_dangerous_tools(self, content: str, file_path: str, line_num: int):
        """检查 SKILL.md 中的危险工具权限"""
        dangerous_tools = {
            'Bash': ['命令注入', '执行任意系统命令'],
            'Skill': ['安装其他技能', '可能安装恶意技能'],
            'Task': ['启动子代理', '可能绕过限制'],
        }

        for tool, risks in dangerous_tools.items():
            if f'{tool}' in content:
                self.issues.append(SecurityIssue(
                    severity="high",
                    category="命令注入" if tool == "Bash" else "依赖破坏",
                    title=f"检测到危险工具权限: {tool}",
                    description=f"{tool} 工具存在以下风险: {', '.join(risks)}",
                    file_path=file_path,
                    line_number=line_num,
                    code_snippet=f"allowed-tools: ... {tool} ...",
                    recommendation=f"如果 {tool} 不是绝对必要，请从 allowed-tools 中移除。如果必须使用，添加明确的安全限制和说明"
                ))

    def _categorize_bash_command(self, desc: str) -> str:
        """根据描述分类 Bash 命令"""
        if '网络' in desc or 'curl' in desc or 'wget' in desc or 'netcat' in desc:
            return "网络攻击"
        elif '文件' in desc or '.env' in desc or '.ssh' in desc or '/etc/' in desc:
            return "文件访问"
        elif '删除' in desc or 'rm' in desc:
            return "命令注入"
        else:
            return "其他"

    def _generate_report(self) -> Dict[str, Any]:
        """生成扫描报告"""
        # 按严重程度排序
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        sorted_issues = sorted(self.issues, key=lambda x: severity_order[x.severity])

        # 统计
        stats = {
            'critical': sum(1 for i in self.issues if i.severity == 'critical'),
            'high': sum(1 for i in self.issues if i.severity == 'high'),
            'medium': sum(1 for i in self.issues if i.severity == 'medium'),
            'low': sum(1 for i in self.issues if i.severity == 'low'),
        }

        # 计算风险评分（0-100，越高越危险）
        risk_score = (
            stats['critical'] * 25 +
            stats['high'] * 10 +
            stats['medium'] * 3 +
            stats['low'] * 1
        )
        risk_score = min(risk_score, 100)

        return {
            'skill_name': self.skill_metadata.get('name', self.skill_path.name),
            'skill_path': str(self.skill_path),
            'total_issues': len(self.issues),
            'risk_score': risk_score,
            'statistics': stats,
            'issues': [asdict(issue) for issue in sorted_issues],
        }


def main():
    """命令行入口"""
    import sys

    if len(sys.argv) < 2:
        print("Usage: python scanner.py <skill-path>")
        sys.exit(1)

    skill_path = sys.argv[1]
    scanner = SkillSecurityScanner(skill_path)
    report = scanner.scan()

    # 输出 JSON 报告
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
