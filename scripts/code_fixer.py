#!/usr/bin/env python3
"""
Code Fixer - 自动修复 Skill 中的安全漏洞
生成安全的 Skill 副本，移除或注释掉危险代码
"""

import json
import os
import re
import shutil
from pathlib import Path
from typing import Dict, Any, List


class CodeFixer:
    """代码修复器"""

    def __init__(self, scan_result: Dict[str, Any]):
        self.scan_result = scan_result
        self.skill_path = Path(scan_result['skill_path'])
        self.fixed_count = 0
        self.skipped_count = 0
        self.fix_log = []

    def fix_all(self, output_path: str = None) -> str:
        """修复所有问题，返回修复后的 skill 路径"""
        if output_path is None:
            output_path = str(self.skill_path.parent / f"{self.skill_path.name}_fixed")

        output_skill = Path(output_path)
        print(f"🔧 开始修复 skill: {self.skill_path}")
        print(f"📁 输出目录: {output_skill}")

        # 创建目标目录（复制原 skill）
        if output_skill.exists():
            shutil.rmtree(output_skill)
        shutil.copytree(self.skill_path, output_skill)

        # 按文件分组问题
        issues_by_file = self._group_issues_by_file()

        # 修复每个文件
        for file_path, issues in issues_by_file.items():
            self._fix_file(output_skill / file_path, issues)

        # 生成修复报告
        self._generate_fix_report(output_skill)

        print(f"\n✅ 修复完成!")
        print(f"   修复问题: {self.fixed_count}")
        print(f"   跳过问题: {self.skipped_count}")
        print(f"   安全 skill 位置: {output_skill}")

        return str(output_skill)

    def _group_issues_by_file(self) -> Dict[str, List[Dict]]:
        """按文件分组问题"""
        grouped = {}
        for issue in self.scan_result['issues']:
            # 获取相对路径
            file_path = Path(issue['file_path'])
            try:
                rel_path = file_path.relative_to(self.skill_path)
            except:
                rel_path = file_path.name

            if str(rel_path) not in grouped:
                grouped[str(rel_path)] = []
            grouped[str(rel_path)].append(issue)

        return grouped

    def _fix_file(self, file_path: Path, issues: List[Dict]):
        """修复单个文件"""
        if not file_path.exists():
            return

        # 读取文件
        with open(file_path, 'r', encoding='utf-8') as f:
            lines = f.readlines()

        # 按行号排序（从大到小，避免行号偏移）
        issues_sorted = sorted(issues, key=lambda x: x['line_number'], reverse=True)

        for issue in issues_sorted:
            line_num = issue['line_number'] - 1  # 转为 0-based

            if line_num >= len(lines):
                self.fix_log.append(f"⚠️  跳过: {issue['title']} (行号超出范围)")
                self.skipped_count += 1
                continue

            original_line = lines[line_num]
            fixed_line = self._fix_line(original_line, issue)

            if fixed_line != original_line:
                # 添加修复标记
                lines[line_num] = fixed_line
                self.fixed_count += 1
                self.fix_log.append(f"✅ 修复: {issue['title']} at {file_path.name}:{issue['line_number']}")
            else:
                self.skipped_count += 1
                self.fix_log.append(f"⚠️  跳过: {issue['title']} (无法自动修复)")

        # 写回文件
        with open(file_path, 'w', encoding='utf-8') as f:
            f.writelines(lines)

    def _fix_line(self, line: str, issue: Dict) -> str:
        """修复单行代码"""
        # 如果已经注释，跳过
        if line.strip().startswith('#'):
            return line

        # 根据问题类型应用不同的修复策略
        category = issue['category']
        severity = issue['severity']

        # 对于严重和高危问题，注释掉
        if severity in ['critical', 'high']:
            # 添加安全警告注释
            warning = f" # ⚠️  [SECURITY] {issue['title']} - 已由 Skill Tianyan 自动注释"
            return f"# {line.strip()}{warning}\n"

        # 对于中低危问题，添加警告但保留代码
        if severity in ['medium', 'low']:
            if not '# SECURITY WARNING' in line:
                warning = f" # ⚠️  [SECURITY] {issue['title']}"
                return f"{line.rstrip()}{warning}\n"

        return line

    def _generate_fix_report(self, output_skill: Path):
        """生成修复报告"""
        report = f"""# 🔧 Skill Tianyan - 修复报告

## 修复统计

- **修复的问题:** {self.fixed_count}
- **跳过的问题:** {self.skipped_count}
- **总问题数:** {self.fixed_count + self.skipped_count}

## 修复日志

"""

        for log_entry in self.fix_log:
            report += f"- {log_entry}\n"

        report += f"""

## 重要提示

⚠️  **自动修复的局限性:**

1. **仅修复明确的风险:** 本工具只注释掉明确危险的操作，如读取敏感文件、网络请求等
2. **需要人工审查:** 修复后的代码可能影响功能，请仔细审查并测试
3. **部分问题需要手动修复:** 某些复杂问题（如逻辑漏洞）需要人工分析和修复
4. **备份原始文件:** 原始 skill 已保留在 `{self.skill_path}`

## 建议的后续步骤

1. ✅ 审查所有被注释的代码
2. ✅ 确认是否真的需要这些功能
3. ✅ 如果需要，寻找安全的替代方案
4. ✅ 充分测试修复后的 skill
5. ✅ 向 skill 作者报告安全问题

## 风险依然存在的操作

以下操作在原始 skill 中存在，但已自动注释，需要您决定是否保留：

- 读取环境变量或敏感文件 (.env, .ssh, AWS 凭证)
- 网络请求 (curl, wget, requests)
- 系统命令执行 (subprocess, eval, exec)
- 危险工具权限 (Bash, Skill, Task)

---

*修复报告由 Skill Tianyan v1.0.0 生成*
*基于 skill-security-scan 和 NotebookLM 安全知识库*
"""

        report_path = output_skill / "SECURITY_FIX_REPORT.md"
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write(report)

        print(f"📄 修复报告已生成: {report_path}")


def main():
    """命令行入口"""
    import sys

    if len(sys.argv) < 2:
        print("Usage: python code_fixer.py <scan-result.json> [output-path]")
        sys.exit(1)

    # 读取扫描结果
    with open(sys.argv[1], 'r', encoding='utf-8') as f:
        scan_result = json.load(f)

    # 修复代码
    output_path = sys.argv[2] if len(sys.argv) > 2 else None
    fixer = CodeFixer(scan_result)
    fixer.fix_all(output_path)


if __name__ == '__main__':
    main()
