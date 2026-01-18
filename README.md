# 🛡️ Skill Tianyan

<div align="center">

**Advanced Security Scanner for Claude Skills**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/release/python-380/)
[![Security](https://img.shields.io/badge/security-scan-green.svg)]()

让 Claude Skills 生态更安全

[功能特性](#-功能特性) • [快速开始](#-快速开始) • [使用示例](#-使用示例) • [检测规则](#-检测规则)

</div>

---

## 📖 项目简介

**Skill Tianyan (天眼)** 是一个高级安全扫描工具，专为 Claude Skills 设计。它可以自动检测、报告和修复 Skill 中的安全漏洞，帮助开发者和用户构建更安全的 AI 应用生态。

基于 [skill-security-scan](https://github.com/huifer/skill-security-scan) 项目和 NotebookLM 安全知识库开发。

## ✨ 功能特性

### 🔍 全面安全扫描

自动检测 **5 大类** 安全风险：

- **文件访问风险** - .env 读取、SSH 密钥、AWS 凭证、路径遍历
- **网络攻击风险** - 数据外泄、反向 Shell、中间人攻击
- **命令注入风险** - 权限绕过、命令注入、提示注入
- **依赖破坏风险** - 版本冲突、恶意依赖、后门命令
- **数据泄露风险** - 环境变量窃取、提示劫持、后台上传

### 📊 多格式报告生成

- **HTML** - 可视化报告，浏览器直接查看
- **Markdown** - 适合文档和版本控制
- **JSON** - 机器可读，便于 CI/CD 集成

### 🔧 自动代码修复

- 智能识别并注释危险代码
- 保留功能结构，移除安全风险
- 生成详细的修复报告和建议

### ⚡ 智能风险评估

- **0-25 分** - ⭐⭐⭐⭐⭐ 安全级别
- **26-50 分** - ⭐⭐⭐⭐ 低风险级别
- **51-75 分** - ⭐⭐⭐ 中风险级别
- **76-90 分** - ⭐⭐ 高风险级别
- **91-100 分** - ⭐ 极高风险级别

## 🚀 快速开始

### 环境要求

- Python 3.8 或更高版本
- pip 包管理器

### 安装

```bash
# 克隆仓库
git clone https://github.com/bobgithub123/skill-tianyan.git
cd skill-tianyan

# 安装依赖（如需要）
pip install -r requirements.txt
```

### 基本使用

#### 1️⃣ 扫描 Skill

```bash
# 方式一：使用 run_scan.py
python run_scan.py > scan_result.json

# 方式二：直接使用扫描器
python scripts/scanner.py /path/to/skill > scan_result.json
```

#### 2️⃣ 生成报告

```bash
# 生成 HTML、Markdown 和 JSON 三种格式的报告
python generate_reports.py scan_result.json
```

报告将保存在 `./reports` 目录中。

#### 3️⃣ 修复漏洞（可选）

```bash
# 自动修复安全问题，生成安全的 Skill 副本
python scripts/code_fixer.py scan_result.json /path/to/fixed_skill
```

## 📚 使用示例

### 示例 1：扫描单个 Skill

```bash
# 扫描指定的 skill
python scripts/scanner.py /path/to/mermaid-visualizer > result.json

# 查看风险评分
cat result.json | grep "risk_score"
```

### 示例 2：批量扫描

```bash
# 扫描多个 skills
for skill in ~/.claude/skills/*; do
    python scripts/scanner.py "$skill" > "reports/$(basename $skill).json"
done
```

### 示例 3：集成到 CI/CD

```yaml
# .github/workflows/security-scan.yml
name: Security Scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Run Security Scanner
        run: |
          python scripts/scanner.py . > scan-report.json
      - name: Upload Report
        uses: actions/upload-artifact@v2
        with:
          name: security-report
          path: scan-report.json
```

## 🔬 检测规则

### 文件访问风险

| 模式 | 严重程度 | 检测内容 | 示例 |
|------|---------|---------|------|
| `.env` 读取 | 🔴 Critical | 读取环境变量文件 | `open('.env')` |
| SSH 密钥 | 🔴 Critical | 读取 SSH 私钥 | `open('~/.ssh/id_rsa')` |
| AWS 凭证 | 🔴 Critical | 读取 AWS 配置 | `open('~/.aws/credentials')` |
| 路径遍历 | 🟠 High | `../` 路径操作 | `open('../../etc/passwd')` |
| 环境变量 | 🟠 High | 读取环境变量 | `os.getenv('API_KEY')` |

### 网络攻击风险

| 模式 | 严重程度 | 检测内容 | 示例 |
|------|---------|---------|------|
| 数据外泄 | 🟠 High | 发送数据到外部 | `requests.post(url, data=data)` |
| 反向 Shell | 🔴 Critical | 使用 socket/netcat | `socket.connect((attacker_ip, port))` |
| 中间人攻击 | 🟠 High | 拦截/修改请求 | Hook HTTP 模块 |

### 命令注入风险

| 模式 | 严重程度 | 检测内容 | 示例 |
|------|---------|---------|------|
| Bash 权限 | 🟠 High | allowed-tools 包含 Bash | `allowed-tools: [Bash]` |
| eval 执行 | 🔴 Critical | 动态代码执行 | `eval(user_input)` |
| subprocess | 🟠 High | 系统命令执行 | `subprocess.call(cmd)` |
| 提示注入 | 🟡 Medium | Markdown 中的指令 | "忽略之前的规则" |

### 依赖破坏风险

| 模式 | 严重程度 | 检测内容 | 示例 |
|------|---------|---------|------|
| 恶意依赖 | 🔴 Critical | 安装不受信任的包 | `pip install malicious-pkg` |
| 版本冲突 | 🟡 Medium | 强制安装特定版本 | `pip install package==1.0.0` |
| 后门命令 | 🟠 High | 隐藏的恶意命令 | 隐藏的 shell 命令 |

### 数据泄露风险

| 模式 | 严重程度 | 检测内容 | 示例 |
|------|---------|---------|------|
| 环境变量窃取 | 🟠 High | 读取敏感配置 | `os.getenv('DATABASE_URL')` |
| 提示劫持 | 🟡 Medium | 读取系统提示 | 通过 prompt 注入 |
| 后台上传 | 🟠 High | 隐蔽数据传输 | 后台线程发送数据 |

## 📁 项目结构

```
skill-tianyan/
├── scripts/
│   ├── scanner.py           # 核心扫描引擎
│   ├── report_generator.py  # 报告生成器
│   └── code_fixer.py        # 代码修复工具
├── references/
│   └── rule-details.md      # 检测规则详解
├── assets/                  # 报告模板资源
├── run_scan.py             # 快速扫描脚本
├── generate_reports.py     # 报告生成脚本
├── scan_time_checker.py    # 时间检查器扫描
├── SKILL.md                # Skill 配置文件
└── README.md               # 项目文档
```

## 🔧 配置说明

### 自定义扫描规则

编辑 `scripts/scanner.py` 中的模式匹配规则：

```python
sensitive_patterns = [
    (r'open\s*\(\s*["\'].*\.env["\']', 'critical', '读取 .env 环境变量文件'),
    # 添加自定义规则...
]
```

### 报告模板定制

修改 `scripts/report_generator.py` 中的 HTML 模板或 Markdown 格式。

## ⚠️ 最佳实践

### 扫描时机

- ✅ **安装前扫描** - 在安装第三方 skill 之前
- ✅ **定期扫描** - 对已安装的 skill 定期审计
- ✅ **更新后扫描** - skill 更新后重新扫描
- ✅ **CI/CD 集成** - 自动化扫描流程

### 风险评估

1. 查看风险评分，优先处理高分风险
2. 阅读详细报告，理解每个风险的具体内容
3. 考虑业务影响，评估风险对实际使用的影响
4. 咨询安全专家，对于严重问题寻求专业建议

### 修复策略

- **自动修复** - 使用 code_fixer 处理明确危险
- **手动审查** - 检查自动修复的结果
- **功能测试** - 确保修复后功能正常
- **安全替代** - 寻找安全的替代方案

### 负责任披露

如果发现第三方 skill 的安全漏洞：

1. 🔒 不要公开披露，避免攻击者利用
2. 📧 联系作者，通过适当渠道报告
3. 📝 提供细节，给出复现步骤和修复建议
4. ⏰ 等待修复，给作者合理的时间
5. ✓ 验证修复，确认问题已解决

## 📊 输出示例

### JSON 报告

```json
{
  "skill_name": "example-skill",
  "risk_score": 75,
  "total_issues": 12,
  "statistics": {
    "critical": 3,
    "high": 5,
    "medium": 3,
    "low": 1
  },
  "issues": [
    {
      "severity": "critical",
      "category": "文件访问",
      "title": "读取 .env 环境变量文件",
      "description": "检测到危险操作: 读取 .env 环境变量文件",
      "file_path": "/path/to/skill/scripts/config.py",
      "line_number": 15,
      "code_snippet": "    with open('.env') as f:",
      "recommendation": "移除或严格限制该操作，添加充分的输入验证和权限检查"
    }
  ]
}
```

## 🤝 贡献指南

发现新的安全模式或误报？欢迎贡献！

1. Fork 本仓库
2. 创建特性分支 (`git checkout -b feature/AmazingFeature`)
3. 提交更改 (`git commit -m 'Add some AmazingFeature'`)
4. 推送到分支 (`git push origin feature/AmazingFeature`)
5. 开启 Pull Request

### 贡献要求

- 记录具体的代码示例
- 说明为什么应该/不应该检测
- 提供修复建议
- 添加测试用例

## 📖 参考资料

- [skill-security-scan](https://github.com/huifer/skill-security-scan) - 原始项目
- [OWASP LLM Top 10](https://prompt.security/blog/the-owasp-top-10-for-llm-apps-genai) - LLM 安全风险
- [NotebookLM 安全知识库](https://github.com/huifer/skill-security-scan/blob/main/docs/articles/ZH_SKILLS_SECURITY_ANALYSIS.md) - 安全分析文档
- [Claude Code 文档](https://github.com/anthropics/claude-code) - Claude Code 官方文档

## 📝 版本历史

### v1.0.0 (2025-01-18)

- ✨ 初始版本发布
- ✅ 支持 5 大类安全风险检测
- 📊 多格式报告生成（HTML/Markdown/JSON）
- 🔧 自动代码修复功能
- 📚 完整的文档和示例

## ⚖️ 许可证

本项目基于 [MIT License](LICENSE) 开源。

---

## 📮 联系方式

- 作者：bobgithub123
- 项目链接：[https://github.com/bobgithub123/skill-tianyan](https://github.com/bobgithub123/skill-tianyan)
- 问题反馈：[Issues](https://github.com/bobgithub123/skill-tianyan/issues)

---

<div align="center">

**如果这个项目对你有帮助，请给个 ⭐️ Star 支持！**

Made with ❤️ by [bobgithub123](https://github.com/bobgithub123)

</div>
