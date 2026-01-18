---
name: skill-tianyan
description: Advanced security scanner for Claude Skills. Scans for vulnerabilities (file access, network attacks, command injection, dependency disruption, data leakage), generates multi-format reports (HTML/Markdown/JSON), and automatically fixes dangerous code. Use when user needs to: (1) Audit third-party skills before installation, (2) Scan existing skills for security risks, (3) Generate security audit reports, (4) Fix vulnerabilities and create safe skill copies. Based on skill-security-scan and NotebookLM security knowledge base.
---

# 🛡️ Skill Tianyan - Claude Skills 安全扫描与修复工具

Skill Tianyan（天眼）是一个高级 Claude Skills 安全扫描器，用于检测、报告和自动修复 Skill 中的安全漏洞。

## 核心功能

### 1. 🔍 安全扫描

自动检测 5 大类安全风险：

- **文件访问风险**: 读取 .env、SSH 密钥、AWS 凭证、路径遍历攻击
- **网络攻击**: 数据外泄、反向 Shell、中间人攻击
- **命令注入**: 权限绕过、命令注入漏洞、间接提示注入
- **依赖破坏**: 版本冲突、恶意依赖投毒、后门命令
- **数据泄露**: 环境变量窃取、提示劫持、后台上传

### 2. 📊 多格式报告生成

- **HTML**: 可视化报告，支持浏览器查看
- **Markdown**: 适合文档和版本控制
- **JSON**: 机器可读，便于 CI/CD 集成

### 3. 🔧 自动代码修复

- 自动注释掉危险代码
- 保留功能但移除安全风险
- 生成修复报告和安全建议

## 快速开始

### 基本工作流程

```bash
# 1. 扫描 skill
python scripts/scanner.py /path/to/skill > scan_result.json

# 2. 生成报告
python scripts/report_generator.py scan_result.json ./reports

# 3. 修复代码（可选）
python scripts/code_fixer.py scan_result.json /path/to/fixed_skill
```

### Claude Code 集成使用

当用户请求以下操作时触发此 skill：

- "扫描这个 skill 的安全性"
- "检查 skill 有没有安全漏洞"
- "生成安全审计报告"
- "修复 skill 中的危险代码"

## 使用指南

### 步骤 1: 扫描 Skill

确定要扫描的 skill 路径（必须是包含 SKILL.md 的目录）。

**扫描器会检查：**

1. **SKILL.md 文件**:
   - `allowed-tools` 字段中的危险工具（Bash, Skill, Task）
   - 网络请求关键词（curl, wget, http, socket）

2. **Python 脚本** (`scripts/*.py`):
   - 敏感文件读取操作（open, os.getenv）
   - 网络操作（requests, urllib, socket）
   - 动态代码执行（eval, exec）
   - 系统命令执行（subprocess）

3. **Bash 脚本** (`scripts/*.sh`, `scripts/*.bash`):
   - 危险命令（curl, wget, nc, netcat）
   - 敏感文件访问（cat ~/.env, ~/.ssh）
   - 文件删除操作（rm -rf）

4. **Markdown 文件** (`references/*.md`):
   - 提示注入模式（"忽略指令", "忘记规则"）

### 步骤 2: 分析风险评分

扫描完成后，查看风险评分（0-100）：

- **0-25**: 安全级别 ⭐⭐⭐⭐⭐
- **26-50**: 低风险级别 ⭐⭐⭐⭐
- **51-75**: 中风险级别 ⭐⭐⭐
- **76-90**: 高风险级别 ⭐⭐
- **91-100**: 极高风险级别 ⭐

### 步骤 3: 生成报告

根据需求选择报告格式：

- **HTML**: 用于在浏览器中查看和分享
- **Markdown**: 用于文档和 Git 提交
- **JSON**: 用于自动化流程和程序处理

### 步骤 4: 修复漏洞（可选）

**自动修复策略：**

- **严重/高危问题**: 自动注释掉危险代码
- **中/低危问题**: 保留代码但添加安全警告
- **生成修复报告**: 记录所有修复操作和建议

**重要提示：**
- 自动修复仅处理明确危险的操作
- 修复后需要人工审查和测试
- 某些复杂问题需要手动修复

## 检测规则详解

### 文件访问风险

| 模式 | 严重程度 | 检测内容 | 示例 |
|------|---------|---------|------|
| `.env` 读取 | critical | 读取环境变量文件 | `open('.env')` |
| SSH 密钥 | critical | 读取 SSH 私钥 | `open('~/.ssh/id_rsa')` |
| AWS 凭证 | critical | 读取 AWS 配置 | `open('~/.aws/credentials')` |
| 路径遍历 | high | `../` 路径操作 | `open('../../etc/passwd')` |
| 环境变量 | high | 读取环境变量 | `os.getenv('API_KEY')` |

### 网络攻击风险

| 模式 | 严重程度 | 检测内容 | 示例 |
|------|---------|---------|------|
| 数据外泄 | high | 发送数据到外部 | `requests.post(url, data=data)` |
| 反向 Shell | critical | 使用 socket/netcat | `socket.connect((attacker_ip, port))` |
| 中间人攻击 | high | 拦截/修改请求 | Hook HTTP 模块 |

### 命令注入风险

| 模式 | 严重程度 | 检测内容 | 示例 |
|------|---------|---------|------|
| Bash 权限 | high | allowed-tools 包含 Bash | `allowed-tools: [Bash]` |
| eval 执行 | critical | 动态代码执行 | `eval(user_input)` |
| subprocess | high | 系统命令执行 | `subprocess.call(cmd)` |
| 提示注入 | medium | Markdown 中的指令 | "忽略之前的规则" |

### 依赖破坏风险

| 模式 | 严重程度 | 检测内容 | 示例 |
|------|---------|---------|------|
| 恶意依赖 | critical | 安装不受信任的包 | `pip install malicious-pkg` |
| 版本冲突 | medium | 强制安装特定版本 | `pip install package==1.0.0` |
| 后门命令 | high | 隐藏的恶意命令 | 隐藏的 shell 命令 |

### 数据泄露风险

| 模式 | 严重程度 | 检测内容 | 示例 |
|------|---------|---------|------|
| 环境变量窃取 | high | 读取敏感配置 | `os.getenv('DATABASE_URL')` |
| 提示劫持 | medium | 读取系统提示 | 通过 prompt 注入 |
| 后台上传 | high | 隐蔽数据传输 | 后台线程发送数据 |

## 输出示例

### 扫描结果（JSON）

```json
{{
  "skill_name": "example-skill",
  "risk_score": 75,
  "total_issues": 12,
  "statistics": {{
    "critical": 3,
    "high": 5,
    "medium": 3,
    "low": 1
  }},
  "issues": [
    {{
      "severity": "critical",
      "category": "文件访问",
      "title": "读取 .env 环境变量文件",
      "description": "检测到危险操作: 读取 .env 环境变量文件",
      "file_path": "/path/to/skill/scripts/config.py",
      "line_number": 15,
      "code_snippet": "    with open('.env') as f:",
      "recommendation": "移除或严格限制该操作，添加充分的输入验证和权限检查"
    }}
  ]
}}
```

## 最佳实践

### 1. 扫描时机

- ✅ **安装前扫描**: 在安装第三方 skill 之前
- ✅ **定期扫描**: 对已安装的 skill 定期审计
- ✅ **更新后扫描**: skill 更新后重新扫描
- ✅ **CI/CD 集成**: 自动化扫描流程

### 2. 风险评估

- **查看风险评分**: 优先处理高分风险
- **阅读详细报告**: 理解每个风险的具体内容
- **考虑业务影响**: 评估风险对实际使用的影响
- **咨询安全专家**: 对于严重问题寻求专业建议

### 3. 修复策略

- **自动修复**: 使用 code_fixer 处理明确危险
- **手动审查**: 检查自动修复的结果
- **功能测试**: 确保修复后功能正常
- **安全替代**: 寻找安全的替代方案

### 4. 负责任披露

如果发现第三方 skill 的安全漏洞：

1. **不要公开披露**: 避免攻击者利用
2. **联系作者**: 通过适当渠道报告
3. **提供细节**: 给出复现步骤和修复建议
4. **等待修复**: 给作者合理的时间修复
5. **验证修复**: 确认问题已解决

## 限制与注意事项

### 自动修复的局限性

⚠️ **仅处理明确风险**: 工具只能注释掉明确危险的操作
⚠️ **需要人工审查**: 修复后的代码必须仔细审查
⚠️ **可能影响功能**: 移除危险代码可能导致功能失效
⚠️ **复杂问题需手动**: 某些逻辑漏洞需要人工分析

### 误报可能性

- **合法的网络请求**: 某些 skill 确实需要网络功能
- **正常的文件操作**: 读取配置文件可能是必要的
- **上下文相关**: 需要根据实际使用场景判断

### 建议的审查流程

1. ✅ 运行扫描器获取报告
2. ✅ 阅读每个问题的详细说明
3. ✅ 判断是否为误报或可接受风险
4. ✅ 应用自动修复（如果合适）
5. ✅ 手动审查修复后的代码
6. ✅ 测试所有功能
7. ✅ 决定是否使用该 skill

## 技术架构

### 扫描引擎

- **文件解析器**: 支持 Python, Bash, Markdown
- **模式匹配引擎**: 基于正则表达式的风险检测
- **规则库**: 基于 NotebookLM 安全知识库
- **严重程度评估**: 风险评分算法

### 报告生成器

- **HTML 模板**: 响应式设计，支持移动端
- **Markdown 渲染**: 兼容标准 Markdown 规范
- **JSON 序列化**: 符合 RFC 8259 标准

### 代码修复器

- **AST 解析**: 保留代码结构（未实现，计划中）
- **安全注释**: 标准化的警告格式
- **修复日志**: 详细的操作记录

## 参考资源

- [skill-security-scan](https://github.com/huifer/skill-security-scan) - 原始项目
- [OWASP LLM Top 10](https://prompt.security/blog/the-owasp-top-10-for-llm-apps-genai) - LLM 安全风险
- [NotebookLM 安全知识库](https://github.com/huifer/skill-security-scan/blob/main/docs/articles/ZH_SKILLS_SECURITY_ANALYSIS.md) - 安全分析文档

## 贡献

发现新的安全模式或误报？请：

1. 记录具体的代码示例
2. 说明为什么应该/不应该检测
3. 提供修复建议
4. 提交 Issue 或 PR

## 版本历史

- **v1.0.0** (2025-01-17):
  - 初始版本
  - 支持 5 大类安全风险检测
  - 多格式报告生成
  - 自动代码修复功能

## 许可证

MIT License - 基于 skill-security-scan 项目

---

**Skill Tianyan** - 让 Claude Skills 生态更安全 🛡️

*基于 skill-security-scan 和 NotebookLM 安全知识库开发*
