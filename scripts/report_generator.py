#!/usr/bin/env python3
"""
Security Report Generator - 生成安全扫描报告
支持多种格式：HTML、JSON、Markdown
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List


class ReportGenerator:
    """报告生成器"""

    def __init__(self, scan_result: Dict[str, Any]):
        self.scan_result = scan_result
        self.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def generate_html(self, output_path: str):
        """生成 HTML 报告"""
        html_content = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Skill Tianyan - 安全扫描报告</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Hiragino Sans GB', 'Microsoft YaHei', sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
            padding: 20px;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            overflow: hidden;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }}
        .header h1 {{ font-size: 2.5em; margin-bottom: 10px; }}
        .header p {{ opacity: 0.9; }}
        .summary {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            padding: 30px;
            background: #f8f9fa;
        }}
        .stat-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 5px rgba(0,0,0,0.05);
            text-align: center;
        }}
        .stat-card h3 {{ font-size: 2em; margin-bottom: 5px; }}
        .stat-card.critical h3 {{ color: #dc3545; }}
        .stat-card.high h3 {{ color: #fd7e14; }}
        .stat-card.medium h3 {{ color: #ffc107; }}
        .stat-card.low h3 {{ color: #28a745; }}
        .stat-card.score h3 {{ color: #667eea; }}
        .issues {{ padding: 30px; }}
        .issue {{
            background: #fff;
            border-left: 4px solid #ddd;
            padding: 20px;
            margin-bottom: 15px;
            border-radius: 4px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
        }}
        .issue.critical {{ border-left-color: #dc3545; }}
        .issue.high {{ border-left-color: #fd7e14; }}
        .issue.medium {{ border-left-color: #ffc107; }}
        .issue.low {{ border-left-color: #28a745; }}
        .issue-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }}
        .badge {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 12px;
            font-size: 0.85em;
            font-weight: 600;
            color: white;
        }}
        .badge.critical {{ background: #dc3545; }}
        .badge.high {{ background: #fd7e14; }}
        .badge.medium {{ background: #ffc107; color: #333; }}
        .badge.low {{ background: #28a745; }}
        .issue h4 {{ margin-bottom: 8px; color: #333; }}
        .issue p {{ color: #666; margin-bottom: 10px; }}
        .code-block {{
            background: #f8f9fa;
            padding: 15px;
            border-radius: 4px;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
            overflow-x: auto;
            margin: 10px 0;
        }}
        .recommendation {{
            background: #e7f3ff;
            border-left: 3px solid #2196F3;
            padding: 10px 15px;
            margin-top: 10px;
            border-radius: 4px;
        }}
        .recommendation strong {{ color: #1976D2; }}
        .footer {{
            background: #f8f9fa;
            padding: 20px;
            text-align: center;
            color: #666;
            font-size: 0.9em;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Skill Tianyan</h1>
            <p>Claude Skills 安全扫描报告</p>
            <p style="margin-top: 10px; font-size: 0.9em;">扫描时间: {self.timestamp}</p>
        </div>

        <div class="summary">
            <div class="stat-card score">
                <h3>{self.scan_result['risk_score']}</h3>
                <p>风险评分</p>
            </div>
            <div class="stat-card critical">
                <h3>{self.scan_result['statistics']['critical']}</h3>
                <p>严重风险</p>
            </div>
            <div class="stat-card high">
                <h3>{self.scan_result['statistics']['high']}</h3>
                <p>高风险</p>
            </div>
            <div class="stat-card medium">
                <h3>{self.scan_result['statistics']['medium']}</h3>
                <p>中风险</p>
            </div>
            <div class="stat-card low">
                <h3>{self.scan_result['statistics']['low']}</h3>
                <p>低风险</p>
            </div>
        </div>

        <div class="issues">
            <h2 style="margin-bottom: 20px;">发现的问题 ({self.scan_result['total_issues']})</h2>
"""

        for issue in self.scan_result['issues']:
            html_content += f"""
            <div class="issue {issue['severity']}">
                <div class="issue-header">
                    <h4>{issue['title']}</h4>
                    <span class="badge {issue['severity']}">{issue['severity'].upper()}</span>
                </div>
                <p><strong>类别:</strong> {issue['category']}</p>
                <p><strong>位置:</strong> {issue['file_path']}:{issue['line_number']}</p>
                <p>{issue['description']}</p>
                <div class="code-block">{issue['code_snippet']}</div>
                <div class="recommendation">
                    <strong>💡 修复建议:</strong> {issue['recommendation']}
                </div>
            </div>
"""

        html_content += f"""
        </div>

        <div class="footer">
            <p>生成于 {self.timestamp} | Skill Tianyan v1.0.0</p>
            <p style="margin-top: 10px;">基于 skill-security-scan 和 NotebookLM 安全知识库</p>
        </div>
    </div>
</body>
</html>
"""

        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)

        print(f"✅ HTML 报告已生成: {output_path}")

    def generate_markdown(self, output_path: str):
        """生成 Markdown 报告"""
        md_content = f"""# 🛡️ Skill Tianyan - 安全扫描报告

**扫描时间:** {self.timestamp}
**Skill 名称:** {self.scan_result['skill_name']}
**Skill 路径:** {self.scan_result['skill_path']}

---

## 📊 风险概览

| 指标 | 数值 |
|------|------|
| **风险评分** | {self.scan_result['risk_score']}/100 |
| **严重风险** | {self.scan_result['statistics']['critical']} 🔴 |
| **高风险** | {self.scan_result['statistics']['high']} 🟠 |
| **中风险** | {self.scan_result['statistics']['medium']} 🟡 |
| **低风险** | {self.scan_result['statistics']['low']} 🟢 |
| **总问题数** | {self.scan_result['total_issues']} |

---

## 🔍 详细问题列表

"""

        for issue in self.scan_result['issues']:
            severity_emoji = {
                'critical': '🔴',
                'high': '🟠',
                'medium': '🟡',
                'low': '🟢'
            }

            md_content += f"""
### {severity_emoji.get(issue['severity'], '⚪')} {issue['title']}

- **严重程度:** `{issue['severity'].upper()}`
- **类别:** {issue['category']}
- **位置:** `{issue['file_path']}:{issue['line_number']}`

**描述:** {issue['description']}

**代码:**
```python
{issue['code_snippet']}
```

**💡 修复建议:** {issue['recommendation']}

---

"""

        md_content += f"""
---

*报告由 Skill Tianyan v1.0.0 生成 | 基于 skill-security-scan 和 NotebookLM 安全知识库*
"""

        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(md_content)

        print(f"✅ Markdown 报告已生成: {output_path}")

    def generate_json(self, output_path: str):
        """生成 JSON 报告"""
        report = {
            'metadata': {
                'generator': 'Skill Tianyan v1.0.0',
                'timestamp': self.timestamp,
                'scan_time': self.timestamp
            },
            'scan_result': self.scan_result
        }

        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

        print(f"✅ JSON 报告已生成: {output_path}")

    def generate_all(self, output_dir: str):
        """生成所有格式的报告"""
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        base_name = self.scan_result['skill_name'].replace(' ', '_')

        self.generate_html(str(output_path / f"{base_name}_report.html"))
        self.generate_markdown(str(output_path / f"{base_name}_report.md"))
        self.generate_json(str(output_path / f"{base_name}_report.json"))


def main():
    """命令行入口"""
    import sys

    if len(sys.argv) < 3:
        print("Usage: python report_generator.py <scan-result.json> <output-dir>")
        sys.exit(1)

    # 读取扫描结果
    with open(sys.argv[1], 'r', encoding='utf-8') as f:
        scan_result = json.load(f)

    # 生成报告
    generator = ReportGenerator(scan_result)
    generator.generate_all(sys.argv[2])


if __name__ == '__main__':
    main()
