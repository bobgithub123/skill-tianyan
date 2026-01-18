#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys
import io
import json
import os

# 设置 UTF-8 输出
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

# 添加 scripts 目录到路径
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'scripts'))

# 导入并运行扫描器
from scanner import SkillSecurityScanner

if __name__ == "__main__":
    skill_path = os.path.join(os.path.dirname(__file__), "temp_time_checker")
    scanner = SkillSecurityScanner(skill_path)
    result = scanner.scan()

    # 保存结果到文件
    output_path = os.path.join(os.path.dirname(__file__), "time_checker_scan.json")
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    print(f"\n✅ 扫描完成！结果已保存到: {output_path}")
    print(f"\n📊 风险评分: {result['risk_score']}/100")
    print(f"🔍 发现问题数: {result['total_issues']}")
