#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys
import io
import os

# 设置 UTF-8 输出
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

# 添加 scripts 目录到路径
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'scripts'))

# 导入报告生成器
from report_generator import ReportGenerator
import json

if __name__ == "__main__":
    # 读取手动分析结果
    analysis_path = os.path.join(os.path.dirname(__file__), "time_checker_manual_analysis.json")
    with open(analysis_path, 'r', encoding='utf-8') as f:
        scan_result = json.load(f)

    # 生成报告
    generator = ReportGenerator(scan_result)
    output_dir = os.path.join(os.path.dirname(__file__), "reports")
    generator.generate_all(output_dir)

    print(f"\n✅ 报告生成完成！")
    print(f"📁 报告目录: {output_dir}")
    print(f"\n⚠️ 注意：发现扫描器 bug，已进行手动安全分析")
