#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""人工复核辅助工具。

帮助审计人员高效处理 170+ 条候选项（identity/sinks/exposure/mechanism）：
- 按风险优先级排序（SSRF > 文件路径 > 日志拼接；unbound > context_available）
- 批量导出为可标注的 CSV/JSON
- 人工标注后自动生成 overrides.json
- 输出复核进度报告

输出：review_helper.json / review_helper.md / overrides.json
边界：辅助工具，不自动下结论。零依赖，Python 3.8+。
"""
import argparse
import csv
import json
import os
import sys
from datetime import datetime, timezone

SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", "vendor", ".rebel", ".audit",
             ".idea", "out", "bin", "obj", "__pycache__", ".venv", "venv"}

# 风险优先级映射
RISK_PRIORITY = {
    "SSRF": 1,
    "命令执行": 2,
    "SQL 拼接": 3,
    "反序列化": 4,
    "XXE": 5,
    "文件与路径": 6,
    "模板与表达式": 7,
    "日志拼接": 8,
    "unbound": 1,
    "context_available": 2,
    "bound": 3,
    "risk": 1,
    "low": 2,
    "ok": 3,
    "unknown": 4,
}


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def load_json(path):
    """加载 JSON 文件，返回空字典如果文件不存在。"""
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {}


def collect_candidates(out_dir):
    """收集所有候选项，按来源分类。"""
    candidates = []

    # 1. identity.json - 越权候选
    identity = load_json(os.path.join(out_dir, "identity.json"))
    for f in identity.get("findings", []):
        priority = RISK_PRIORITY.get(f.get("status"), 99)
        candidates.append({
            "source": "identity",
            "id": f"IDOR-{len(candidates) + 1:03d}",
            "type": f.get("status", "unknown"),
            "category": "越权/IDOR",
            "file": f.get("file", ""),
            "line": f.get("line", 0),
            "method": f.get("method", ""),
            "field": f.get("field", ""),
            "snippet": f.get("snippet", ""),
            "why": f.get("why", ""),
            "priority": priority,
            "review_status": "pending",
            "review_note": ""
        })

    # 2. sinks.json - 注入候选
    sinks = load_json(os.path.join(out_dir, "sinks.json"))
    for f in sinks.get("findings", []):
        cat = f.get("category", "")
        priority = RISK_PRIORITY.get(cat, 99)
        candidates.append({
            "source": "sinks",
            "id": f"SINK-{len(candidates) + 1:03d}",
            "type": f.get("confidence", "unknown"),
            "category": cat,
            "file": f.get("file", ""),
            "line": f.get("line", 0),
            "method": f.get("method", ""),
            "field": f.get("source", ""),
            "snippet": f.get("snippet", ""),
            "why": f.get("desc", ""),
            "priority": priority,
            "review_status": "pending",
            "review_note": ""
        })

    # 3. exposure.json - 暴露面候选
    exposure = load_json(os.path.join(out_dir, "exposure.json"))
    for item in exposure.get("items", []):
        candidates.append({
            "source": "exposure",
            "id": f"EXP-{len(candidates) + 1:03d}",
            "type": item.get("category", ""),
            "category": "暴露面",
            "file": item.get("file", ""),
            "line": item.get("line", 0),
            "method": "",
            "field": "",
            "snippet": item.get("snippet", ""),
            "why": item.get("desc", ""),
            "priority": 5,
            "review_status": "pending",
            "review_note": ""
        })

    # 4. mechanism.json - 机制风险
    mechanism = load_json(os.path.join(out_dir, "mechanism.json"))
    for check in mechanism.get("checks", []):
        if check.get("status") in ("risk", "low"):
            for ev in check.get("evidence", []):
                candidates.append({
                    "source": "mechanism",
                    "id": f"MECH-{len(candidates) + 1:03d}",
                    "type": check.get("id", ""),
                    "category": check.get("category", ""),
                    "file": ev.get("file", ""),
                    "line": ev.get("line", 0),
                    "method": "",
                    "field": "",
                    "snippet": ev.get("snippet", ""),
                    "why": check.get("why", ""),
                    "priority": RISK_PRIORITY.get(check.get("status"), 99),
                    "review_status": "pending",
                    "review_note": ""
                })

    # 按优先级排序
    candidates.sort(key=lambda x: (x["priority"], x["source"], x["file"], x["line"]))

    return candidates


def export_csv(candidates, output_path):
    """导出候选项为 CSV 文件。"""
    if not candidates:
        return

    fieldnames = ["id", "source", "category", "type", "file", "line", "method", "field",
                  "snippet", "why", "priority", "review_status", "review_note"]

    with open(output_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for c in candidates:
            writer.writerow(c)


def export_json(candidates, output_path):
    """导出候选项为 JSON 文件。"""
    data = {
        "generated_at": utcnow(),
        "total": len(candidates),
        "candidates": candidates
    }
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)


def generate_overrides(candidates, output_path):
    """根据人工标注生成 overrides.json。"""
    overrides = {
        "generated_at": utcnow(),
        "note": "自动生成的 overrides，基于 review_helper 的人工标注",
        "overrides": []
    }

    for c in candidates:
        if c["review_status"] == "confirmed":
            # 已确认为真实问题
            overrides["overrides"].append({
                "rule_id": c["type"],
                "verdict": "不符合",
                "reason": c["review_note"] or f"人工确认：{c['why']}",
                "evidence": f"{c['file']}:{c['line']}"
            })
        elif c["review_status"] == "false_positive":
            # 误报
            overrides["overrides"].append({
                "rule_id": c["type"],
                "verdict": "符合",
                "reason": c["review_note"] or "人工确认为误报",
                "evidence": f"{c['file']}:{c['line']}"
            })

    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(overrides, fh, ensure_ascii=False, indent=2)


def generate_report(candidates, output_path):
    """生成复核进度报告。"""
    total = len(candidates)
    reviewed = sum(1 for c in candidates if c["review_status"] != "pending")
    confirmed = sum(1 for c in candidates if c["review_status"] == "confirmed")
    false_positive = sum(1 for c in candidates if c["review_status"] == "false_positive")

    # 按来源统计
    by_source = {}
    for c in candidates:
        src = c["source"]
        if src not in by_source:
            by_source[src] = {"total": 0, "reviewed": 0}
        by_source[src]["total"] += 1
        if c["review_status"] != "pending":
            by_source[src]["reviewed"] += 1

    lines = [
        "# 人工复核进度报告", "",
        f"- 生成时间：{utcnow()}",
        f"- 候选总数：**{total}**",
        f"- 已复核：**{reviewed}** ({reviewed / total * 100:.1f}%)" if total > 0 else "- 已复核：**0**",
        f"- 已确认：**{confirmed}**",
        f"- 误报：**{false_positive}**",
        f"- 待复核：**{total - reviewed}**", "",
        "## 按来源统计", "",
        "| 来源 | 总数 | 已复核 | 进度 |",
        "|---|---|---|---|"
    ]

    for src in sorted(by_source.keys()):
        stats = by_source[src]
        progress = (stats["reviewed"] / stats["total"] * 100) if stats["total"] > 0 else 0
        lines.append(f"| {src} | {stats['total']} | {stats['reviewed']} | {progress:.1f}% |")

    lines += ["", "## 待复核清单（按优先级排序）", "",
              "| ID | 来源 | 类别 | 位置 | 说明 |",
              "|---|---|---|---|---|"]

    pending = [c for c in candidates if c["review_status"] == "pending"]
    for c in pending[:50]:  # 只显示前 50 个
        location = f"`{c['file']}:{c['line']}`"
        lines.append(f"| {c['id']} | {c['source']} | {c['category']} | {location} | {c['why'][:80]} |")

    if len(pending) > 50:
        lines.append(f"| ... | ... | ... | ... | 还有 {len(pending) - 50} 条 |")

    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="人工复核辅助工具")
    ap.add_argument("out_dir", help="审计产物目录（包含 identity.json/sinks.json 等）")
    ap.add_argument("--export-csv", help="导出候选项为 CSV 文件")
    ap.add_argument("--export-json", help="导出候选项为 JSON 文件")
    ap.add_argument("--generate-overrides", help="根据标注生成 overrides.json")
    ap.add_argument("--report", help="生成复核进度报告")
    args = ap.parse_args()

    if not os.path.isdir(args.out_dir):
        print(f"错误：目录不存在 {args.out_dir}", file=sys.stderr)
        return 1

    # 收集候选项
    candidates = collect_candidates(args.out_dir)

    if not candidates:
        print("未发现候选项")
        return 0

    # 导出 CSV
    if args.export_csv:
        export_csv(candidates, args.export_csv)
        print(f"已导出 CSV：{args.export_csv} ({len(candidates)} 条)")

    # 导出 JSON
    if args.export_json:
        export_json(candidates, args.export_json)
        print(f"已导出 JSON：{args.export_json} ({len(candidates)} 条)")

    # 生成 overrides
    if args.generate_overrides:
        generate_overrides(candidates, args.generate_overrides)
        print(f"已生成 overrides：{args.generate_overrides}")

    # 生成报告
    if args.report:
        generate_report(candidates, args.report)
        print(f"已生成报告：{args.report}")

    # 默认输出统计
    if not any([args.export_csv, args.export_json, args.generate_overrides, args.report]):
        total = len(candidates)
        by_source = {}
        for c in candidates:
            src = c["source"]
            by_source[src] = by_source.get(src, 0) + 1

        print(f"候选项总数：{total}")
        for src in sorted(by_source.keys()):
            print(f"  {src}: {by_source[src]}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
