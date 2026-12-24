#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D07 业务逻辑/状态机/幂等 · 结构化人工必检清单生成器。

按业务域从代码中提取高风险接口，生成结构化检查项：
- 资金类（amount/money/price/qty）→ 负值校验、精度
- 交易类（trade/order/pay）→ 幂等键、重复提交
- 状态变更（status/state）→ 状态机、回退防护
- 并发操作（update + 资金/库存）→ 乐观锁/分布式锁
- 批量操作（batch/list）→ 数量上限
- 退款/撤销（refund/cancel）→ 原交易状态校验
- 回调/通知（callback/notify）→ 幂等处理

输出：biz_logic.json / biz_logic.md
边界：只产候选清单与检查项，不产生三态判定。零依赖，Python 3.8+。
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from _file_cache import ProjectFiles

SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", "vendor", ".rebel", ".audit",
             ".idea", "out", "bin", "obj", "__pycache__", ".venv", "venv"}

# 业务域关键词 → 检查项模板
DOMAIN_PATTERNS = [
    {
        "domain": "资金/金额",
        "keywords": re.compile(r"(?i)\b(amount|money|price|fee|charge|balance|total|sum|qty|quantity|count)\b"),
        "checks": [
            {"id": "BL-01", "item": "金额/数量参数是否校验 >0（防负值/零值）", "risk": "高"},
            {"id": "BL-02", "item": "金额计算是否使用 BigDecimal 且指定 scale + RoundingMode", "risk": "高"},
            {"id": "BL-03", "item": "金额传递是否使用最小单位（分）避免浮点精度丢失", "risk": "中"}
        ]
    },
    {
        "domain": "交易/下单",
        "keywords": re.compile(r"(?i)\b(trade|order|pay|purchase|subscribe|buy|sell|transfer)\b"),
        "checks": [
            {"id": "BL-04", "item": "是否有幂等键（requestNo/tradeNo/orderNo）防重复提交", "risk": "高"},
            {"id": "BL-05", "item": "重复请求是否返回相同结果而非重复执行", "risk": "高"},
            {"id": "BL-06", "item": "是否有并发控制（乐观锁 version / 分布式锁）", "risk": "高"}
        ]
    },
    {
        "domain": "状态变更",
        "keywords": re.compile(r"(?i)\b(status|state|phase|stage)\s*[=!]=\s*|set(?:Status|State)\s*\("),
        "checks": [
            {"id": "BL-07", "item": "状态变更是否有状态机校验（当前状态→目标状态合法转换）", "risk": "高"},
            {"id": "BL-08", "item": "是否防止状态回退（如已支付→待支付）", "risk": "高"},
            {"id": "BL-09", "item": "并发状态更新是否有 CAS 或版本号保护", "risk": "中"}
        ]
    },
    {
        "domain": "退款/撤销",
        "keywords": re.compile(r"(?i)\b(refund|cancel|revoke|reverse|void|return)\b"),
        "checks": [
            {"id": "BL-10", "item": "退款/撤销前是否校验原交易状态（必须为可退状态）", "risk": "高"},
            {"id": "BL-11", "item": "是否防止重复退款（同一笔交易多次退款）", "risk": "高"},
            {"id": "BL-12", "item": "退款金额是否校验 ≤ 原交易金额", "risk": "高"}
        ]
    },
    {
        "domain": "批量操作",
        "keywords": re.compile(r"(?i)\b(batch|bulk|import|export|list)\s*(?:process|handle|save|insert|update|delete)\b|\b(?:process|handle|save|insert|update|delete)\s*(?:Batch|Bulk|List)\b"),
        "checks": [
            {"id": "BL-13", "item": "批量操作是否有数量上限（max size）", "risk": "中"},
            {"id": "BL-14", "item": "批量失败是否有回滚或部分成功处理", "risk": "中"}
        ]
    },
    {
        "domain": "回调/通知",
        "keywords": re.compile(r"(?i)\b(callback|notify|webhook|listener|consumer)\b"),
        "checks": [
            {"id": "BL-15", "item": "回调/通知处理是否做幂等校验（同一通知多次到达）", "risk": "高"},
            {"id": "BL-16", "item": "回调失败是否有重试与补偿机制", "risk": "中"}
        ]
    },
    {
        "domain": "日切/跨日",
        "keywords": re.compile(r"(?i)\b(tradeDate|valDate|bizDate|settleDate|dayEnd|dayCut)\b"),
        "checks": [
            {"id": "BL-17", "item": "日切窗口是否有保护（防止跨日交易数据错乱）", "risk": "中"},
            {"id": "BL-18", "item": "跨日交易是否明确归属日期", "risk": "中"}
        ]
    },
    {
        "domain": "超时/补偿",
        "keywords": re.compile(r"(?i)\b(timeout|retry|compensate|fallback|circuitBreaker)\b"),
        "checks": [
            {"id": "BL-19", "item": "超时后是否有回滚或人工干预入口", "risk": "中"},
            {"id": "BL-20", "item": "重试是否有最大次数限制（防无限重试）", "risk": "中"}
        ]
    }
]

METHOD_RE = re.compile(
    r"(?:(?:public|private|protected|static|final|synchronized|abstract|native)\s+)+"
    r"[\w<>\[\],.?\s]+\s+(\w+)\s*\(([^)]{0,600})\)\s*(?:throws\s+[\w.,\s]+)?\{")


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def iter_java(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            if fn.endswith(".java"):
                p = os.path.join(dirpath, fn)
                if "/src/test/" in p.replace("\\", "/").lower():
                    continue
                yield p


def rel(root, p):
    return os.path.relpath(p, root).replace("\\", "/")


def strip_comments(s):
    s = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_methods(root):
    """扫描所有 Java 文件，提取方法签名 + 方法体，按业务域分类。"""
    methods = []
    
    # 使用共享文件缓存
    pf = ProjectFiles(root, SKIP_DIRS, code_ext={".java"})
    
    for rel_path in pf.java_files():
        # 跳过测试文件
        if "/src/test/" in rel_path.lower():
            continue
        
        raw = pf.get_text(rel_path)
        if not raw:
            continue
        
        text = pf.get_stripped(rel_path)
        for m in METHOD_RE.finditer(text):
            method_name = m.group(1)
            params = m.group(2)
            line = line_of(text, m.start())
            methods.append({
                "file": rel_path,
                "line": line,
                "method": method_name,
                "params": params.strip(),
                "text": text[m.start():m.start() + 200]
            })
    return methods


def classify(methods):
    """将方法按业务域分类，返回每个域命中的方法 + 对应检查项。"""
    results = []
    for domain in DOMAIN_PATTERNS:
        matched = []
        for m in methods:
            # 检查方法名 + 参数 + 方法体前 200 字符
            haystack = m["method"] + " " + m["params"] + " " + m["text"]
            if domain["keywords"].search(haystack):
                matched.append({
                    "file": m["file"],
                    "line": m["line"],
                    "method": m["method"],
                    "params": m["params"][:100]
                })
        if matched:
            results.append({
                "domain": domain["domain"],
                "matched_methods": matched[:20],  # 最多列 20 个
                "total_matched": len(matched),
                "checks": domain["checks"]
            })
    return results


def scan(root):
    """扫描项目，生成业务逻辑检查清单。"""
    methods = scan_methods(root)
    classified = classify(methods)

    # 汇总检查项
    all_checks = []
    for domain in classified:
        for check in domain["checks"]:
            all_checks.append({
                "id": check["id"],
                "domain": domain["domain"],
                "item": check["item"],
                "risk": check["risk"],
                "status": "待人工确认",
                "related_methods": domain["matched_methods"][:5]
            })

    return {
        "schema": "code-audit/biz-logic-checklist/v1",
        "generated_at": utcnow(),
        "root": os.path.abspath(root),
        "stats": {
            "methods_scanned": len(methods),
            "domains_matched": len(classified),
            "total_checks": len(all_checks),
            "high_risk_checks": sum(1 for c in all_checks if c["risk"] == "高")
        },
        "domains": classified,
        "checks": all_checks
    }


def to_markdown(report):
    """生成 Markdown 报告。"""
    lines = [
        "# D07 业务逻辑/状态机/幂等 · 人工必检清单", "",
        "- 生成时间：%s" % report["generated_at"],
        "- 项目根目录：`%s`" % report["root"],
        "- 扫描方法数：%d" % report["stats"]["methods_scanned"],
        "- 命中业务域：**%d**" % report["stats"]["domains_matched"],
        "- 检查项总数：**%d**（高风险 %d）" % (report["stats"]["total_checks"], report["stats"]["high_risk_checks"]), "",
        "> 本清单为结构化人工必检项，**不自动下结论**。须逐项确认并在 overrides 中记录结论。", "",
        "## 业务域命中情况", ""
    ]

    for domain in report["domains"]:
        lines += ["### %s（命中 %d 个方法）" % (domain["domain"], domain["total_matched"]), ""]
        if domain["matched_methods"]:
            lines += ["| 方法 | 位置 |", "|---|---|"]
            for m in domain["matched_methods"][:10]:
                lines.append("| `%s(%s)` | `%s:%d` |" % (
                    m["method"], m["params"][:40], m["file"], m["line"]))
            if domain["total_matched"] > 10:
                lines.append("")
                lines.append("（仅列前 10 个，完整 %d 个见 JSON）" % domain["total_matched"])
            lines.append("")

    lines += ["## 检查项清单", "",
              "| ID | 业务域 | 检查项 | 风险 | 状态 |",
              "|---|---|---|---|---|"]
    for c in report["checks"]:
        lines.append("| %s | %s | %s | %s | %s |" % (
            c["id"], c["domain"], c["item"], c["risk"], c["status"]))

    lines += ["", "## 复核指引", "",
              "1. 按业务域逐项确认，在 overrides.json 中记录结论（符合/不符合/不适用+理由）",
              "2. 高风险项（资金/交易/状态变更/退款）必须逐项确认",
              "3. 中风险项可抽样确认，但须在报告中说明抽样比例",
              "4. 确认完成后重跑 `judge.py` 生成最终判定"]

    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="D07 业务逻辑人工必检清单生成器")
    ap.add_argument("root", help="项目根目录")
    ap.add_argument("--json", dest="json_out", help="输出 JSON 报告")
    ap.add_argument("--md", dest="md_out", help="输出 Markdown 报告")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    report = scan(args.root)

    if args.json_out:
        try:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(report, fh, ensure_ascii=False, indent=2)
        except OSError as exc:
            print("error: cannot write JSON: %s" % exc, file=sys.stderr)
            return 2

    if args.md_out:
        try:
            md = to_markdown(report)
            with open(args.md_out, "w", encoding="utf-8") as fh:
                fh.write(md)
        except OSError as exc:
            print("error: cannot write Markdown: %s" % exc, file=sys.stderr)
            return 2

    if not args.quiet:
        print("扫描方法: %d ｜ 命中业务域: %d ｜ 检查项: %d（高风险 %d）" % (
            report["stats"]["methods_scanned"], report["stats"]["domains_matched"],
            report["stats"]["total_checks"], report["stats"]["high_risk_checks"]))

    return 0


if __name__ == "__main__":
    sys.exit(main())
