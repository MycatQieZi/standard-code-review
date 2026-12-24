#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""匿名接口处置表（人工复核标准化的落盘载体）。

auth_coverage.py 只回答「哪些接口匿名」；是否允许匿名必须逐条有结论，否则 46 个匿名接口就是 46 个没关闭的问题。
本脚本把「匿名接口清单」与「人工处置意见」对账：

- 处置意见写在 overrides.json 的 `_endpoints` 键（与判定覆盖同一文件，随报告归档）：
  {"/restful/midware/**": {"disposition": "need_whitelist", "evidence": "RestfulController.java:46", "owner": "张三"}}
- dispositions 枚举：
  open_by_design  匿名开放-业务必需（已评估，须写 evidence）
  gateway_blocked 网关/上游已拦截（须附网关证据，不得只凭口述）
  need_auth       须补鉴权
  need_whitelist  须加参数/功能号白名单（透传类接口）
  pending         待确认
- 未出现在 `_endpoints` 中的匿名接口 = **未处置**，在最终报告与简易汇总中计数，不得默认视为可接受。

输出：endpoint_disposition.json / endpoint_disposition.md
边界：只对账不判定；零依赖 Python 3.8+。
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

DISPOSITIONS = {
    "open_by_design": ("匿名开放-业务必需（已评估）", "closed"),
    "gateway_blocked": ("网关/上游已拦截（有证据）", "closed"),
    "need_auth": ("须补鉴权", "open"),
    "need_whitelist": ("须加参数/功能号白名单", "open"),
    "pending": ("待确认", "open"),
    "undisposed": ("未处置", "open"),
}


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def load(path):
    if not path or not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def build(auth, overrides):
    disp = (overrides or {}).get("_endpoints") or {}
    rows = []
    for e in auth.get("endpoints", []):
        if not str(e.get("auth", "")).startswith("无鉴权"):
            continue
        k1 = "%s %s" % (e.get("method", ""), e.get("path", ""))
        d = disp.get(k1) or disp.get(e.get("path", "")) or {}
        code = d.get("disposition") if d.get("disposition") in DISPOSITIONS else "undisposed"
        if code == "undisposed" and d:
            code = "pending"  # 写了但枚举不合法 → 按待确认处理并记录
        probs = []
        if d and d.get("disposition") not in DISPOSITIONS:
            probs.append("disposition 枚举不合法：%r" % d.get("disposition"))
        if code in ("open_by_design", "gateway_blocked") and not d.get("evidence"):
            probs.append("关闭类处置缺少 evidence")
            code = "pending"
        rows.append({
            "method": e.get("method", ""), "path": e.get("path", ""), "handler": e.get("handler", ""),
            "file": e.get("file", ""), "line": e.get("line", 0), "forward": bool(e.get("forward")),
            "forward_tokens": e.get("forward_tokens") or [], "raw_param": bool(e.get("raw_param")),
            "disposition": code, "disposition_label": DISPOSITIONS[code][0],
            "state": DISPOSITIONS[code][1], "evidence": d.get("evidence", ""), "owner": d.get("owner", ""),
            "problems": probs,
        })
    # 优先：透传 > 未处置 > 其它
    rows.sort(key=lambda r: (not r["forward"], r["disposition"] != "undisposed", r["path"]))
    closed = [r for r in rows if r["state"] == "closed"]
    open_ = [r for r in rows if r["state"] == "open"]
    by = {}
    for r in rows:
        by[r["disposition_label"]] = by.get(r["disposition_label"], 0) + 1
    return {
        "schema": "code-audit/endpoint-disposition/v1",
        "generated_at": utcnow(),
        "stats": {"anonymous": len(rows), "forward": sum(1 for r in rows if r["forward"]),
                  "closed": len(closed), "open": len(open_),
                  "undisposed": sum(1 for r in rows if r["disposition"] == "undisposed"),
                  "forward_open": sum(1 for r in rows if r["forward"] and r["state"] == "open"),
                  "by_disposition": by},
        "rows": rows,
        "boundary": "匿名 ≠ 可利用；但匿名接口必须有逐条处置结论。未处置项在简易汇总中计入待处理问题",
    }


def to_markdown(doc):
    s = doc["stats"]
    lines = ["# 匿名接口处置表", "",
             "- 生成时间：%s" % doc["generated_at"],
             "- 匿名接口 **%d** 个，其中透传型 %d 个；已关闭 %d，未关闭 %d（未处置 %d，透传型未关闭 %d）"
             % (s["anonymous"], s["forward"], s["closed"], s["open"], s["undisposed"], s["forward_open"]), "",
             "| 方法 | 路径 | 处置 | 透传 | 位置 | 证据 | 责任人 | 问题 |", "|---|---|---|---|---|---|---|---|"]
    for r in doc["rows"]:
        lines.append("| %s | `%s` | %s | %s | `%s:%s` | %s | %s | %s |" % (
            r["method"], r["path"], r["disposition_label"], "**是**" if r["forward"] else "—",
            r["file"], r["line"], r["evidence"] or "—", r["owner"] or "—", "；".join(r["problems"]) or "—"))
    lines += ["", "> 处置意见写在 `overrides.json` 的 `_endpoints`；`open_by_design` / `gateway_blocked` 必须附 evidence，"
              "否则按待确认处理。未处置的匿名接口不得默认视为可接受。"]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="匿名接口处置表（只读对账）")
    ap.add_argument("auth_coverage", help="auth_coverage.py 产物")
    ap.add_argument("--overrides", help="含 _endpoints 的 overrides.json")
    ap.add_argument("--json", dest="json_out", required=True)
    ap.add_argument("--md", dest="md_out")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    doc = build(load(args.auth_coverage), load(args.overrides))
    with open(args.json_out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(doc))
    if not args.quiet:
        print("匿名接口 %d：已关闭 %d，未关闭 %d（未处置 %d）" % (
            doc["stats"]["anonymous"], doc["stats"]["closed"], doc["stats"]["open"], doc["stats"]["undisposed"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
