#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""简易版问题汇总报告（按风险级别从高到低 × 问题类型归类）。

定位：面向整改负责人的「待办清单」。只收录**需要修复和处理的问题**，不收录符合项、不收录检测器原始候选；
每条问题都能回溯到正式报告（judgment / redteam / vulns / endpoint_disposition）。

收录来源（存在才收，缺失在文末声明）：
  judgment.json            不符合项（风险级别 = 最终缺陷级；红线单列标记）、待人工确认/未执行项（待确认）
  redteam.json             已证实攻击链（级别 = 影响级）、待验证攻击链（待确认）、采信的代码级 Bug（severity 字段，缺省未定级）
  vulns.json               第三方组件公开漏洞（CRITICAL/HIGH/MEDIUM/LOW）
  license_check.json       高风险许可证 / 恶意包
  endpoint_disposition.json 匿名且透传的未处置接口（高）、其余未处置匿名接口（按条汇总，待确认）

排序：严重 > 高 > 中 > 低 > 未定级 > 待确认；同级内按问题类型分组，红线优先。
边界：只汇总不判定；不改变任何来源文件的结论；零依赖 Python 3.8+。
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
try:
    from report import md_to_html
    from audit_snapshot import file_sha256
except Exception:  # pragma: no cover
    md_to_html = None
    file_sha256 = None

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unrated": 4, "pending": 5}
SEV_LABEL = {"critical": "严重", "high": "高", "medium": "中", "low": "低", "unrated": "未定级", "pending": "待确认"}
IMPACT_TO_SEV = {"高": "high", "中": "medium", "低": "low"}
OVERRIDE_SEV = {"high": "high", "medium": "medium", "low": "low"}
OSV_SEV = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "pending"}
LIC_SEV = {"critical": "critical", "high_risk": "high", "medium_risk": "medium"}
TYPE_OF_BUG = "代码级缺陷"
TYPE_OF_SUPPLY = "第三方组件与供应链"
TYPE_OF_ENDPOINT = "匿名接口处置"
RULE_DOMAIN_DEFAULT = "其它"
SOURCE_ARTIFACT_OF_KIND = {
    "规范不符合项": "judgment.json", "待确认条款": "judgment.json",
    "攻击链": "redteam.json", "待验证攻击链": "redteam.json", "代码级 Bug": "redteam.json",
    "组件漏洞": "vulns.json", "许可证/恶意包": "license_check.json",
    "匿名透传接口": "endpoint_disposition.json", "匿名接口": "endpoint_disposition.json",
}


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def jload(path, default=None):
    if not path or not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_rules(path):
    doc = jload(path) or {}
    rules = doc.get("rules", doc if isinstance(doc, list) else [])
    return {r["id"]: r for r in rules if isinstance(r, dict) and "id" in r}


def clause_index(rules):
    idx = {}
    for r in rules.values():
        idx[r.get("clause")] = r
    return idx


def clip(s, n):
    s = (s or "").replace("\n", " ").replace("|", "／").strip()
    return s if len(s) <= n else s[:n - 1] + "…"


def collect(out, rules_path):
    rules = load_rules(rules_path)
    by_clause = clause_index(rules)
    items, sources, missing = [], [], []

    def add(kind, sev, typ, iid, title, basis, action, redline=False, note="", match_key="", freshness="current",
            verified_current=True):
        items.append({"kind": kind, "severity": sev, "type": typ or RULE_DOMAIN_DEFAULT, "id": iid,
                      "title": clip(title, 90), "basis": clip(basis, 150), "action": clip(action, 150),
                      "redline": redline, "note": note, "match_key": match_key or str(iid or ""),
                      "freshness": freshness, "verified_current": verified_current})

    jd = jload(os.path.join(out, "judgment.json"))
    if jd:
        sources.append("判定矩阵 %d 条" % len(jd.get("matrix", [])))
        for m in jd.get("matrix", []):
            r = by_clause.get(m.get("clause")) or rules.get(m.get("rule_id")) or {}
            typ = r.get("domain") or RULE_DOMAIN_DEFAULT
            label = "%s %s" % (m.get("clause", ""), m.get("title", ""))
            if m.get("verdict") == "不符合":
                sev = OVERRIDE_SEV.get(m.get("severity_final"), "medium")
                redline = not m.get("waivable", True)
                act = ("上线前必须修复（红线，不可豁免）" if redline else "限期整改并复测")
                if m.get("waived"):
                    act += "；已声明豁免，须附残余风险接受说明与责任人签字"
                if r.get("req"):
                    act += "。要求：" + clip(r.get("req"), 70)
                add("规范不符合项", sev, typ, m.get("clause", ""), m.get("title", ""), m.get("reason", ""), act, redline,
                    match_key=m.get("rule_id", ""))
            elif m.get("verdict") in ("待人工确认", "未执行"):
                add("待确认条款", "pending", typ, m.get("clause", ""), m.get("title", ""), m.get("reason", ""),
                    "补采证据后重新判定；在此之前不得对外宣称通过", match_key=m.get("rule_id", ""))
    else:
        missing.append("judgment.json")

    rt = jload(os.path.join(out, "redteam.json"))
    if rt:
        sources.append("攻击链 %d 条 / Bug %d 个" % (len(rt.get("paths", [])), len(rt.get("bugs", []))))
        for p in rt.get("paths", []):
            refs = p.get("rule_refs") or []
            r = next((by_clause[c] for c in refs if c in by_clause), {})
            typ = r.get("domain") or RULE_DOMAIN_DEFAULT  # 并入首选条款的问题域；kind 列仍标注「攻击链」
            freshness = p.get("freshness", "unbound")
            current = p.get("_status") == "采信" and freshness == "current"
            if current and p.get("confidence") == "已证实":
                add("攻击链", IMPACT_TO_SEV.get(p.get("impact_level"), "high"), typ, p.get("id", ""), p.get("title", ""),
                    "影响：%s；利用难度：%s；前置：%s" % (p.get("impact", ""), p.get("difficulty", ""),
                                                   "；".join(p.get("prerequisites") or []) or "无"), p.get("fix", ""))
            elif current:
                add("待验证攻击链", "pending", typ, p.get("id", ""), p.get("title", ""),
                    "前置条件（待验证）：" + ("；".join(p.get("prerequisites") or []) or "未写"),
                    "先验证前置条件：" + p.get("verify", ""), verified_current=False)
            else:
                # 保持原问题类型和 source_key 以便关联台账，但风险级别降为待确认。
                add("攻击链" if p.get("confidence") == "已证实" else "待验证攻击链", "pending", typ,
                    p.get("id", ""), p.get("title", ""),
                    "；".join(p.get("_review_reasons") or []) or "历史结论尚未按当前版本复核",
                    "重新核对完整证据链与前置条件；不得按本轮已证实处理", freshness=freshness,
                    note="历史/过期/冲突待复核", verified_current=False)
        for b in rt.get("bugs", []):
            freshness = b.get("freshness", "unbound")
            current = b.get("_status") == "采信" and freshness == "current"
            sev = (OVERRIDE_SEV.get(b.get("severity"), "unrated")
                   if current and b.get("confidence") == "已证实" else "pending")
            refs = b.get("rule_refs") or []
            r = next((by_clause[c] for c in refs if c in by_clause), {})
            add("代码级 Bug", sev, r.get("domain") or "%s · %s" % (TYPE_OF_BUG, b.get("type") or "其他"),
                b.get("id", ""), b.get("title", ""), "`%s:%s` %s" % (b.get("file", ""), b.get("line", ""), b.get("why", "")),
                b.get("fix", "") if current else "重新核对当前代码证据；不得按本轮已证实处理",
                freshness=freshness, note="" if current else "历史/过期/冲突待复核",
                verified_current=current and b.get("confidence") == "已证实")
    else:
        missing.append("redteam.json")

    vl = jload(os.path.join(out, "vulns.json"))
    if vl:
        n = 0
        for c in vl.get("components", []):
            for v in c.get("vulns", []) or []:
                n += 1
                fixed = "、".join((v.get("fixed_versions") or [])[:3]) or "未给出"
                component = c.get("purl") or "%s@%s" % (c.get("name", ""), c.get("version", ""))
                vid = v.get("id") or ((v.get("cve") or [""])[0])
                add("组件漏洞", OSV_SEV.get(str(v.get("severity", "")).upper(), "pending"), TYPE_OF_SUPPLY,
                    (v.get("cve") or [v.get("id", "")])[0] if (v.get("cve") or v.get("id")) else "",
                    v.get("summary", ""), "%s@%s" % (c.get("name", ""), c.get("version", "")),
                    "升级至 %s" % fixed if fixed != "未给出" else "关注上游修复版本并做缓解",
                    match_key=component + "|" + vid)
        sources.append("组件漏洞 %d 条" % n)
    else:
        missing.append("vulns.json")

    lc = jload(os.path.join(out, "license_check.json"))
    if lc:
        for f in lc.get("findings", []):
            sev = "critical" if f.get("type") == "malware" else LIC_SEV.get(f.get("risk"), "medium")
            add("许可证/恶意包", sev, TYPE_OF_SUPPLY, f.get("name", ""), "%s@%s：%s" % (
                f.get("name", ""), f.get("version", ""), f.get("detail", "")), f.get("purl", ""), f.get("action", ""),
                match_key="%s|%s|%s" % (f.get("purl") or f.get("name"), f.get("version"), f.get("type")))
        sources.append("许可证检查 %d 项发现" % len(lc.get("findings", [])))
    else:
        missing.append("license_check.json")

    ep = jload(os.path.join(out, "endpoint_disposition.json"))
    if ep:
        rows = ep.get("rows", [])
        fw = [r for r in rows if r.get("forward") and r.get("state") == "open"]
        rest = [r for r in rows if not r.get("forward") and r.get("state") == "open"]
        for r in fw:
            add("匿名透传接口", "high", TYPE_OF_ENDPOINT, "%s %s" % (r.get("method", ""), r.get("path", "")),
                "匿名且透传：%s" % r.get("disposition_label", ""),
                "`%s:%s` 转发 %s" % (r.get("file", ""), r.get("line", ""), "、".join(r.get("forward_tokens") or []) or "下游"),
                "补鉴权 + 功能号/参数白名单" if r.get("disposition") in ("undisposed", "need_auth", "need_whitelist") else "按处置意见处理")
        if rest:
            add("匿名接口", "pending", TYPE_OF_ENDPOINT, "匿名接口 ×%d" % len(rest),
                "其余 %d 个匿名接口未关闭（%s）" % (len(rest), "、".join(sorted({r.get("path", "") for r in rest})[:5]) + ("…" if len(rest) > 5 else "")),
                "见 endpoint_disposition.md 逐条表", "逐条给出处置意见（业务必需/网关拦截须附证据；否则补鉴权）")
        sources.append("匿名接口 %d 个（未关闭 %d）" % (ep.get("stats", {}).get("anonymous", 0), ep.get("stats", {}).get("open", 0)))
    else:
        missing.append("endpoint_disposition.json")

    items.sort(key=lambda x: (SEV_ORDER[x["severity"]], x["type"], not x["redline"], x["kind"], x["id"]))
    return items, sources, missing


def attach_issue_identity(items, out, rules_path):
    """把稳定问题 ID 和生命周期附加到现有汇总，不改变原始判定来源。"""
    doc = jload(os.path.join(out, "issues.json"), {}) or {}
    issues = doc.get("issues", []) or []
    if not issues:
        return items
    rules = load_rules(rules_path)
    by_clause = clause_index(rules)
    matched = set()
    active_items = []
    for item in items:
        candidates = [i for i in issues if i.get("kind") == item.get("kind")]
        found = None
        if item.get("kind") in ("规范不符合项", "待确认条款"):
            found = next((i for i in candidates if i.get("clause") == item.get("id")), None)
        if found is None:
            found = next((i for i in candidates if (i.get("identity") or {}).get("source_key") ==
                          (item.get("match_key") or item.get("id"))), None)
        if found is None:
            same_title = [i for i in candidates if i.get("title") == item.get("title")]
            if len(same_title) == 1:
                found = same_title[0]
        if found is not None:
            item["issue_id"] = found.get("issue_id")
            item["issue_status"] = found.get("status")
            if found.get("status") in ("new", "open") and item.get("freshness") not in ("", "current"):
                item["issue_status"] = item.get("freshness")
            item["first_seen_commit"] = found.get("first_seen_commit", "")
            matched.add(found.get("issue_id"))
            source_name = SOURCE_ARTIFACT_OF_KIND.get(item.get("kind"), "")
            source_hashes = doc.get("source_artifact_sha256") or {}
            expected_hash = source_hashes.get(source_name, "")
            if source_name == "judgment.json" and not expected_hash:
                expected_hash = doc.get("source_judgment_sha256", "")
            current_hash = file_sha256(os.path.join(out, source_name)) if (
                source_name and file_sha256 and os.path.isfile(os.path.join(out, source_name))) else ""
            synchronized = bool(expected_hash and expected_hash == current_hash)
            if found.get("status") in ("fixed", "obsolete") and (synchronized or not item.get("verified_current", True)):
                continue  # 已同步关闭，或非当前已验证证据的旧输入，均不能重新进入整改待办。
            if found.get("status") in ("fixed", "obsolete") and not synchronized:
                # 单跑 judge 后旧 issues 可能未更新：当前活跃判定优先，不能隐藏红线/高危问题。
                item["issue_status"] = "current"
                item["note"] = (item.get("note", "") + "；issues.json 与当前 judgment 未同步，按当前判定保留").strip("；")
        else:
            item.setdefault("issue_id", "")
            item.setdefault("issue_status", item.get("freshness") if item.get("freshness") not in ("", "current") else "current")
        active_items.append(item)
    items = active_items
    # 局部初筛候选和待关闭问题不一定存在于本轮正式来源中，但必须保留为待办。
    for issue in issues:
        if issue.get("issue_id") in matched:
            continue
        if issue.get("status") != "fixed_pending" and issue.get("kind") != "新增初筛候选":
            continue
        if issue.get("status") not in ("new", "open", "fixed_pending", "reopened"):
            continue
        rule = by_clause.get(issue.get("clause")) or {}
        ev = issue.get("evidence") or {}
        items.append({
            "kind": issue.get("kind"), "severity": issue.get("severity", "pending"),
            "type": rule.get("domain") or "其它", "id": issue.get("issue_id"),
            "issue_id": issue.get("issue_id"), "issue_status": issue.get("status"),
            "first_seen_commit": issue.get("first_seen_commit", ""),
            "title": clip(issue.get("title", ""), 90),
            "basis": clip("%s %s" % (ev.get("file", ""), issue.get("basis", "")), 150),
            "action": "补充复测证据及复核人后关闭" if issue.get("status") == "fixed_pending" else "人工确认候选是否构成真实缺陷",
            "redline": bool(issue.get("redline")), "note": "来自 issues.json 生命周期台账",
        })
    items.sort(key=lambda x: (SEV_ORDER[x["severity"]], x["type"], not x["redline"], x["kind"], x["id"]))
    return items


def matrix(items):
    types = sorted({x["type"] for x in items}, key=lambda t: (min(SEV_ORDER[x["severity"]] for x in items if x["type"] == t), -sum(1 for x in items if x["type"] == t), t))
    sevs = [s for s in SEV_ORDER if any(x["severity"] == s for x in items)]
    head = "| 问题类型 | " + " | ".join(SEV_LABEL[s] for s in sevs) + " | 合计 |"
    lines = ["|---|" + "---|" * (len(sevs) + 1)]
    for t in types:
        row = [sum(1 for x in items if x["type"] == t and x["severity"] == s) for s in sevs]
        lines.append("| %s | %s | **%d** |" % (t, " | ".join(str(c) if c else "—" for c in row), sum(row)))
    total = [sum(1 for x in items if x["severity"] == s) for s in sevs]
    lines.append("| **合计** | %s | **%d** |" % (" | ".join("**%d**" % c if c else "—" for c in total), len(items)))
    return [head] + lines


def build_md(items, sources, missing, args, conclusion):
    sev_counts = {s: sum(1 for x in items if x["severity"] == s) for s in SEV_ORDER}
    redlines = sum(1 for x in items if x["redline"])
    lines = ["# 代码安全审计问题汇总（简易版）", "",
             "- 项目：%s ｜ 生成时间：%s" % (args.project or "—", utcnow()),
             "- 规范符合性结论：**%s**" % (conclusion or "未形成（judgment.json 缺失）"),
             "- 收录问题 **%d** 项：%s；其中红线 **%d** 项" % (
                 len(items), "、".join("%s %d" % (SEV_LABEL[s], sev_counts[s]) for s in SEV_ORDER if sev_counts[s]) or "无", redlines),
             "- 数据来源：%s" % ("；".join(sources) or "无"),
             "", "> 本汇总只列**需要修复和处理的问题**，按风险级别从高到低、级别内按问题类型分组；"
             "符合项与检测器原始候选不在此列（见正式报告 final_report.md 与各产物）。"
             "「待确认」表示证据不足或尚未处置，须先补证据再定级，不得视为无风险。", ""]
    lines += ["## 一、问题分布（问题类型 × 风险级别）", ""] + matrix(items) + [""]
    lines += ["## 二、问题清单（风险级别从高到低）", ""]
    if not items:
        lines += ["未收录到需要修复和处理的问题。", ""]
    cur_s = cur_t = None
    n = 0
    for x in items:
        if x["severity"] != cur_s:
            cur_s, cur_t = x["severity"], None
            lines += ["### %s风险（%d 项）" % (SEV_LABEL[cur_s], sev_counts[cur_s]), ""]
        if x["type"] != cur_t:
            cur_t = x["type"]
            lines += ["#### 问题类型：%s（%d 项）" % (cur_t, sum(1 for y in items if y["severity"] == cur_s and y["type"] == cur_t)), "",
                      "| # | 稳定问题 ID / 原编号 | 状态 | 问题 | 依据 / 位置 | 处理要求 | 红线 |", "|---|---|---|---|---|---|---|"]
        n += 1
        stable = x.get("issue_id") or x.get("id") or "—"
        original = (" / %s" % x.get("id")) if x.get("issue_id") and x.get("id") != x.get("issue_id") else ""
        lines.append("| %d | %s | %s | %s | %s | %s | %s |" % (
            n, "`%s`%s" % (stable, original), x.get("issue_status", "current"),
            "[%s] %s" % (x["kind"], x["title"]), x["basis"], x["action"],
            "**是**" if x["redline"] else "—"))
    if items:
        lines.append("")
    lines += ["## 三、说明", "",
              "1. 风险级别口径：规范不符合项取判定矩阵的最终缺陷级（含 5.2 上调）；攻击链取影响级；组件漏洞取 OSV 严重度；"
              "代码级 Bug 取 attack_paths.json 的 `severity`（未填则记未定级）；匿名透传接口未处置按高风险列出。",
              "2. 红线 = 规范 6.2 不可豁免项的不符合，必须上线前修复。",
              "3. 问题类型取规范条款所属的问题域（输入验证/认证与会话/密码学应用/数据保护/授权/供应链…）；攻击链与代码级 Bug 并入其首选条款的问题域，"
              "「问题」列以 [攻击链] / [代码级 Bug] 区分。同一缺陷可能同时体现为规范不符合项与攻击链，整改时按代码位置合并处理，验收时两边都要关闭。",
              "4. 本汇总不改变任何结论；判定依据以 judgment.json 为准。"]
    if missing:
        lines.append("5. **未收录的来源**（产物缺失）：%s；对应问题可能未进入本清单。" % "、".join(missing))
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="简易版问题汇总（风险级别 × 问题类型）")
    ap.add_argument("out", help="审计产物目录")
    ap.add_argument("--project", default="")
    ap.add_argument("--rules", default=os.path.join(os.path.dirname(HERE), "rules", "rules.json"))
    ap.add_argument("--json", dest="json_out", required=True)
    ap.add_argument("--md", dest="md_out")
    ap.add_argument("--html", dest="html_out")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    items, sources, missing = collect(args.out, args.rules)
    items = attach_issue_identity(items, args.out, args.rules)
    issues_doc = jload(os.path.join(args.out, "issues.json"))
    if issues_doc:
        sources.append("问题生命周期台账 %d 条" % len(issues_doc.get("issues", [])))
    else:
        missing.append("issues.json（无法附加稳定问题ID与生命周期）")
    jd = jload(os.path.join(args.out, "judgment.json")) or {}
    conclusion = (jd.get("conclusion") or {}).get("verdict")
    md = build_md(items, sources, missing, args, conclusion)
    doc = {"schema": "code-audit/summary/v1", "generated_at": utcnow(), "project": args.project,
           "conclusion": conclusion, "sources": sources, "missing_sources": missing,
           "severity_counts": {s: sum(1 for x in items if x["severity"] == s) for s in SEV_ORDER},
           "redline_count": sum(1 for x in items if x["redline"]), "items": items}
    with open(args.json_out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(md)
    if args.html_out and md_to_html:
        with open(args.html_out, "w", encoding="utf-8") as fh:
            fh.write(md_to_html(md, "代码安全审计问题汇总（简易版） - %s" % (args.project or "项目")))
    if not args.quiet:
        print("简易汇总：%d 项问题（%s）" % (len(items), "、".join(
            "%s %d" % (SEV_LABEL[s], n) for s, n in doc["severity_counts"].items() if n) or "无"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
