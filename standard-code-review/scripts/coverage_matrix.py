#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""覆盖账本（coverage ledger）：把「检测了什么、漏了什么」写进最终报告。

输入：覆盖方案 taxonomy（缺陷类 D01–D15）+ 本次审计产物
      （findings.json / judgment.json / auth_coverage.json / exposure.json / mechanism.json / redteam.json）
输出：coverage.json / coverage.md —— 每一类缺陷的检测状态、命中与缺口声明。

状态定义：
- covered  ：有结构化检测器且本次已执行产出（可能 0 命中，但手段存在且已跑）
- partial  ：无专用检测器，仅靠规范规则初筛 + 人工判定（命中质量依赖规则与人工）
- gap      ：既无规范条款也无检测器，只能靠人工/红队发现（必须在报告中声明）
- not_run  ：有检测器但本次未产出结果（不得计为已覆盖）

边界：只读汇总，不产生新的合规判定。零依赖，Python 3.8+。
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TAXONOMY = os.path.join(HERE, "..", "rules", "taxonomy.json")

STATUS_LABEL = {"covered": "已覆盖（检测器已执行）", "partial": "部分覆盖（仅规则/人工初筛）",
                "gap": "缺口（无条款、无检测器）", "not_run": "未执行（检测器无产物）"}


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def jload(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


# ---------------------------------------------------------------- 检测器命中
def load_auth(out):
    d = jload(os.path.join(out, "auth_coverage.json"))
    if not d:
        return {"ok": False, "hits": 0, "detail": "auth_coverage.json 缺失", "risk": []}
    st = d.get("stats", {})
    anon_fwd = st.get("anonymous_forward", 0)
    risk = []
    for e in (d.get("endpoints") or []):
        if str(e.get("auth", "")).startswith("无鉴权") and e.get("forward"):
            risk.append("%s %s（%s:%s）" % (e.get("method", ""), e.get("path", ""), e.get("file", ""), e.get("line", 0)))
    return {"ok": True, "hits": st.get("anonymous", 0),
            "detail": "接口 %s 个；匿名 %s 个，透传 %s 个，匿名且透传 %s 个" % (
                st.get("endpoints", 0), st.get("anonymous", 0), st.get("forward", 0), anon_fwd),
            "risk": risk}


def load_exposure(out):
    d = jload(os.path.join(out, "exposure.json"))
    if not d:
        return {"ok": False, "hits": 0, "detail": "exposure.json 缺失", "risk": []}
    st = d.get("stats", {})
    return {"ok": True, "hits": len(d.get("items") or []),
            "detail": "；".join("%s %d" % (k, v) for k, v in sorted(st.items(), key=lambda kv: -kv[1])) or "无命中",
            "risk": []}


def load_mechanism(out):
    d = jload(os.path.join(out, "mechanism.json"))
    if not d:
        return {"ok": False, "hits": 0, "detail": "mechanism.json 缺失", "risk": []}
    st = d.get("stats", {})
    risk = ["%s %s：%s" % (c["id"], c["name"], c["why"]) for c in (d.get("checks") or [])
            if c.get("status") in ("risk", "low")]
    return {"ok": True, "hits": st.get("risk", 0) + st.get("low", 0),
            "detail": "风险 %s ｜ 未见异常 %s ｜ 未确认 %s ｜ 提示 %s" % (
                st.get("risk", 0), st.get("ok", 0), st.get("unknown", 0), st.get("low", 0)),
            "risk": risk}


def load_identity(out):
    d = jload(os.path.join(out, "identity.json"))
    if not d:
        return {"ok": False, "hits": 0, "detail": "identity.json 缺失", "risk": []}
    st = d.get("stats", {})
    risk = ["%s:%d [%s] %s" % (x["file"].split("/")[-1], x["line"], x["status"], x["why"])
            for x in (d.get("findings") or []) if x.get("status") == "unbound"][:10]
    return {"ok": True, "hits": st.get("unbound", 0),
            "detail": "方法 %s 个；未绑定候选 %s，有上下文但字段仍被用 %s，已比对 %s" % (
                st.get("methods_with_request_identity", 0), st.get("unbound", 0),
                st.get("context_available", 0), st.get("bound", 0)), "risk": risk}


def load_sinks(out):
    d = jload(os.path.join(out, "sinks.json"))
    if not d:
        return {"ok": False, "hits": 0, "detail": "sinks.json 缺失", "risk": []}
    st = d.get("stats", {})
    return {"ok": True, "hits": st.get("total", 0),
            "detail": "候选 %s 条（参数直达 %s）；%s" % (
                st.get("total", 0), st.get("param_reachable", 0),
                "；".join("%s %d" % (k, v) for k, v in (st.get("by_category") or {}).items()) or "无"),
            "risk": []}


def load_deps(out):
    d = jload(os.path.join(out, "deps_tree.json"))
    if not d:
        return {"ok": False, "hits": 0, "detail": "deps_tree.json 缺失", "risk": []}
    ok = d.get("status") == "done"
    st = d.get("stats", {})
    detail = ("已解析组件 %s（传递 %s）" % (st.get("components", 0), st.get("transitive", 0)) if ok
              else "未执行：%s；stack 中未解析版本 %s 个" % (d.get("reason") or "无依赖树", st.get("unresolved_from_stack", 0)))
    return {"ok": ok, "hits": st.get("transitive", 0) if ok else 0,
            "detail": detail, "risk": []}


def load_history(out):
    d = jload(os.path.join(out, "history_secrets.json"))
    if not d:
        return {"ok": False, "hits": 0, "detail": "history_secrets.json 缺失", "risk": []}
    ok = d.get("status") == "done"
    st = d.get("stats", {})
    detail = ("扫描提交 %s，命中 %s" % (st.get("commits_scanned", 0), st.get("hits", 0)) if ok
              else "未执行：%s" % (d.get("reason") or "无 git 历史"))
    return {"ok": ok, "hits": st.get("hits", 0) if ok else 0, "detail": detail, "risk": []}


def load_gateway(out):
    d = jload(os.path.join(out, "gateway.json"))
    if not d:
        return {"ok": False, "hits": 0, "detail": "gateway.json 缺失", "risk": []}
    st = d.get("stats", {})
    detail = ("配置证据 %s 条（网关鉴权 %s，限流 %s，路由 %s）" % (
        st.get("evidences", 0), "有" if st.get("gateway_auth") else "未见",
        "有" if st.get("rate_limit") else "未见", st.get("route_entries", 0))
        if st.get("evidences") else "未发现网关/WAF 配置证据：匿名入口对外可达性不可判")
    return {"ok": True, "hits": st.get("evidences", 0), "detail": detail, "risk": []}


def load_bug_scan(out):
    d = jload(os.path.join(out, "bug_scan.json"))
    if not d:
        return {"ok": False, "hits": 0, "detail": "bug_scan.json 缺失", "risk": []}
    st = d.get("stats", {})
    risk = ["%s %s（%s:%d）" % (f["id"], f["type"], f["file"].split("/")[-1], f["line"])
            for f in (d.get("findings") or []) if f.get("confidence") == "高"][:10]
    return {"ok": True, "hits": st.get("total_bugs", 0),
            "detail": "扫描文件 %s，检出缺陷 %s；按类型：%s" % (
                st.get("files_scanned", 0), st.get("total_bugs", 0),
                "；".join("%s %d" % (k, v) for k, v in (st.get("by_type") or {}).items()) or "无"),
            "risk": risk}


def load_biz_logic(out):
    d = jload(os.path.join(out, "biz_logic.json"))
    if not d:
        return {"ok": False, "hits": 0, "detail": "biz_logic.json 缺失", "risk": []}
    st = d.get("stats", {})
    return {"ok": True, "hits": st.get("total_checks", 0),
            "detail": "扫描方法 %s，命中业务域 %s，检查项 %s（高风险 %s）" % (
                st.get("methods_scanned", 0), st.get("domains_matched", 0),
                st.get("total_checks", 0), st.get("high_risk_checks", 0)),
            "risk": []}


def load_response_leak(out):
    d = jload(os.path.join(out, "response_leak.json"))
    if not d:
        return {"ok": False, "hits": 0, "detail": "response_leak.json 缺失", "risk": []}
    st = d.get("stats", {})
    risk = ["%s %s（%s:%d）" % (f["id"], f["type"], f["file"].split("/")[-1], f["line"])
            for f in (d.get("findings") or []) if f.get("confidence") == "高"][:10]
    return {"ok": True, "hits": st.get("total_leaks", 0),
            "detail": "扫描文件 %s，检出泄露风险 %s；按类型：%s" % (
                st.get("files_scanned", 0), st.get("total_leaks", 0),
                "；".join("%s %d" % (k, v) for k, v in (st.get("by_type") or {}).items()) or "无"),
            "risk": risk}


DET_LOADERS = {"auth_coverage": load_auth, "exposure_scan": load_exposure, "mechanism_checks": load_mechanism,
               "identity_flow": load_identity, "sink_scan": load_sinks, "deps_resolve": load_deps,
               "history_secrets": load_history, "gateway_evidence": load_gateway,
               "bug_scan": load_bug_scan, "biz_logic_checklist": load_biz_logic,
               "response_leak_scan": load_response_leak}


def main():
    ap = argparse.ArgumentParser(description="生成检测能力覆盖账本（读 taxonomy + 审计产物）")
    ap.add_argument("out_dir", help="审计产物目录（含 findings.json / judgment.json 等）")
    ap.add_argument("--taxonomy", default=DEFAULT_TAXONOMY, help="缺陷类定义 taxonomy.json")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--md", dest="md_out")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    out = os.path.abspath(args.out_dir)
    tax = jload(args.taxonomy)
    if not tax:
        print("无法读取 taxonomy：%s" % args.taxonomy, file=sys.stderr)
        return 1
    findings = (jload(os.path.join(out, "findings.json")) or {}).get("findings", [])
    judgment = jload(os.path.join(out, "judgment.json")) or {}
    matrix = judgment.get("matrix", [])
    redteam = jload(os.path.join(out, "redteam.json")) or {}
    paths = [p for p in redteam.get("paths", []) if p.get("confidence") == "已证实"]

    # 规则命中按条款聚合
    by_clause = {}
    for f in findings:
        cl = f.get("clause")
        if not cl:
            continue
        g = by_clause.setdefault(cl, {"detected": 0, "manual_required": 0, "not_found": 0})
        st = f.get("status", "")
        if st in g:
            g[st] += 1
    verdict_by_clause = {}
    for m in matrix:
        cl = m.get("clause")
        if not cl:
            continue
        verdict_by_clause.setdefault(cl, []).append(m.get("verdict"))

    det_cache = {}
    det_meta = {}
    for name, loader in DET_LOADERS.items():
        det_cache[name] = loader(out)
        det_meta[name] = {"name": name, "artifact": (tax.get("detector_artifacts", {}).get(name) or ["?"])[0],
                          "desc": tax.get("detector_desc", {}).get(name, ""), "ok": det_cache[name]["ok"],
                          "hits": det_cache[name]["hits"], "detail": det_cache[name]["detail"]}

    classes, gaps = [], []
    stats = {"total": 0, "covered": 0, "partial": 0, "gap": 0, "not_run": 0}
    for c in tax.get("classes", []):
        stats["total"] += 1
        cls_clauses = c.get("clauses") or []
        cls_rules = c.get("rules") or []
        dets = c.get("detectors") or []
        det_res = [dict(det_cache[d], name=d) for d in dets if d in det_cache]
        det_hits = sum(r["hits"] for r in det_res)
        det_ok = bool(det_res) and all(r["ok"] for r in det_res)
        det_some = any(r["ok"] for r in det_res)

        rule_detected = sum(by_clause.get(cl, {}).get("detected", 0) for cl in cls_rules)
        rule_manual = sum(by_clause.get(cl, {}).get("manual_required", 0) for cl in cls_rules)
        verdicts = []
        for cl in cls_clauses:
            verdicts.extend(verdict_by_clause.get(cl, []))
        nonconform = sum(1 for v in verdicts if v == "不符合")
        pending = sum(1 for v in verdicts if v in ("待人工确认", "未执行"))
        confirmed_paths = [p.get("id") for p in paths
                           if set(p.get("rule_refs") or []) & set(cls_clauses + cls_rules)]

        if dets:
            if det_ok:
                status = "covered"
            elif det_some:
                status = "partial"
            else:
                status = "not_run"
        elif cls_rules or cls_clauses:
            status = "partial"
        else:
            status = "gap"
        stats[status] += 1

        if status == "covered":
            why = "已由检测器 %s 执行（%s）；规则初筛命中 %d，判定不符合 %d" % (
                "、".join(dets), "；".join(r["detail"] for r in det_res), rule_detected, nonconform)
            advice = "保持检测器随版本回归；检出项须人工复核后写入 overrides"
        elif status == "partial" and dets:
            bad = [r for r in det_res if not r["ok"]]
            why = "检测器部分未执行（%s）：%s；仍以规则/人工初筛为准（命中 %d，不符合 %d）" % (
                "、".join("%s（%s）" % (r["name"], r["detail"]) for r in bad), "；".join(
                    r["detail"] for r in det_res if r["ok"]), rule_detected, nonconform)
            advice = "补齐未执行检测器的前置条件（依赖树/仓库历史）后重跑；未执行部分不得视为已覆盖"
        elif status == "partial":
            why = "无专用检测器：仅靠规范条款 %s 的规则初筛（命中 %d）+ 人工判定（不符合 %d / 待确认 %d）" % (
                "、".join(cls_clauses or cls_rules) or "—", rule_detected, nonconform, pending)
            advice = "按覆盖方案补齐专用检测器（P1/P2），补齐前该类的「未命中」不得解读为「不存在」"
        elif status == "not_run":
            why = "已有检测器 %s 但本次未产出结果，不得计为已覆盖" % "、".join(dets)
            advice = "重跑对应检测器后再出具结论"
        else:
            why = "规范无对应条款、也无自动检测器，完全依赖人工审查/红队推演"
            advice = "人工补充审查清单，或列入覆盖方案后续路线"

        row = {"id": c.get("id"), "name": c.get("name"), "top10": c.get("top10") or [],
               "asvs": c.get("asvs") or [], "clauses": cls_clauses, "rules": c.get("rules") or [],
               "layer": c.get("layer"), "detectors": dets, "status": status,
               "detector_hits": det_hits, "rule_detected": rule_detected, "nonconform": nonconform,
               "pending": pending, "confirmed_paths": confirmed_paths, "why": why, "advice": advice}
        classes.append(row)
        if status in ("gap", "partial", "not_run"):
            gaps.append({"id": row["id"], "name": row["name"], "status": status, "why": why, "advice": advice})

    doc = {
        "meta": {"out_dir": out, "generated_at": utcnow(), "taxonomy_version": tax.get("version", "—"),
                 "note": "覆盖账本只说明「检测手段与缺口」，不构成合规判定；gap/partial 类的未命中不等于不存在"},
        "stats": stats,
        "detectors": list(det_meta.values()),
        "classes": classes,
        "gaps": gaps,
    }
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(render_md(doc))
    if not args.quiet:
        print("覆盖账本：共 %d 类 ｜ 已覆盖 %d ｜ 部分覆盖 %d ｜ 缺口 %d ｜ 未执行 %d" % (
            stats["total"], stats["covered"], stats["partial"], stats["gap"], stats["not_run"]))
    return 0


def render_md(doc):
    st = doc["stats"]
    lines = ["# 检测能力覆盖账本", "",
             "- 产物目录：%s" % doc["meta"]["out_dir"],
             "- 生成时间：%s ｜ 缺陷类定义版本：%s" % (doc["meta"]["generated_at"], doc["meta"]["taxonomy_version"]),
             "- 统计：共 %d 类 ｜ 已覆盖 %d ｜ 部分覆盖 %d ｜ 缺口 %d ｜ 未执行 %d" % (
                 st["total"], st["covered"], st["partial"], st["gap"], st["not_run"]),
             "",
             "| 编号 | 缺陷类 | Top10 | ASVS | 规范条款 | 层级 | 检测器 | 检测器命中 | 规则命中 | 判定不符合 | 状态 |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for c in doc["classes"]:
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %d | %d | %d | %s |" % (
            c["id"], c["name"], ", ".join(c["top10"]) or "—", ", ".join(c["asvs"]) or "—",
            "、".join(c["clauses"]) or "—", c["layer"] or "—",
            "、".join(c["detectors"]) or "—", c["detector_hits"], c["rule_detected"], c["nonconform"],
            STATUS_LABEL.get(c["status"], c["status"])))
    lines += ["", "## 检测器执行情况", "", "| 检测器 | 说明 | 本次状态 | 命中 | 明细 |", "|---|---|---|---|---|"]
    for d in doc["detectors"]:
        lines.append("| %s | %s | %s | %d | %s |" % (
            d["name"], d["desc"], "已执行" if d["ok"] else "无产物", d["hits"], d["detail"].replace("|", "/")))
    lines += ["", "## 覆盖缺口声明", "",
              "以下缺陷类**不能仅凭“规则未命中”认定不存在**，须结合人工审查或红队推演：", ""]
    if doc["gaps"]:
        lines += ["| 编号 | 缺陷类 | 状态 | 说明 | 补位要求 |", "|---|---|---|---|---|"]
        for g in doc["gaps"]:
            lines.append("| %s | %s | %s | %s | %s |" % (
                g["id"], g["name"], STATUS_LABEL.get(g["status"], g["status"]),
                g["why"].replace("|", "/"), g["advice"].replace("|", "/")))
        lines.append("")
    else:
        lines += ["无缺口（全部缺陷类均有已执行的结构化检测器）。", ""]
    lines += ["> 覆盖账本只说明「检测手段与缺口」，不产生新的合规判定；已覆盖类的未命中同样不等于不存在（需人工复核 SEMI/MANUAL 维度）。", ""]
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
