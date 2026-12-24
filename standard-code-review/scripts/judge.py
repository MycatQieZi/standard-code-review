#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""代码审计判定器（单一汇合点）。

职责：把 audit_engine.py 的 findings 聚合成「逐条符合性判定 + a 方案两层结论」。
边界：
- 只判定不复查代码；不修改 findings（人工判定通过外部 overrides 注入）。
- 规范符合性结论（三态 + 红线否决）是唯一权威结论。
- 合规度/风险指数是实现层度量，只进趋势看板，不决定结论与门禁（a 方案已锁定 2026-12-16）。
- 未执行项不得计入「符合」；未人工确认的 detected 不得升级为不符合（证据导向）。

输入：audit_engine.py 的 findings.json
可选：--overrides JSON，人工判定覆盖，格式见 references/judgment-guide.md
输出：judgment.json（判定矩阵 + 结论 + 趋势指标）
零依赖，Python 3.8+。
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

STATUS_TO_VERDICT = {
    "detected": "待人工确认",
    "not_found": "待人工确认",
    "not_executed": "未执行",
    "manual_required": "待人工确认",
}
SEV_UP = {"low": 1, "medium": 2, "high": 3}
SEV_WEIGHT = {"high": 10, "medium": 4, "low": 1}


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def load_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_json_or_inline(s):
    """接受文件路径或直接的内联 JSON 字符串。"""
    if not s:
        return {}
    stripped = s.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        return json.loads(stripped)
    return load_json(s)


def severity_uplift(base, context):
    """规范 5.2：敏感个人信息/重要数据/三级系统 → 上调一级；高为上限，不自造级别。"""
    s = base
    if context.get("sensitive_personal") or context.get("important_data") or context.get("level3"):
        idx = min(SEV_UP.get(s, 1) + 1, 3)
        for k, v in SEV_UP.items():
            if v == idx:
                return k
    return s


def has_evidence(override):
    """人工判定的证据位置：非空字符串或非空列表（如 "UserServiceImpl.java:1068" / ["a.py:12","网关记录#3"]）。"""
    ev = (override or {}).get("evidence")
    if isinstance(ev, list):
        return any(str(x).strip() for x in ev)
    return bool(str(ev or "").strip())


def check_override(override, waivable, lenient=False):
    """人工判定准入校验（审计标准化）。

    - 「符合」必须附 evidence（文件:行 / 文档编号），否则不采信 → 待人工确认。
      工具未命中不能直接当符合，人工说符合同样要给出「看过哪里」。
    - 「不适用」必须有实质理由（≥ 6 字且不是默认文案）。
    - 「不符合」必须写 severity（high/medium/low）；缺省回落到规则基础级并记录告警。
    - waived=true 必须附 waiver_ref（书面豁免编号），否则豁免不生效。
    lenient=True 时只记录告警、不改变判定（兼容旧版 overrides）。
    返回 (override', warnings)。warnings 为空表示通过。
    """
    ov = dict(override or {})
    warns = []
    v = ov.get("verdict")
    reason = (ov.get("reason") or "").strip()
    if v == "符合" and not has_evidence(ov):
        warns.append("「符合」判定缺少 evidence（证据位置），不予采信")
        if not lenient:
            ov["verdict"] = "待人工确认"
    if v == "不适用" and len(reason) < 6:
        warns.append("「不适用」判定缺少实质理由")
        if not lenient:
            ov["verdict"] = "待人工确认"
    if v == "不符合":
        if ov.get("severity") not in ("high", "medium", "low"):
            warns.append("「不符合」未写 severity，按规则基础级处理")
        if not reason:
            warns.append("「不符合」未写 reason")
    if ov.get("waived"):
        if not waivable:
            pass  # 由主流程按规范 6.2 判「豁免无效」，这里不重复
        elif not str(ov.get("waiver_ref") or "").strip():
            warns.append("waived=true 但缺少 waiver_ref（书面豁免编号），豁免不生效")
            if not lenient:
                ov["waived"] = False
    return ov, warns


def judge_rule(rule_id, findings, override, waivable=True, lenient=False):
    """单一汇合点：所有 finding 先定级再合并；返回单条规则的判定。"""
    fs = [f for f in findings if f["rule_id"] == rule_id]
    if not fs:
        return {"verdict": "未执行", "severity": None, "reason": "无检测记录"}

    any_not_exec = any(f["status"] == "not_executed" for f in fs)
    detected = [f for f in fs if f["status"] == "detected"]

    # 人工 overrides 优先（证据与结论分离：人工才是结论写入者），但须通过准入校验
    if override:
        override, warns = check_override(override, waivable, lenient)
        verdict = override.get("verdict")
        if verdict not in ("符合", "不符合", "不适用"):
            verdict = "待人工确认"
        severity = override.get("severity")
        if verdict == "不符合" and severity not in ("high", "medium", "low"):
            severity = detected[0].get("severity_base") if detected else fs[0].get("severity_base")
        res = {
            "verdict": verdict,
            "severity": severity if verdict == "不符合" else None,
            "reason": override.get("reason") or "人工判定",
            "waived": bool(override.get("waived")) and verdict == "不符合",
        }
        if override.get("evidence"):
            res["evidence"] = override.get("evidence")
        if override.get("waiver_ref"):
            res["waiver_ref"] = override.get("waiver_ref")
        if warns:
            res["override_warnings"] = warns
            if verdict == "待人工确认" and warns:
                res["reason"] = "人工判定未通过准入校验（%s）；原理由：%s" % ("；".join(warns), res["reason"])
        return res

    if detected:
        return {
            "verdict": "待人工确认",
            "severity": detected[0].get("severity_base"),
            "reason": "存在 %d 处工具初筛命中，须人工核实后定级（规范3.2）" % len(detected),
            "finding_ids": [f["finding_id"] for f in detected],
        }
    if any_not_exec and not any(f["status"] == "not_found" for f in fs):
        return {"verdict": "未执行", "severity": None,
                "reason": "该规则未能执行，不得记为符合（未执行要落盘）"}
    return {"verdict": "待人工确认", "severity": None,
            "reason": "工具未命中；未命中不等于符合，须人工复核 SEMI/MANUAL 维度"}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="代码审计判定器（定性结论为准 + 分数仅趋势）")
    ap.add_argument("findings_json", help="audit_engine.py 产出的 findings.json")
    ap.add_argument("--overrides", help="人工判定 JSON（{rule_id: {verdict,severity,reason,waived}}）")
    ap.add_argument("--context", default="", help="上调上下文 JSON，如 {\"level3\":true}")
    ap.add_argument("--json", dest="out", required=True, help="输出 judgment.json")
    ap.add_argument("--md", dest="md_out", help="输出判定矩阵 Markdown")
    ap.add_argument("--lenient", action="store_true",
                    help="宽松模式：人工判定缺 evidence/理由只告警不降级（兼容旧版 overrides；默认严格）")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    findings_doc = load_json(args.findings_json)
    findings = findings_doc["findings"]
    rules_meta = findings_doc["meta"]
    overrides_all = load_json(args.overrides) if args.overrides else {}
    # 下划线开头的键是复核过程声明（_review 复核范围 / _endpoints 匿名接口处置），不参与判定
    overrides = {k: v for k, v in overrides_all.items() if not k.startswith("_")}
    context = load_json_or_inline(args.context)

    # 按 rule_id 聚合（同一规则多条 finding → 单条判定）
    rule_ids = []
    for f in findings:
        if f["rule_id"] not in rule_ids:
            rule_ids.append(f["rule_id"])

    matrix = []
    for rid in rule_ids:
        fs = [f for f in findings if f["rule_id"] == rid]
        base = fs[0]
        res = judge_rule(rid, fs, overrides.get(rid), waivable=bool(base.get("waivable")), lenient=args.lenient)
        res.update({
            "rule_id": rid,
            "clause": base["clause"],
            "title": base["title"],
            "level": base["level"],
            "automation": base["automation"],
            "waivable": base["waivable"],
            "source_ref": base["source_ref"],
            "severity_base": base["severity_base"],
        })
        if res.get("severity"):
            res["severity_final"] = severity_uplift(res["severity"], context)
        else:
            res["severity_final"] = None
        matrix.append(res)

    # ---- 定性结论（唯一权威）：三态 + 红线否决 + 豁免（规范 5.1、6.2）----
    not_confirmed = [m for m in matrix if m["verdict"] in ("待人工确认", "未执行")]
    nonconform = [m for m in matrix if m["verdict"] == "不符合"]
    # 6.2：不可豁免项（强制性法规/等保、个人信息、重要数据、密钥与密码应用）即使声明豁免也无效 → 仍是红线
    redline_fail = [m for m in nonconform if not m["waivable"]]
    invalid_waivers = [m for m in redline_fail if m.get("waived")]
    waived_ok = [m for m in nonconform if m["waivable"] and m.get("waived")]
    na = [m for m in matrix if m["verdict"] == "不适用"]
    conform = [m for m in matrix if m["verdict"] == "符合"]

    if redline_fail:
        conclusion = "不通过"
        conclusion_reason = "红线项（不可豁免）不符合：%s" % ", ".join(m["clause"] for m in redline_fail)
    elif nonconform:
        conclusion = "有条件通过"
        conclusion_reason = "存在 %d 项不符合，须限期整改并复测%s" % (
            len(nonconform),
            "（其中 %d 项已获书面豁免，须附残余风险接受说明与责任人签字）" % len(waived_ok) if waived_ok else "")
    elif not_confirmed:
        conclusion = "未能形成结论"
        conclusion_reason = "%d 项待人工确认或未执行，不得写通过" % len(not_confirmed)
    else:
        conclusion = "通过"
        conclusion_reason = "适用项均判定为符合或不适用（不适用均有理由）"

    # ---- 实现层度量（仅趋势，非规范评分）----
    applicable = [m for m in matrix if m["verdict"] != "不适用"]
    denom = len(applicable)
    compliance = round(100.0 * len(conform) / denom, 1) if denom else 0.0
    risk = sum(SEV_WEIGHT.get(m["severity_final"], 0)
               for m in matrix if m["verdict"] == "不符合")

    result = {
        "meta": {
            "generated_at": utcnow(),
            "rules_version": rules_meta.get("rules_version"),
            "context": context,
            "override_mode": "lenient" if args.lenient else "strict",
            "review_scope": (overrides_all.get("_review") or {}),
            "endpoint_dispositions": (overrides_all.get("_endpoints") or {}),
            "audit_mode": rules_meta.get("audit_mode", "full"),
            "baseline_commit": rules_meta.get("baseline_commit", ""),
            "target_commit": rules_meta.get("target_commit", ""),
            "finding_scope": rules_meta.get("scope", "full"),
            "boundary": "规范符合性结论为准；合规度/风险指数为实现层趋势度量，非规范评分，不决定结论与门禁",
        },
        "override_warnings": ["%s：%s" % (m["rule_id"], w) for m in matrix for w in m.get("override_warnings", [])],
        "conclusion": {
            "verdict": conclusion,
            "reason": conclusion_reason,
            "redline_failures": [m["rule_id"] for m in redline_fail],
            "invalid_waivers": [m["rule_id"] for m in invalid_waivers],
            "waived": [m["rule_id"] for m in waived_ok],
            "nonconform_count": len(nonconform),
            "pending_count": len(not_confirmed),
        },
        "trend_metrics": {
            "compliance_pct": compliance,
            "risk_index": risk,
            "note": "实现层度量，仅供趋势看板；不得对外称合规评分/认证",
        },
        "verdict_counts": {
            "符合": len(conform), "不符合": len(nonconform),
            "不适用": len(na),
            "待人工确认": sum(1 for m in matrix if m["verdict"] == "待人工确认"),
            "未执行": sum(1 for m in matrix if m["verdict"] == "未执行"),
        },
        "matrix": matrix,
    }

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        lines = ["# 判定矩阵", "",
                 "**规范符合性结论：%s** —— %s" % (conclusion, conclusion_reason), "",
                 "> 合规度 %.1f%% / 风险指数 %d 为**实现层趋势度量**，非规范评分，不决定结论。" % (compliance, risk), "",
                 "| 规则 | 条款 | 要求 | 判定 | 级别 | 最终缺陷级 | 依据 | 人工证据 |",
                 "|---|---|---|---|---|---|---|---|"]
        for m in matrix:
            ev = m.get("evidence")
            ev_s = "；".join(ev) if isinstance(ev, list) else (ev or "—")
            lines.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
                m["rule_id"], m["clause"], m["title"], m["verdict"],
                m["level"], m.get("severity_final") or "-", "; ".join(m["source_ref"]), ev_s))
        if result["override_warnings"]:
            lines += ["", "> **人工判定准入告警**（%d 条，须补齐后重跑 judge）：" % len(result["override_warnings"])]
            lines += ["- %s" % w for w in result["override_warnings"]]
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
    if not args.quiet:
        print("结论：%s（%s）" % (conclusion, conclusion_reason))
        print("三态分布：%s" % result["verdict_counts"])
        print("趋势(非规范)：合规度 %.1f%% / 风险指数 %d" % (compliance, risk))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
