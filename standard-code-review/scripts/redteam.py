#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""攻击者视角审视（攻击者视角第 2 步）：校验证据 → 生成红队推演报告。

输入：人工/Agent 撰写的 attack_paths.json（攻击链 + 代码级 Bug），格式见
      references/redteam-guide.md；可选 surface.json、judgment.json。

本环节的硬约束：
1. 不产生新的合规判定。结论仍以 audit_engine → judge 的判定矩阵为准。
2. 每条攻击链/缺陷必须带「代码位置」；已证实还须绑定当前版本、复核人及代码片段指纹。
3. 引用的规范条款必须存在于规则库，否则标「条款不存在」并移出正式清单。
4. 只读：不改代码、不生成可执行攻击载荷、不请求目标系统。
5. 已证实的攻击链要回写 overrides.json 重新 judge，才能改判定结论（回写映射表给出口）。
6. 历史继承、证据过期和检测冲突只进入待复核，不得冒充本轮静态已证实；动态验证不执行。

零依赖，Python 3.8+。
"""
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

CONF = {"已证实", "待验证"}
DIFF = {"低": 1, "中": 2, "高": 3}
IMPACT = {"高": 3, "中": 2, "低": 1}
DIFF_ALIAS = {"low": "低", "medium": "中", "high": "高", "高": "高", "中": "中", "低": "低"}
CONF_ALIAS = {"confirmed": "已证实", "verified": "已证实", "pending": "待验证",
              "已证实": "已证实", "待验证": "待验证"}
BUG_TYPES = ["认证/权限逻辑", "加密/凭据", "输入校验", "空指针/越界", "并发/线程安全",
             "资源泄漏", "异常吞噬", "业务逻辑", "配置/默认值", "其他"]
CURRENT = "current"


def stable_hash(value):
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def norm_snippet(value):
    """仅统一换行符；缩进、字面量空白和 Python 语义全部原样参与指纹。"""
    return str(value or "").replace("\r\n", "\n").replace("\r", "\n").strip("\n")


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def load(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def read_lines(root, relpath):
    """读取项目内文本行；不存在或越界返回 None。"""
    if not relpath:
        return None
    full = os.path.abspath(os.path.join(root, relpath))
    root_abs = os.path.abspath(root)
    if not (full == root_abs or full.startswith(root_abs + os.sep)):
        return None
    if not os.path.isfile(full):
        return None
    try:
        with open(full, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read().splitlines()
    except OSError:
        return None


def file_lines(root, relpath):
    """返回文件行数；不存在或越界返回 None。限制在 root 内。"""
    lines = read_lines(root, relpath)
    return len(lines) if lines is not None else None


def check_ev(root, ev, require_fingerprint=False, check_content=True):
    """校验一个证据锚点；返回问题列表（空 = 通过）。"""
    problems = []
    if not isinstance(ev, dict):
        return ["证据格式非法"]
    f, ln = ev.get("file"), ev.get("line")
    if not f:
        problems.append("缺 file")
    if ln is None:
        problems.append("缺 line")
    if problems:
        return problems
    try:
        ln = int(ln)
    except (TypeError, ValueError):
        return ["line 非整数"]
    lines = read_lines(root, f)
    if lines is None:
        return ["文件不存在"]
    n = len(lines)
    if ln < 1 or ln > n:
        return ["行号越界（该文件共 %d 行）" % n]
    if not check_content:
        return []
    expected = str(ev.get("snippet_sha256") or "").strip()
    if not expected and ev.get("snippet"):
        expected = stable_hash(norm_snippet(ev.get("snippet")))
    if not expected:
        return ["已证实证据缺 snippet 或 snippet_sha256"] if require_fingerprint else []
    try:
        end = int(ev.get("end_line") or ln)
    except (TypeError, ValueError):
        return ["end_line 非整数"]
    width = end - ln + 1
    if end < ln or end > n or width > 200:
        return ["证据行范围非法（单段最多 200 行）"]

    def snippet_at(start):
        return "\n".join(lines[start - 1:start - 1 + width])

    current = snippet_at(ln)
    matches = []
    if stable_hash(norm_snippet(current)) != expected:
        # 行号可随代码移动；只有全文件唯一匹配才允许重定位。
        matches = [idx for idx in range(1, n - width + 2)
                   if stable_hash(norm_snippet(snippet_at(idx))) == expected]
        if not matches:
            return ["证据片段已变化，无法确认原语义"]
        if len(matches) > 1:
            return ["证据片段多处匹配，无法唯一定位"]
        ev["original_line"] = ln
        ln = matches[0]
        ev["line"] = ln
        ev["end_line"] = ln + width - 1
        ev["anchor_relocated"] = True
        current = snippet_at(ln)
    ev["snippet"] = current
    ev["snippet_sha256"] = expected
    ev["end_line"] = ln + width - 1
    full = os.path.abspath(os.path.join(root, f))
    try:
        with open(full, "rb") as fh:
            ev["current_blob_sha256"] = hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        pass
    if ev.get("blob_sha256") and ev.get("blob_sha256") != ev.get("current_blob_sha256"):
        ev["blob_changed"] = True
    return []


def collect_evidence(item):
    evs = []
    if isinstance(item.get("evidence"), dict):
        evs.append(item["evidence"])
    elif isinstance(item.get("evidence"), list):
        evs.extend(item["evidence"])
    for st in item.get("steps", []) or []:
        if isinstance(st, dict):
            e = st.get("evidence")
            if isinstance(e, list):
                evs.extend(e)
            elif isinstance(e, dict):
                evs.append(e)
    return evs


def canonical_evidence(value):
    rows = value if isinstance(value, list) else [value]
    result = []
    for ev in rows:
        if not isinstance(ev, dict):
            continue
        snippet_hash = ev.get("snippet_sha256") or (
            stable_hash(norm_snippet(ev.get("snippet"))) if ev.get("snippet") else "")
        result.append({"file": ev.get("file", ""), "symbol": ev.get("symbol", ""),
                       "claim": ev.get("claim", ""), "snippet_sha256": snippet_hash})
    return result


def item_chain_hash(item):
    # 行号、当前 blob hash、重定位标记属于运行期定位信息，不参与人工复核内容指纹。
    fields = ("id", "title", "goal", "prerequisites", "claims", "impact", "difficulty",
              "impact_level", "confidence", "severity", "rule_refs", "why", "trigger", "type")
    data = {k: item.get(k) for k in fields if k in item}
    data["steps"] = [{"action": st.get("action", ""), "evidence": canonical_evidence(st.get("evidence"))}
                     for st in item.get("steps", []) or [] if isinstance(st, dict)]
    if item.get("evidence") is not None:
        data["evidence"] = canonical_evidence(item.get("evidence"))
    if item.get("file"):
        data["evidence"] = canonical_evidence(item)
    return stable_hash(data)


def binding_state(item, context):
    """返回证据新鲜度与待复核原因；自动发现的旧输入永远不能成为本轮证实。"""
    meta = context.get("input_meta") or {}
    review = item.get("review") or {}
    if context.get("auto_discovered"):
        return "stale", ["自动发现的历史 attack_paths.json 未显式确认用于当前版本"]
    target = context.get("target_commit") or ""
    tree_hash = context.get("source_tree_hash") or ""
    reviewed_commit = review.get("commit") or meta.get("target_commit") or meta.get("source_commit") or ""
    reviewed_tree = review.get("source_tree_hash") or meta.get("source_tree_hash") or ""
    if target:
        if reviewed_commit != target:
            return "stale", ["攻击链复核版本 %s 与当前目标 %s 不一致" % (reviewed_commit or "未绑定", target)]
        if tree_hash and reviewed_tree and reviewed_tree != tree_hash:
            return "stale", ["攻击链复核源码树指纹与当前扫描内容不一致"]
    elif tree_hash:
        if reviewed_tree != tree_hash:
            return "stale", ["攻击链源码树指纹与当前扫描内容不一致"]
    else:
        return "unbound", ["未提供目标 commit 或源码树指纹，不能确认为当前版本结论"]
    return CURRENT, []


def consistency_problems(item, context):
    """只对明确的结构化声明做冲突拦截；检测器未覆盖时不猜测。"""
    problems = []
    auth = context.get("auth_coverage") or {}
    identity = context.get("identity") or {}
    endpoints = auth.get("endpoints") or []
    identities = identity.get("findings") or []
    for claim in item.get("claims") or []:
        if not isinstance(claim, dict):
            continue
        typ = claim.get("type")
        expected = claim.get("expected")
        if typ in ("endpoint_auth", "endpoint_forward"):
            method = str(claim.get("method") or "").upper()
            path = claim.get("path") or ""
            endpoint = str(claim.get("endpoint") or "")
            if endpoint and " " in endpoint:
                method, path = endpoint.split(" ", 1)
            candidates = [e for e in endpoints
                          if (not path or e.get("path") == path)
                          and (not method or method == "ANY" or str(e.get("method", "")).upper() == method)
                          and (not claim.get("file") or e.get("file") == claim.get("file"))
                          and (not claim.get("handler") or e.get("handler") == claim.get("handler"))]
            for e in candidates:
                anonymous = str(e.get("auth", "")).startswith("无鉴权")
                if typ == "endpoint_auth" and expected == "anonymous" and not anonymous:
                    problems.append("当前鉴权覆盖显示 %s %s 为 %s，与匿名前提冲突" % (
                        e.get("method"), e.get("path"), e.get("auth")))
                if typ == "endpoint_auth" and expected == "protected" and anonymous:
                    problems.append("当前鉴权覆盖显示 %s %s 仍匿名，与受保护前提冲突" % (
                        e.get("method"), e.get("path")))
                if typ == "endpoint_forward" and isinstance(expected, bool) and bool(e.get("forward")) != expected:
                    problems.append("当前透传检测结果与声明不一致：%s %s" % (e.get("method"), e.get("path")))
        elif typ == "identity_binding" and expected in ("bound", "unbound"):
            candidates = [x for x in identities
                          if (not claim.get("file") or x.get("file") == claim.get("file"))
                          and (not claim.get("method") or x.get("method") == claim.get("method"))
                          and (not claim.get("field") or x.get("field") == claim.get("field"))]
            if expected == "unbound":
                bound = [x for x in candidates if x.get("status") == "bound"]
                if bound:
                    problems.append("当前身份溯源显示 %s.%s 已绑定，与未绑定前提冲突" % (
                        bound[0].get("method", ""), bound[0].get("field", "")))
            elif candidates and not any(x.get("status") == "bound" for x in candidates):
                problems.append("当前身份溯源未确认已绑定，与 bound 前提冲突")
    return problems


def review_metadata(item, context):
    meta = context.get("input_meta") or {}
    review = item.get("review") or {}
    return {
        "reviewer": review.get("reviewer") or meta.get("reviewer") or "",
        "reviewed_at": review.get("reviewed_at") or meta.get("reviewed_at") or "",
        "reviewed_commit": review.get("commit") or meta.get("target_commit") or meta.get("source_commit") or "",
    }


def finish_item(item, context, reasons):
    freshness, review_reasons = binding_state(item, context)
    review_reasons = list(reasons) + list(review_reasons)
    metadata = review_metadata(item, context)
    if item.get("confidence") == "已证实":
        if not metadata["reviewer"]:
            review_reasons.append("已证实结论缺当前版本复核人")
        if not metadata["reviewed_at"]:
            review_reasons.append("已证实结论缺复核时间")
    actual_chain_hash = item_chain_hash(item)
    expected_chain_hash = (item.get("review") or {}).get("chain_hash")
    if expected_chain_hash and expected_chain_hash != actual_chain_hash:
        review_reasons.append("review.chain_hash 与当前完整证据链不一致")
    conflicts = consistency_problems(item, context)
    if conflicts:
        freshness = "conflicted"
        review_reasons.extend(conflicts)
    if review_reasons and freshness == CURRENT:
        freshness = "needs_review"
    item["freshness"] = freshness
    item["_status"] = "待复核" if review_reasons else "采信"
    item["_review_reasons"] = sorted(set(review_reasons))
    item["chain_hash"] = actual_chain_hash
    item["verification"] = {
        "static": "verified" if not review_reasons and item.get("confidence") == "已证实" else "pending",
        "dynamic": "not_executed",
        "reviewed_commit": metadata["reviewed_commit"],
        "reviewer": metadata["reviewer"],
        "reviewed_at": metadata["reviewed_at"],
    }
    item["provenance"] = {"type": "current" if freshness == CURRENT else freshness,
                          "commit": context.get("target_commit") or metadata["reviewed_commit"]}
    return item


def validate_paths(root, paths, clause_set, context):
    ok, rejected = [], []
    for p in paths:
        reasons = []
        conf = CONF_ALIAS.get(str(p.get("confidence", "")).strip(), None)
        if conf is None:
            reasons.append("confidence 非法：%s（应为 已证实/待验证）" % p.get("confidence"))
        diff = DIFF_ALIAS.get(str(p.get("difficulty", "")).strip())
        if diff is None:
            reasons.append("difficulty 非法：%s（应为 低/中/高）" % p.get("difficulty"))
        imp_raw = str(p.get("impact_level", "")).strip()
        imp = IMPACT.get(imp_raw)
        if imp is None:
            reasons.append("impact_level 非法：%s（应为 高/中/低）" % p.get("impact_level"))
        evs = collect_evidence(p)
        if not evs:
            reasons.append("缺代码证据")
        for e in evs:
            for prob in check_ev(root, e, check_content=False):
                if isinstance(e, dict):
                    reasons.append("证据无效：%s:%s —— %s" % (e.get("file"), e.get("line"), prob))
                else:
                    reasons.append("证据无效：%s" % prob)
        clean = []
        for r in reasons:
            if r not in clean:
                clean.append(r)
        bad_clauses = [c for c in (p.get("rule_refs") or []) if c not in clause_set]
        if bad_clauses:
            clean.append("条款号不在规则库：%s" % ", ".join(bad_clauses))
        if clean:
            p = dict(p)
            p["_status"] = "未采信"
            p["_rejected_reasons"] = clean
            rejected.append(p)
        else:
            p = dict(p)
            p["confidence"] = conf
            p["difficulty"] = diff
            p["impact_level"] = imp_raw
            if not binding_state(p, context)[1]:
                for e in collect_evidence(p):
                    for prob in check_ev(root, e, require_fingerprint=(conf == "已证实")):
                        reasons.append("证据无效：%s:%s —— %s" % (e.get("file"), e.get("line"), prob))
            p = finish_item(p, context, reasons)
            ok.append(p)
    return ok, rejected


def validate_bugs(root, bugs, clause_set, context):
    ok, rejected = [], []
    for b in bugs or []:
        reasons = []
        conf = CONF_ALIAS.get(str(b.get("confidence", "待验证") or "待验证").strip(), None)
        if conf is None:
            reasons.append("confidence 非法：%s（应为 已证实/待验证）" % b.get("confidence"))
        f, ln = b.get("file"), b.get("line")
        evidence = b
        for prob in check_ev(root, evidence, check_content=False):
            reasons.append("证据无效：%s" % prob)
        if not b.get("title"):
            reasons.append("缺 title")
        if not b.get("why"):
            reasons.append("缺 why（为何是 bug）")
        if not b.get("fix"):
            reasons.append("缺 fix")
        bad = [c for c in (b.get("rule_refs") or []) if c not in clause_set]
        if bad:
            reasons.append("条款号不在规则库：%s" % ", ".join(bad))
        if reasons:
            b = dict(b)
            b["_status"] = "未采信"
            b["_rejected_reasons"] = reasons
            rejected.append(b)
        else:
            b = dict(b)
            b["confidence"] = conf
            if not binding_state(b, context)[1]:
                for prob in check_ev(root, b, require_fingerprint=(conf == "已证实")):
                    reasons.append("证据无效：%s" % prob)
            b = finish_item(b, context, reasons)
            ok.append(b)
    return ok, rejected


def ranking(paths):
    return sorted(paths, key=lambda p: (
        0 if p.get("_status") == "采信" and p.get("freshness") == CURRENT else 1,
        0 if p["confidence"] == "已证实" else 1,
        -IMPACT.get(p.get("impact_level", "中"), 2),
        DIFF.get(p.get("difficulty"), 2),
        p.get("id", ""),
    ))


def clause_state(judgment, clause):
    """从 judgment.json 取该条款当前判定。"""
    if not judgment:
        return None
    for m in judgment.get("matrix", []):
        if m.get("clause") == clause:
            return m.get("verdict")
    return None


def write_md(path, doc):
    lines = []
    add = lines.append
    add("# 攻击者视角审视报告（红队推演）")
    add("")
    add("- 项目：%s" % doc["meta"].get("project", "（未填写）"))
    add("- 被审目录：%s" % doc["meta"].get("root", "—"))
    add("- 生成时间：%s" % doc["meta"]["generated_at"])
    add("- 目标版本：%s" % (doc["meta"].get("target_commit") or doc["meta"].get("source_tree_hash") or "未绑定"))
    add("")
    add("> **边界声明**：本环节站在攻击者视角推演「可被怎么打」，不产生新的合规判定。"
        "规范符合性结论仍以判定矩阵（audit_engine → judge）为准；")
    add("> 「已证实」仅表示当前绑定版本下静态代码证据链完整；动态验证未执行。历史继承、证据过期或冲突项不进入本轮已证实清单。")
    add("> 已证实的攻击链须回写 overrides.json 重新 judge 后才改判定。")
    add("> 全过程只读：不生成可执行载荷、不对目标系统发起请求。")
    add("")

    current = [p for p in doc["paths"] if p.get("_status") == "采信" and p.get("freshness") == CURRENT]
    confirmed = [p for p in current if p["confidence"] == "已证实"]
    pending = [p for p in current if p["confidence"] == "待验证"]
    review = [p for p in doc["paths"] if p not in current]
    current_bugs = [b for b in doc["bugs"] if b.get("_status") == "采信" and b.get("freshness") == CURRENT]
    review_bugs = [b for b in doc["bugs"] if b not in current_bugs]
    add("## 一、结论速读")
    add("")
    add("- 本轮采信的攻击链：**%d** 条（静态已证实 %d / 待验证 %d）；待复核 %d 条；未采信 %d 条。"
        % (len(current), len(confirmed), len(pending), len(review), len(doc["rejected_paths"])))
    add("- 本轮采信的代码级 Bug：**%d** 个；待复核 %d 个；未采信 %d 个。" % (
        len(current_bugs), len(review_bugs), len(doc["rejected_bugs"])))
    if current:
        top = current[0]
        add("- 最优先处置：**%s %s**（影响 %s / 难度 %s / %s）"
            % (top.get("id", ""), top.get("title", ""), top.get("impact_level", "-"),
               top.get("difficulty", "-"), top.get("confidence", "")))
    add("")

    def render_chain(p):
        add("### %s %s（影响：%s ｜ 利用难度：%s ｜ 置信度：%s ｜ 新鲜度：%s ｜ 对应条款：%s）" % (
            p.get("id", "ATK"), p.get("title", ""), p.get("impact_level", "-"),
            p.get("difficulty", "-"), p.get("confidence", ""), p.get("freshness", "unbound"),
            ", ".join(p.get("rule_refs") or []) or "无（仅攻击面推演）"))
        add("")
        if p.get("_review_reasons"):
            add("- **待复核原因**：%s" % "；".join(p["_review_reasons"]))
        verification = p.get("verification") or {}
        add("- **验证边界**：静态 %s ｜ 动态 %s ｜ 复核版本 %s ｜ 复核人 %s" % (
            verification.get("static", "pending"), verification.get("dynamic", "not_executed"),
            verification.get("reviewed_commit") or "—", verification.get("reviewer") or "—"))
        if p.get("goal"):
            add("- **攻击者目标**：%s" % p["goal"])
        if p.get("prerequisites"):
            add("- **前置条件**：%s" % "；".join(p["prerequisites"]))
        add("- **攻击路径**：")
        for i, st in enumerate(p.get("steps", []) or [], 1):
            ev = st.get("evidence") if isinstance(st, dict) else None
            locs = []
            if isinstance(ev, dict):
                ev = [ev]
            for e in ev or []:
                if isinstance(e, dict) and e.get("file"):
                    locs.append("%s:%s" % (e.get("file"), e.get("line", "?")))
            suffix = ("（证据：%s）" % "，".join(locs)) if locs else ""
            add("  %d. %s%s" % (i, (st.get("action") if isinstance(st, dict) else str(st)), suffix))
        if p.get("impact"):
            add("- **影响**：%s" % p["impact"])
        if p.get("fix"):
            add("- **修复建议**：%s" % p["fix"])
        if p.get("verify"):
            add("- **只读验证方式**：%s" % p["verify"])
        add("")

    add("## 二、本轮静态代码证实的攻击链（动态验证未执行）")
    add("")
    if confirmed:
        for p in confirmed:
            render_chain(p)
    else:
        add("无。")
        add("")

    add("## 三、需特定条件/待进一步验证的攻击链")
    add("")
    if pending:
        for p in pending:
            render_chain(p)
    else:
        add("无。")
        add("")

    add("## 四、代码级 Bug 清单（非合规判定，属实现缺陷）")
    add("")
    if current_bugs:
        add("| ID | 类型 | 位置 | 问题 | 触发条件 | 修复建议 | 置信度 |")
        add("|---|---|---|---|---|---|---|")
        for b in current_bugs:
            add("| %s | %s | `%s:%s` | %s | %s | %s | %s |" % (
                b.get("id", ""), b.get("type", ""), b.get("file", ""), b.get("line", ""),
                b.get("title", "") + ("——" + b.get("why", "") if b.get("why") else ""),
                b.get("trigger", "—"), b.get("fix", ""), b.get("confidence", "待验证")))
        add("")
    else:
        add("无。")
        add("")

    add("## 五、历史继承 / 证据过期 / 冲突待复核项")
    add("")
    if review or review_bugs:
        for p in review:
            add("- 攻击链 %s %s（%s）：%s" % (
                p.get("id", "ATK"), p.get("title", ""), p.get("freshness", "unbound"),
                "；".join(p.get("_review_reasons") or [])))
        for b in review_bugs:
            add("- Bug %s %s（%s）：%s" % (
                b.get("id", "BUG"), b.get("title", ""), b.get("freshness", "unbound"),
                "；".join(b.get("_review_reasons") or [])))
        add("")
        add("> 这些条目保留用于复核，不得作为本轮已证实漏洞，也不得仅凭证据变化自动认定已修复。")
        add("")
    else:
        add("无。")
        add("")

    add("## 六、未采信项（格式、位置或条款无效，不得作为结论使用）")
    add("")
    if doc["rejected_paths"] or doc["rejected_bugs"]:
        for x in doc["rejected_paths"]:
            add("- 攻击链 %s %s：%s" % (x.get("id", "ATK"), x.get("title", ""),
                                     "；".join(x.get("_rejected_reasons", []))))
        for x in doc["rejected_bugs"]:
            add("- Bug %s %s：%s" % (x.get("id", "BUG"), x.get("title", ""),
                                   "；".join(x.get("_rejected_reasons", []))))
        add("")
    else:
        add("无。")
        add("")

    add("## 七、修复优先序（影响 × 可利用难度 × 红线）")
    add("")
    if current:
        add("| 优先级 | 攻击链 | 影响 | 难度 | 置信度 | 对应条款 | 当前判定 |")
        add("|---|---|---|---|---|---|---|")
        for i, p in enumerate(current, 1):
            states = []
            for c in (p.get("rule_refs") or []):
                st = clause_state(doc.get("_judgment"), c)
                states.append("%s=%s" % (c, st) if st else c)
            add("| P%d | %s %s | %s | %s | %s | %s | %s |" % (
                i, p.get("id", ""), p.get("title", ""), p.get("impact_level", "-"),
                p.get("difficulty", "-"), p.get("confidence", ""),
                ", ".join(p.get("rule_refs") or []) or "-",
                "; ".join(states) or "-"))
        add("")
    add("## 八、与合规判定的回写关系")
    add("")
    add("| 攻击链 | 条款 | 当前判定 | 处理 |")
    add("|---|---|---|---|")
    for p in confirmed:
        for c in (p.get("rule_refs") or []):
            st = clause_state(doc.get("_judgment"), c)
            if st == "不符合":
                handle = "判定已覆盖；攻击链作为「利用路径」补充进整改说明"
            elif st is None:
                handle = "未提供判定矩阵；须在 overrides.json 补判"
            else:
                handle = "判定为「%s」→ 需按本攻击链证据回写 overrides.json 后重新 judge" % st
            add("| %s | %s | %s | %s |" % (p.get("id", ""), c, st or "-", handle))
    add("")

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="攻击者视角审视（证据回查 + 红队报告）")
    ap.add_argument("--root", required=True, help="被审项目根目录（用于回查证据文件/行号）")
    ap.add_argument("--paths", required=True, help="attack_paths.json（攻击链与代码级 Bug）")
    ap.add_argument("--judgment", help="judgment.json（标注条款是否已被判定覆盖）")
    ap.add_argument("--target-commit", default="", help="本次扫描绑定的目标 commit")
    ap.add_argument("--source-tree-hash", default="", help="非 Git 项目的当前源码树指纹")
    ap.add_argument("--auto-discovered", action="store_true",
                    help="输入由流水线自动发现；仅作为历史草稿，不得成为本轮已证实")
    ap.add_argument("--auth-coverage", help="当前 auth_coverage.json，用于结构化前提冲突检查")
    ap.add_argument("--identity", help="当前 identity.json，用于身份绑定前提冲突检查")
    ap.add_argument("--rules", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                    "..", "rules", "rules.json"),
                    help="规则库 rules.json（校验条款号是否存在）")
    ap.add_argument("--out", required=True, help="输出 redteam.md")
    ap.add_argument("--json", dest="json_out", help="输出 redteam.json")
    ap.add_argument("--html", dest="html_out", help="可选：同时输出 HTML 版红队报告")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    rules = load(args.rules)
    clause_set = {r["clause"] for r in rules.get("rules", [])}
    src = load(args.paths)
    judgment = load(args.judgment) if args.judgment else None
    context = {
        "input_meta": src.get("meta") or {},
        "target_commit": args.target_commit,
        "source_tree_hash": args.source_tree_hash,
        "auto_discovered": args.auto_discovered,
        "auth_coverage": load(args.auth_coverage) if args.auth_coverage else None,
        "identity": load(args.identity) if args.identity else None,
    }

    ok_paths, rej_paths = validate_paths(args.root, src.get("paths", []) or [], clause_set, context)
    ok_bugs, rej_bugs = validate_bugs(args.root, src.get("bugs", []) or [], clause_set, context)
    ok_paths = ranking(ok_paths)
    current_paths = [p for p in ok_paths if p.get("_status") == "采信" and p.get("freshness") == CURRENT]
    current_bugs = [b for b in ok_bugs if b.get("_status") == "采信" and b.get("freshness") == CURRENT]

    doc = {
        "meta": {
            "project": (src.get("meta") or {}).get("project", ""),
            "assessor": (src.get("meta") or {}).get("assessor", ""),
            "root": os.path.abspath(args.root),
            "generated_at": utcnow(),
            "target_commit": args.target_commit,
            "source_tree_hash": args.source_tree_hash,
            "input_origin": "auto_discovered" if args.auto_discovered else "explicit",
            "boundary": "已证实仅限绑定版本的静态代码证据链；动态验证未执行；攻击者视角不改变合规判定",
            "current_paths": len(current_paths),
            "review_required_paths": len(ok_paths) - len(current_paths),
            "current_bugs": len(current_bugs),
            "review_required_bugs": len(ok_bugs) - len(current_bugs),
        },
        "paths": ok_paths,
        "bugs": ok_bugs,
        "rejected_paths": rej_paths,
        "rejected_bugs": rej_bugs,
        "_judgment": judgment,
    }
    if args.json_out:
        out = dict(doc)
        out.pop("_judgment", None)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(out, fh, ensure_ascii=False, indent=2)
    write_md(args.out, doc)
    if args.html_out:
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            from report import md_to_html
            with open(args.out, "r", encoding="utf-8") as fh:
                md_text = fh.read()
            with open(args.html_out, "w", encoding="utf-8") as fh:
                fh.write(md_to_html(md_text, "攻击者视角审视报告 - %s" % (doc["meta"].get("project") or "项目")))
        except Exception as exc:  # 渲染失败不影响 md/json 产出
            print("HTML 渲染跳过：%s" % exc)

    if not args.quiet:
        print("攻击链：本轮采信 %d（静态已证实 %d）/ 待复核 %d / 未采信 %d；代码级 Bug：本轮采信 %d / 待复核 %d / 未采信 %d"
              % (len(current_paths), sum(1 for p in current_paths if p["confidence"] == "已证实"),
                 len(ok_paths) - len(current_paths), len(rej_paths), len(current_bugs),
                 len(ok_bugs) - len(current_bugs), len(rej_bugs)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
