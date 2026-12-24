#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""审计快照与问题台账。

提供不可变 run manifest、稳定问题指纹、历史状态继承、旧版产物导入。
本模块不直接修改 judgment/findings，保持检测、判定、报告的单一写入边界。
零依赖，Python 3.8+。
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.dirname(HERE)
ACTIVE_STATUSES = {"new", "open", "fixed_pending", "reopened", "waived"}
CLOSED_STATUSES = {"fixed", "obsolete"}
SEMANTIC_SCRIPTS = [
    "audit_snapshot.py", "git_changes.py", "incremental_planner.py", "incremental_pipeline.py",
    "scan_stack.py", "lookup_vulns.py", "audit_engine.py", "judge.py",
    "attack_surface.py", "auth_coverage.py", "exposure_scan.py", "mechanism_checks.py",
    "identity_flow.py", "sink_scan.py", "bug_scan.py", "biz_logic_checklist.py",
    "response_leak_scan.py", "sanitization_check.py", "outbound_scan.py",
    "secret_inventory.py", "endpoint_disposition.py", "redteam.py", "deps_resolve.py",
    "history_secrets.py", "gateway_evidence.py", "license_check.py", "coverage_matrix.py",
]
SEV_MAP = {"高": "high", "中": "medium", "低": "low",
           "CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_json(path, doc):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def stable_hash(value):
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def norm_text(value):
    return re.sub(r"\s+", " ", str(value or "")).strip()


def norm_path(path):
    value = str(path or "").replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value


def file_extension(path):
    name = os.path.basename(str(path or ""))
    if name == ".env" or name.startswith(".env."):
        return ".env"
    return os.path.splitext(name)[1].lower()


def project_file(root, path):
    """把报告中的相对证据路径限制在项目根目录内。"""
    path = norm_path(path)
    if not path or os.path.isabs(path) or ".." in path.split("/"):
        return ""
    root = os.path.abspath(root)
    full = os.path.abspath(os.path.join(root, path))
    try:
        if os.path.commonpath([root, full]) != root:
            return ""
    except ValueError:
        return ""
    return full


def finding_fingerprint(rule_id, status, location=None):
    location = location or {}
    identity = {
        "rule_id": rule_id, "status": status,
        "file": location.get("file", ""), "symbol": location.get("symbol", ""),
        "snippet": norm_text(location.get("snippet", "")),
    }
    return stable_hash(identity)


def current_compatibility(level="L1", context=None, scope=""):
    rules_path = os.path.join(SKILL_DIR, "rules", "rules.json")
    taxonomy_path = os.path.join(SKILL_DIR, "rules", "taxonomy.json")
    rules = load_json(rules_path, {})
    digest = hashlib.sha256()
    for name in SEMANTIC_SCRIPTS:
        path = os.path.join(HERE, name)
        digest.update(name.encode("utf-8"))
        if os.path.exists(path):
            digest.update(file_sha256(path).encode("ascii"))
    return {
        "rules_version": (rules.get("meta") or {}).get("version", ""),
        "rules_sha256": file_sha256(rules_path),
        "taxonomy_sha256": file_sha256(taxonomy_path),
        "detectors_sha256": digest.hexdigest(),
        "level": level,
        "context": context or {},
        "scope": scope or "",
    }


def compatibility_reasons(baseline, expected):
    old = baseline.get("compatibility") or {}
    labels = {
        "rules_version": "规则库版本变化",
        "rules_sha256": "规则库内容变化",
        "taxonomy_sha256": "缺陷分类变化",
        "detectors_sha256": "检测器实现变化",
        "level": "审计级别变化",
        "context": "审计上下文变化",
        "scope": "审计范围变化",
    }
    return [labels[k] for k in labels if old.get(k) != expected.get(k)]


def new_run_id(target_commit=""):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    prefix = (target_commit or "snapshot")[:12]
    return "%s-%s" % (prefix, stamp)


def create_run_dir(out_root, target_commit=""):
    run_id = new_run_id(target_commit)
    path = os.path.join(os.path.abspath(out_root), "runs", run_id)
    os.makedirs(path, exist_ok=False)
    return run_id, path


def write_latest(out_root, run_id, run_dir):
    doc = {
        "schema": "code-audit/latest/v1",
        "run_id": run_id,
        "run_dir": os.path.relpath(run_dir, out_root).replace(os.sep, "/"),
        "manifest": os.path.relpath(os.path.join(run_dir, "manifest.json"), out_root).replace(os.sep, "/"),
        "updated_at": utcnow(),
    }
    write_json(os.path.join(out_root, "latest.json"), doc)


def resolve_baseline_dir(out_root, baseline=None):
    if baseline:
        path = os.path.abspath(baseline)
        if os.path.isfile(path):
            if os.path.basename(path) == "latest.json":
                doc = load_json(path, {})
                return os.path.abspath(os.path.join(os.path.dirname(path), doc.get("run_dir", "")))
            path = os.path.dirname(path)
        return path
    latest_path = os.path.join(out_root, "latest.json")
    latest = load_json(latest_path)
    if latest:
        return os.path.abspath(os.path.join(out_root, latest.get("run_dir", "")))
    return ""


def load_baseline(out_root, baseline=None):
    run_dir = resolve_baseline_dir(out_root, baseline)
    if not run_dir:
        return None
    manifest = load_json(os.path.join(run_dir, "manifest.json"))
    if not manifest:
        return {"run_dir": run_dir, "legacy": True, "manifest": None, "issues": []}
    issues_doc = load_json(os.path.join(run_dir, "issues.json"), {})
    return {
        "run_dir": run_dir,
        "legacy": False,
        "manifest": manifest,
        "issues": issues_doc.get("issues", []) if isinstance(issues_doc, dict) else [],
    }


def _identity(kind, source_key, path="", symbol="", evidence=""):
    return {
        "kind": kind,
        "source_key": str(source_key or ""),
        "path": norm_path(path),
        "symbol": norm_text(symbol),
        "evidence": norm_text(evidence),
    }


def fingerprint(identity):
    return stable_hash(identity)


def raw_line_hash(root, path, line):
    if not root or not path or not line:
        return ""
    full = project_file(root, path)
    if not full:
        return ""
    try:
        with open(full, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        idx = int(line)
        if 1 <= idx <= len(lines):
            return stable_hash(norm_text(lines[idx - 1]))
    except (OSError, ValueError):
        pass
    return ""


def make_issue(kind, source_key, title, severity, basis="", action="", location=None,
               verification="pending", redline=False, root="", extra=None):
    location = location or {}
    path = norm_path(location.get("file") or location.get("path"))
    symbol = location.get("symbol") or location.get("method") or ""
    snippet = location.get("snippet") or ""
    ident = _identity(kind, source_key, path, symbol, snippet if path else "")
    fp = fingerprint(ident)
    line = location.get("line") or 0
    issue = {
        "issue_id": "I-" + fp[:16],
        "fingerprint": fp,
        "identity": ident,
        "kind": kind,
        "title": title or source_key,
        "severity": severity or "pending",
        "basis": basis,
        "action": action,
        "redline": bool(redline),
        "status": "new",
        "verification": verification,
        "evidence": {
            "file": path,
            "line": line,
            "symbol": symbol,
            "snippet": snippet,
            "raw_line_hash": raw_line_hash(root, path, line),
        },
        "source_refs": [{"artifact": (extra or {}).get("artifact", ""), "source_id": source_key}],
        "first_seen_commit": "",
        "last_seen_commit": "",
        "fixed_commit": "",
        "history": [],
    }
    if extra:
        for key in ("rule_id", "clause", "confidence", "waived", "waiver_ref", "component", "fixed_versions",
                    "freshness", "verification_method", "dynamic_verification", "reviewed_commit",
                    "reviewer", "chain_hash"):
            if key in extra:
                issue[key] = extra[key]
    return issue


def collect_current_issues(out, root="", target_commit=""):
    """从已判定/已采信产物建立当前活动问题集合，不收录原始检测器候选。"""
    issues = []

    def add(issue):
        issue["first_seen_commit"] = target_commit
        issue["last_seen_commit"] = target_commit
        issues.append(issue)

    jd = load_json(os.path.join(out, "judgment.json"), {}) or {}
    for m in jd.get("matrix", []) or []:
        verdict = m.get("verdict")
        if verdict not in ("不符合", "待人工确认", "未执行"):
            continue
        ev = m.get("evidence")
        first_ev = ev[0] if isinstance(ev, list) and ev else ev
        loc = {}
        match = re.match(r"^(.+?):(\d+)(?:-\d+)?$", str(first_ev or ""))
        if match and not str(first_ev).startswith(("网关", "记录")):
            loc = {"file": match.group(1), "line": int(match.group(2))}
        sev = m.get("severity_final") or "pending"
        add(make_issue(
            "规范不符合项" if verdict == "不符合" else "待确认条款",
            m.get("rule_id") or m.get("clause"), "%s %s" % (m.get("clause", ""), m.get("title", "")),
            SEV_MAP.get(sev, sev), m.get("reason", ""), "整改并复测" if verdict == "不符合" else "补采证据后重新判定",
            loc, verification="verified" if verdict == "不符合" else "pending",
            redline=not m.get("waivable", True), root=root,
            extra={"artifact": "judgment.json", "rule_id": m.get("rule_id"), "clause": m.get("clause"),
                   "waived": bool(m.get("waived")), "waiver_ref": m.get("waiver_ref", "")}))

    rt = load_json(os.path.join(out, "redteam.json"), {}) or {}
    for p in rt.get("paths", []) or []:
        loc = {}
        def evidence_dict(value):
            if isinstance(value, dict):
                return value
            if isinstance(value, list):
                return next((x for x in value if isinstance(x, dict)), {})
            return {}

        for step in p.get("steps") or []:
            if isinstance(step, dict):
                candidate = evidence_dict(step.get("evidence"))
                if candidate:
                    loc = dict(candidate)
                    break
        if not loc:
            loc = dict(evidence_dict(p.get("evidence")))
        confirmed = p.get("confidence") == "已证实"
        current = p.get("_status") == "采信" and p.get("freshness") == "current"
        verification = p.get("verification") or {}
        issue = make_issue(
            "攻击链" if confirmed else "待验证攻击链", p.get("id"), p.get("title"),
            SEV_MAP.get(p.get("impact_level"), "pending"), p.get("impact", ""), p.get("fix", ""), loc,
            verification="verified" if confirmed and current else "pending", root=root,
            extra={"artifact": "redteam.json", "confidence": p.get("confidence"),
                   "freshness": p.get("freshness", "unbound"), "verification_method": "static",
                   "dynamic_verification": verification.get("dynamic", "not_executed"),
                   "reviewed_commit": verification.get("reviewed_commit", ""),
                   "reviewer": verification.get("reviewer", ""), "chain_hash": p.get("chain_hash", "")})
        evidence_chain = []
        for index, step in enumerate(p.get("steps", []) or [], 1):
            if not isinstance(step, dict):
                continue
            raw = step.get("evidence")
            for e in (raw if isinstance(raw, list) else [raw]):
                if isinstance(e, dict) and e.get("file"):
                    entry = dict(e)
                    entry["step"] = index
                    entry["action"] = step.get("action", "")
                    evidence_chain.append(entry)
        if not evidence_chain:
            for e in (p.get("evidence") if isinstance(p.get("evidence"), list) else [p.get("evidence")]):
                if isinstance(e, dict) and e.get("file"):
                    evidence_chain.append(dict(e))
        issue["evidence_chain"] = evidence_chain
        add(issue)
    for b in rt.get("bugs", []) or []:
        current = b.get("_status") == "采信" and b.get("freshness") == "current"
        verification = b.get("verification") or {}
        add(make_issue("代码级 Bug", b.get("id"), b.get("title"), b.get("severity") or "unrated",
                       b.get("why", ""), b.get("fix", ""),
                       {"file": b.get("file"), "line": b.get("line"), "snippet": b.get("snippet", "")},
                       verification="verified" if b.get("confidence") == "已证实" and current else "pending", root=root,
                       extra={"artifact": "redteam.json", "confidence": b.get("confidence"),
                              "freshness": b.get("freshness", "unbound"), "verification_method": "static",
                              "dynamic_verification": verification.get("dynamic", "not_executed"),
                              "reviewed_commit": verification.get("reviewed_commit", ""),
                              "reviewer": verification.get("reviewer", ""), "chain_hash": b.get("chain_hash", "")}))

    vl = load_json(os.path.join(out, "vulns.json"), {}) or {}
    for c in vl.get("components", []) or []:
        for v in c.get("vulns", []) or []:
            vid = v.get("id") or ((v.get("cve") or [""])[0])
            component = c.get("purl") or "%s@%s" % (c.get("name", ""), c.get("version", ""))
            add(make_issue("组件漏洞", component + "|" + vid, v.get("summary") or vid,
                           SEV_MAP.get(str(v.get("severity", "")).upper(), "pending"), component,
                           "升级至 %s" % "、".join(v.get("fixed_versions") or []) if v.get("fixed_versions") else "关注上游修复版本",
                           verification="verified", root=root,
                           extra={"artifact": "vulns.json", "component": component,
                                  "fixed_versions": v.get("fixed_versions") or []}))

    lc = load_json(os.path.join(out, "license_check.json"), {}) or {}
    for f in lc.get("findings", []) or []:
        sev = "critical" if f.get("type") == "malware" else {"high_risk": "high", "medium_risk": "medium"}.get(f.get("risk"), "medium")
        add(make_issue("许可证/恶意包", "%s|%s|%s" % (f.get("purl") or f.get("name"), f.get("version"), f.get("type")),
                       "%s@%s" % (f.get("name", ""), f.get("version", "")), sev,
                       f.get("detail", ""), f.get("action", ""), verification="verified", root=root,
                       extra={"artifact": "license_check.json", "component": f.get("purl") or f.get("name")}))

    ep = load_json(os.path.join(out, "endpoint_disposition.json"), {}) or {}
    for r in ep.get("rows", []) or []:
        if r.get("state") != "open":
            continue
        key = "%s %s" % (r.get("method", ""), r.get("path", ""))
        add(make_issue("匿名透传接口" if r.get("forward") else "匿名接口", key, key,
                       "high" if r.get("forward") else "pending", r.get("disposition_label", ""),
                       "补鉴权 + 功能号/参数白名单" if r.get("forward") else "逐条给出匿名接口处置意见",
                       {"file": r.get("file"), "line": r.get("line"), "symbol": key},
                       verification="pending", root=root, extra={"artifact": "endpoint_disposition.json"}))
    return issues


def _renamed_previous(previous, renames):
    renames = renames or {}
    result = []
    for original in previous:
        issue = json.loads(json.dumps(original))
        issue.pop("fresh_evidence", None)  # 新证据标记仅对产生它的那一轮有效。
        old_path = ((issue.get("evidence") or {}).get("file") or "")
        if old_path in renames:
            new_path = renames[old_path]
            issue["evidence"]["file"] = new_path
            ident = issue.get("identity") or {}
            ident["path"] = new_path
            issue["identity"] = ident
            issue["fingerprint"] = fingerprint(ident)
        result.append(issue)
    return result


def merge_issue_history(current, previous, target_commit, mode="full", renames=None):
    """合并当前活动问题与历史台账；全量中消失的问题只进入 fixed_pending。"""
    previous = _renamed_previous(previous or [], renames)
    by_fp = {p.get("fingerprint"): p for p in previous}
    by_source = {}
    for p in previous:
        ident = p.get("identity") or {}
        key = (ident.get("kind"), ident.get("source_key"))
        by_source.setdefault(key, []).append(p)
    merged, used = [], set()
    for item in current:
        item = json.loads(json.dumps(item))
        prev = by_fp.get(item.get("fingerprint"))
        if prev is None:
            ident = item.get("identity") or {}
            candidates = by_source.get((ident.get("kind"), ident.get("source_key")), [])
            if len(candidates) == 1:
                prev = candidates[0]
        if prev is not None:
            old_status = prev.get("status", "open")
            historical_input = item.get("freshness") not in ("", "current") or (
                (item.get("source_refs") or [{}])[0].get("artifact") == "redteam.json" and
                item.get("verification") != "verified")
            if old_status in CLOSED_STATUSES | {"waived", "fixed_pending"} and not item.get("fresh_evidence") and (
                    mode == "incremental" or historical_input):
                # 继承/待复核的旧红队输入不是新证据，不能改变关闭、豁免或待关闭状态。
                used.add(prev.get("issue_id"))
                merged.append(prev)
                continue
            used.add(prev.get("issue_id"))
            item["issue_id"] = prev.get("issue_id")
            item["first_seen_commit"] = prev.get("first_seen_commit") or target_commit
            item["history"] = prev.get("history", [])
            if old_status in CLOSED_STATUSES:
                item["status"] = "reopened"
                item["verification"] = "pending"
            elif item.get("waived"):
                item["status"] = "waived"
            elif old_status == "waived" and not item.get("waived"):
                item["status"] = "open"
            else:
                item["status"] = "open"
            if item.get("fixed_commit") is None:
                item["fixed_commit"] = ""
        else:
            item["first_seen_commit"] = target_commit
            item["status"] = "new"
        item["last_seen_commit"] = target_commit
        item["history"] = (item.get("history") or []) + [{
            "commit": target_commit, "status": item["status"], "at": utcnow(),
            "note": "本轮仍收录" if prev is not None else "本轮首次收录",
        }]
        merged.append(item)

    if mode == "full":
        for prev in previous:
            if prev.get("issue_id") in used:
                continue
            if prev.get("status") in CLOSED_STATUSES:
                merged.append(prev)
                continue
            item = json.loads(json.dumps(prev))
            item["status"] = "fixed_pending"
            item["verification"] = "pending"
            item["history"] = (item.get("history") or []) + [{
                "commit": target_commit, "status": "fixed_pending", "at": utcnow(),
                "note": "当前全量结果未再收录；须复测并人工确认后才能关闭",
            }]
            merged.append(item)
    else:
        current_ids = {x.get("issue_id") for x in merged}
        for prev in previous:
            if prev.get("issue_id") not in current_ids:
                merged.append(prev)
    return merged


def apply_recheck(issues, rechecks):
    by_id = {r.get("issue_id"): r for r in rechecks}
    for issue in issues:
        row = by_id.get(issue.get("issue_id"))
        if not row:
            continue
        if row.get("status") == "fixed_pending" and (
                issue.get("fresh_evidence") or issue.get("status") in ("new", "reopened")):
            issue["history"] = (issue.get("history") or []) + [{
                "commit": row.get("target_commit", ""), "status": issue["status"], "at": utcnow(),
                "note": "本轮真实新证据优先于历史待关闭状态，保持当前问题打开",
            }]
            continue
        if row.get("status"):
            issue["status"] = row["status"]
        if row.get("verification"):
            issue["verification"] = row["verification"]
        if row.get("freshness"):
            issue["freshness"] = row["freshness"]
        if row.get("evidence"):
            issue["evidence"].update(row["evidence"])
        issue["history"] = (issue.get("history") or []) + [{
            "commit": row.get("target_commit", ""), "status": issue["status"], "at": utcnow(),
            "note": row.get("note", "增量证据复核"),
        }]
    return issues


def apply_issue_reviews(issues, reviews_path, target_commit):
    doc = load_json(reviews_path)
    if doc is None:
        raise ValueError("无法读取问题复核文件：%s" % reviews_path)
    rows = doc.get("reviews", []) if isinstance(doc, dict) else doc
    if isinstance(rows, dict):
        rows = [dict(v, issue_id=k) for k, v in rows.items()]
    by_id = {r.get("issue_id"): r for r in rows if isinstance(r, dict)}
    warnings = []
    for issue in issues:
        row = by_id.get(issue.get("issue_id"))
        if not row:
            continue
        desired = row.get("status")
        if desired not in ("fixed", "obsolete", "waived", "open"):
            warnings.append("%s：不支持的状态 %s" % (issue["issue_id"], desired))
            continue
        if desired in CLOSED_STATUSES and issue.get("status") != "fixed_pending":
            warnings.append("%s：只有 fixed_pending 问题可以关闭；当前仍为 %s" % (
                issue["issue_id"], issue.get("status")))
            continue
        evidence = norm_text(row.get("evidence"))
        reviewer = norm_text(row.get("reviewer"))
        if desired in CLOSED_STATUSES | {"waived"} and (not evidence or not reviewer):
            warnings.append("%s：关闭/豁免必须同时提供 evidence 和 reviewer" % issue["issue_id"])
            continue
        if desired == "waived" and issue.get("redline"):
            warnings.append("%s：红线/不可豁免问题不能通过问题台账豁免" % issue["issue_id"])
            continue
        if desired == "waived" and not norm_text(row.get("waiver_ref")):
            warnings.append("%s：豁免必须提供 waiver_ref（书面豁免编号）" % issue["issue_id"])
            continue
        issue["status"] = desired
        issue["verification"] = "verified"
        issue["waived"] = desired == "waived"
        if desired == "waived":
            issue["waiver_ref"] = row.get("waiver_ref")
        issue["review"] = {"evidence": evidence, "reviewer": reviewer, "note": row.get("note", ""), "at": utcnow()}
        if desired in CLOSED_STATUSES:
            issue["fixed_commit"] = target_commit
        issue["history"] = (issue.get("history") or []) + [{
            "commit": target_commit, "status": desired, "at": utcnow(),
            "note": "人工复核：%s；证据：%s" % (reviewer, evidence),
        }]
    return issues, warnings


def issue_counts(issues):
    counts = {}
    for issue in issues:
        status = issue.get("status", "open")
        counts[status] = counts.get(status, 0) + 1
    return counts


def write_issues(run_dir, issues, target_commit, baseline_commit="", warnings=None):
    judgment_path = os.path.join(run_dir, "judgment.json")
    source_artifact_hashes = {}
    for name in ("judgment.json", "redteam.json", "vulns.json", "license_check.json", "endpoint_disposition.json"):
        path = os.path.join(run_dir, name)
        if os.path.isfile(path):
            source_artifact_hashes[name] = file_sha256(path)
    doc = {
        "schema": "code-audit/issues/v2",
        "generated_at": utcnow(),
        "target_commit": target_commit,
        "baseline_commit": baseline_commit,
        "source_judgment_sha256": source_artifact_hashes.get("judgment.json", ""),
        "source_artifact_sha256": source_artifact_hashes,
        "counts": issue_counts(issues),
        "warnings": warnings or [],
        "issues": issues,
    }
    write_json(os.path.join(run_dir, "issues.json"), doc)
    return doc


def build_manifest(run_id, run_dir, mode, root, project, target_commit, compatibility,
                   baseline=None, root_full_audit_id="", commit_bound=True, coverage=None, extra=None):
    baseline = baseline or {}
    manifest = {
        "schema": "code-audit/manifest/v1",
        "run_id": run_id,
        "audit_mode": mode,
        "generated_at": utcnow(),
        "project": project,
        "root": os.path.abspath(root),
        "target_commit": target_commit or "",
        "commit_bound": bool(commit_bound and target_commit),
        "baseline_run_id": (baseline.get("manifest") or {}).get("run_id", "") if baseline else "",
        "baseline_commit": (baseline.get("manifest") or {}).get("target_commit", "") if baseline else "",
        "root_full_audit_id": root_full_audit_id or (run_id if mode == "full" else ""),
        "compatibility": compatibility,
        "coverage": coverage or {},
        "artifacts": sorted(set(f for f in os.listdir(run_dir) if os.path.isfile(os.path.join(run_dir, f))) | {"manifest.json"}),
    }
    if extra:
        manifest.update(extra)
    write_json(os.path.join(run_dir, "manifest.json"), manifest)
    return manifest


def import_legacy(legacy_dir, out_root, root, base_commit, level, context, scope, project=""):
    """把旧版产物固化为快照。base_commit 由调用方显式提供，不从报告猜测。"""
    from git_changes import resolve_commit
    legacy_dir = os.path.abspath(legacy_dir)
    if not os.path.isfile(os.path.join(legacy_dir, "judgment.json")) or not os.path.isfile(os.path.join(legacy_dir, "findings.json")):
        raise ValueError("旧版基线至少需要 judgment.json 和 findings.json；仅有 MD/HTML 不能导入")
    target = resolve_commit(root, base_commit)
    compatibility = current_compatibility(level, context, scope)
    jd = load_json(os.path.join(legacy_dir, "judgment.json"), {}) or {}
    old_version = (jd.get("meta") or {}).get("rules_version")
    if old_version and old_version != compatibility["rules_version"]:
        raise ValueError("旧报告规则版本 %s 与当前 %s 不同，须重新全量审计" % (old_version, compatibility["rules_version"]))
    run_id, run_dir = create_run_dir(out_root, target)
    for name in os.listdir(legacy_dir):
        src = os.path.join(legacy_dir, name)
        if os.path.isfile(src) and name not in ("manifest.json", "issues.json", "latest.json"):
            shutil.copy2(src, os.path.join(run_dir, name))
    evidence_root = root if target == resolve_commit(root, "HEAD") else ""
    issues = collect_current_issues(run_dir, evidence_root, target)
    write_issues(run_dir, issues, target, warnings=["旧版产物由调用方指定对应 commit；检测器实现版本无法回溯校验"])
    build_manifest(run_id, run_dir, "full", root, project, target, compatibility,
                   root_full_audit_id=run_id, commit_bound=True,
                   extra={"legacy_import": True, "legacy_source": legacy_dir})
    write_latest(out_root, run_id, run_dir)
    from incremental_pipeline import mirror_run
    mirror_run(run_dir, out_root)
    return run_dir


def main():
    ap = argparse.ArgumentParser(description="审计快照与旧版基线导入")
    sub = ap.add_subparsers(dest="command", required=True)
    imp = sub.add_parser("import-legacy", help="导入含 JSON 产物的旧版全量报告")
    imp.add_argument("legacy_dir")
    imp.add_argument("--root", required=True, help="被审项目根目录")
    imp.add_argument("--out", required=True, help="审计快照根目录")
    imp.add_argument("--base-commit", required=True, help="旧报告实际对应的 commit（显式确认）")
    imp.add_argument("--level", default="L1", choices=["L1", "L2", "L3"])
    imp.add_argument("--context", default="{}")
    imp.add_argument("--scope", default="")
    imp.add_argument("--project", default="")
    args = ap.parse_args()
    if args.command == "import-legacy":
        try:
            context = json.loads(args.context)
            run_dir = import_legacy(args.legacy_dir, args.out, args.root, args.base_commit,
                                    args.level, context, args.scope, args.project)
        except Exception as exc:
            print("旧版基线导入失败：%s" % exc, file=sys.stderr)
            return 1
        print("旧版基线已导入：%s" % run_dir)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
