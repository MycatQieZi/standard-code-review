#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段1/2：全量快照收尾，以及基线 + commit diff 的增量审计执行器。"""
import json
import os
import shutil
from copy import deepcopy

from audit_snapshot import (
    apply_issue_reviews, apply_recheck, build_manifest, collect_current_issues,
    compatibility_reasons, current_compatibility, import_legacy, issue_counts,
    finding_fingerprint, load_baseline, load_json, merge_issue_history, write_issues, write_json, write_latest,
    make_issue, raw_line_hash, utcnow,
)
from git_changes import (GitChangeError, collect_changes, resolve_commit, scope_changes_to_audit_root,
                         tracked_worktree_clean, untracked_files, verify_scanned_file_hashes)
from incremental_planner import build_md as plan_md
from incremental_planner import plan_incremental, recheck_previous_issues


GENERATED_SNAPSHOT_FILES = {
    "manifest.json", "issues.json", "latest.json", "pipeline.json", "changes.json", "changes.md",
    "review_plan.json", "review_plan.md", "recheck.json", "recheck.md", "delta_findings.json",
    "delta_findings.md", "delta_report.json", "delta_report.md", "delta_report.html",
    "final_report.md", "final_report.html", "summary_report.json", "summary_report.md", "summary_report.html",
    "report.md", "report.html", "overrides.effective.json",
}
INCREMENTAL_ONLY_FILES = {
    "changes.json", "changes.md", "review_plan.json", "review_plan.md", "recheck.json", "recheck.md",
    "delta_findings.json", "delta_findings.md", "delta_report.json", "delta_report.md", "delta_report.html",
}


def mirror_run(run_dir, out_root):
    """保留旧版 <out>/final_report 等入口；不可变证据仍以 runs/<id> 为准。"""
    os.makedirs(out_root, exist_ok=True)
    for name in os.listdir(run_dir):
        src = os.path.join(run_dir, name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(out_root, name))
    manifest = load_json(os.path.join(run_dir, "manifest.json"), {}) or {}
    if manifest.get("audit_mode") == "full":
        root = os.path.abspath(out_root)
        for name in INCREMENTAL_ONLY_FILES:
            path = os.path.abspath(os.path.join(root, name))
            if os.path.dirname(path) == root and os.path.isfile(path):
                os.remove(path)


def copy_baseline_artifacts(baseline_dir, run_dir):
    for name in os.listdir(baseline_dir):
        src = os.path.join(baseline_dir, name)
        if not os.path.isfile(src) or name in GENERATED_SNAPSHOT_FILES:
            continue
        shutil.copy2(src, os.path.join(run_dir, name))


def mark_redteam_inherited(run_dir, baseline_commit, target_commit):
    """基线红队结果只保留为待复核证据，不冒充本轮静态/动态验证。"""
    path = os.path.join(run_dir, "redteam.json")
    doc = load_json(path)
    if not doc:
        return
    for item in list(doc.get("paths", []) or []) + list(doc.get("bugs", []) or []):
        item["_status"] = "待复核"
        item["freshness"] = "inherited"
        item["_review_reasons"] = ["本轮增量未重新执行红队语义复核，继承基线 %s" % baseline_commit]
        old_verification = item.get("verification") or {}
        item["verification"] = {
            "static": "pending", "dynamic": "not_executed",
            "reviewed_commit": old_verification.get("reviewed_commit") or baseline_commit,
            "reviewer": old_verification.get("reviewer", ""),
            "reviewed_at": old_verification.get("reviewed_at", ""),
        }
        item["provenance"] = {"type": "inherited", "commit": baseline_commit}
    meta = doc.setdefault("meta", {})
    meta["input_origin"] = "inherited"
    meta["baseline_commit"] = baseline_commit
    meta["target_commit"] = target_commit
    meta["current_paths"] = 0
    meta["current_bugs"] = 0
    meta["review_required_paths"] = len(doc.get("paths", []) or [])
    meta["review_required_bugs"] = len(doc.get("bugs", []) or [])
    meta["boundary"] = "基线红队证据继承；本轮未重新做静态语义复核，动态验证未执行"
    write_json(path, doc)


def _context(args):
    if not getattr(args, "context", ""):
        return {}
    value = args.context.strip()
    return json.loads(value) if value else {}


def _full_reason(args, reason, quiet=False):
    if getattr(args, "mode", "auto") == "incremental":
        raise RuntimeError("无法执行增量审计：%s；请先执行 --mode full" % reason)
    if not quiet and not getattr(args, "quiet", False):
        print("[auto] %s；转为全量审计" % reason)
    return None


def preflight(args):
    """返回 (baseline, changes, plan, out_root)；None 表示调用方应执行全量。"""
    root = os.path.abspath(args.root)
    out_root = os.path.abspath(args.out or os.path.join(root, ".audit"))
    expected = current_compatibility(args.level, _context(args), args.scope)
    baseline = load_baseline(out_root, getattr(args, "baseline", None))
    if baseline is None:
        return _full_reason(args, "没有可用的历史快照", args.quiet), None, None, out_root
    if baseline.get("legacy"):
        if getattr(args, "baseline", None) and getattr(args, "base_commit", None):
            import_legacy(baseline["run_dir"], out_root, root, args.base_commit,
                          args.level, _context(args), args.scope, args.project)
            baseline = load_baseline(out_root, baseline["run_dir"])
        else:
            return _full_reason(args, "旧版报告缺少 manifest；须通过 import-legacy 显式绑定 base commit", args.quiet), None, None, out_root
    manifest = baseline.get("manifest") or {}
    base_commit = manifest.get("target_commit")
    if not manifest.get("commit_bound") or not base_commit:
        return _full_reason(args, "最近快照未绑定干净 commit", args.quiet), None, None, out_root
    if not os.path.isfile(os.path.join(baseline["run_dir"], "issues.json")):
        return _full_reason(args, "基线缺少 issues.json 问题台账", args.quiet), None, None, out_root
    reasons = compatibility_reasons(manifest, expected)
    if reasons:
        return _full_reason(args, "；".join(reasons), args.quiet), None, None, out_root
    target = resolve_commit(root, getattr(args, "target", None) or "HEAD")
    head = resolve_commit(root, "HEAD")
    if target != head:
        raise RuntimeError("当前实现扫描工作区内容，--target 必须等于 HEAD；请只读切换工作区后再审计")
    changes = collect_changes(root, base_commit, target, out_root)
    changes = scope_changes_to_audit_root(changes, root)
    if getattr(args, "attack_paths", None):
        return _full_reason(args, "增量阶段不重写攻击链输入；--attack-paths 需要全量复核", args.quiet), None, None, out_root
    plan = plan_incremental(root, changes, baseline.get("issues", []),
                            (manifest.get("coverage") or {}))
    if plan.get("requires_full"):
        return _full_reason(args, "；".join(plan["requires_full"]), args.quiet), None, None, out_root
    return (baseline, changes, plan), None, None, out_root


def run_auto(args):
    """增量成功返回 0；需要全量返回 None。"""
    try:
        prepared, _, _, out_root = preflight(args)
    except GitChangeError as exc:
        return _full_reason(args, str(exc), args.quiet)
    if prepared is None:
        return None
    baseline, changes, plan = prepared
    return run_incremental(args, baseline, changes, plan, out_root)


def merge_findings(baseline_doc, delta_doc, plan):
    """用局部扫描替换同文件证据，再与未触及的基线证据合并。"""
    if not plan.get("scan_files") and not plan.get("removed_files"):
        result = deepcopy(baseline_doc)
        result.setdefault("meta", {}).update({
            "scope": "inherited", "audit_mode": "incremental",
            "baseline_commit": plan.get("base_commit", ""), "target_commit": plan.get("target_commit", ""),
            "files_scanned": 0,
            "incremental_scope": {"rescanned": [], "removed": [], "inherited": plan.get("inherited_files", [])},
        })
        return result
    requested = set(plan.get("scan_files") or [])
    delta_meta = delta_doc.get("meta") or {}
    actual = set(delta_meta.get("files")) if "files" in delta_meta else set(requested)
    removed = set(plan.get("removed_files") or [])
    invalidated = actual | removed
    delta_findings = delta_doc.get("findings", []) or []
    delta_rules = {f.get("rule_id") for f in delta_findings}
    merged = []
    for old in baseline_doc.get("findings", []) or []:
        item = deepcopy(old)
        path = ((item.get("location") or {}).get("file") or "")
        if path and path in invalidated:
            continue
        delta_has_detected = any(f.get("rule_id") == item.get("rule_id") and f.get("status") == "detected"
                                 for f in delta_findings)
        if not path and item.get("rule_id") in delta_rules and item.get("status") == "not_found" and delta_has_detected:
            continue
        item["provenance"] = {"type": "inherited", "commit": plan.get("base_commit", "")}
        merged.append(item)
    for item in delta_findings:
        if item.get("status") != "detected" or item.get("rule_id") == "R-SEC-2.10.1":
            continue
        entry = deepcopy(item)
        entry["provenance"] = {"type": "rescanned", "commit": plan.get("target_commit", "")}
        if not entry.get("location"):
            # 无路径事实（如 has_header）不能由另一个文件的局部 not_found 清除；按事实文本去重。
            duplicate = any(not old.get("location") and old.get("rule_id") == entry.get("rule_id") and
                            old.get("status") == "detected" and old.get("evidence") == entry.get("evidence")
                            for old in merged)
            if duplicate:
                continue
        merged.append(entry)
    present_rules = {f.get("rule_id") for f in merged}
    for item in delta_findings:
        if item.get("rule_id") in present_rules or item.get("status") == "detected":
            continue
        if item.get("status") == "manual_required":
            continue
        entry = deepcopy(item)
        entry["evidence"] = "本轮仅局部扫描 %d 个文件；未命中只适用于该范围，其余结论继承基线" % len(actual)
        entry["provenance"] = {"type": "partial_scope", "commit": plan.get("target_commit", "")}
        merged.append(entry)
        present_rules.add(entry.get("rule_id"))
    result = deepcopy(baseline_doc)
    old_files = set((baseline_doc.get("meta") or {}).get("files") or [])
    current_files = sorted((old_files - removed) | actual)
    meta = result.setdefault("meta", {})
    meta.update({
        "scope": "merged_incremental",
        "audit_mode": "incremental",
        "baseline_commit": plan.get("base_commit", ""),
        "target_commit": plan.get("target_commit", ""),
        "files": current_files,
        "files_scanned": len(actual),
        "incremental_scope": {
            "rescanned": sorted(actual), "removed": sorted(removed), "skipped": sorted(requested - actual),
            "inherited": sorted(old_files - invalidated),
        },
    })
    if delta_doc.get("meta", {}).get("generated_at"):
        meta["generated_at"] = delta_doc["meta"]["generated_at"]
    result["findings"] = merged
    return result


def new_screening_candidates(baseline_doc, delta_doc, root, target_commit):
    """保留同规则不同位置的新命中，避免规则级矩阵掩盖本次新增候选。"""
    old_fps = {(f.get("fingerprint") or finding_fingerprint(f.get("rule_id"), f.get("status"), f.get("location")))
               for f in baseline_doc.get("findings", []) or [] if f.get("status") == "detected"}
    candidates = []
    for f in delta_doc.get("findings", []) or []:
        if f.get("status") != "detected" or not f.get("location"):
            continue
        fp = f.get("fingerprint")
        if fp and fp in old_fps:
            continue
        loc = f.get("location") or {}
        source_key = "%s|%s" % (f.get("rule_id", ""), fp or "")
        issue = make_issue(
            "新增初筛候选", source_key, "%s %s" % (f.get("clause", ""), f.get("title", "")),
            f.get("severity_base") or "pending", f.get("evidence", ""),
            "人工确认是否构成真实缺陷；确认前不得视为已通过", loc,
            verification="pending", redline=not f.get("waivable", True), root=root,
            extra={"artifact": "delta_findings.json", "rule_id": f.get("rule_id"), "clause": f.get("clause")})
        issue["first_seen_commit"] = target_commit
        issue["last_seen_commit"] = target_commit
        issue["fresh_evidence"] = True
        candidates.append(issue)
    return candidates


def mark_fresh_evidence(issues, delta_doc, root):
    """只有本轮局部扫描里的真实证据才可重开正式问题，继承产物不算复发。"""
    detected = [f for f in delta_doc.get("findings", []) or [] if f.get("status") == "detected"]
    for issue in issues:
        if issue.get("kind") == "新增初筛候选":
            issue["fresh_evidence"] = True
            continue
        rid = issue.get("rule_id")
        if not rid:
            continue
        evidence = issue.get("evidence") or {}
        for finding in detected:
            if finding.get("rule_id") != rid:
                continue
            loc = finding.get("location") or {}
            if not evidence.get("file"):
                issue["fresh_evidence"] = True
                break
            if loc.get("file") != evidence.get("file"):
                continue
            new_hash = raw_line_hash(root, loc.get("file"), loc.get("line"))
            if new_hash and new_hash == evidence.get("raw_line_hash"):
                issue["fresh_evidence"] = True
                break
    return issues


def effective_overrides(baseline_dir, delta_doc, rechecks, plan, run_dir, overrides_path=None):
    original = load_json(overrides_path or os.path.join(baseline_dir, "overrides.json"), {}) or {}
    result = deepcopy(original)
    delta_detected_rules = {f.get("rule_id") for f in delta_doc.get("findings", []) if f.get("status") == "detected"}
    pending_rules = set()
    for row in rechecks:
        if row.get("verification") == "pending" or row.get("status") == "fixed_pending":
            # recheck 行不复制整份问题，规则映射由调用方通过 _rule_id 可选注入。
            if row.get("rule_id"):
                pending_rules.add(row["rule_id"])
    changed = set(plan.get("changed_files") or [])
    for key, override in list(result.items()):
        if key.startswith("_") or not isinstance(override, dict):
            continue
        evidence = override.get("evidence")
        ev_text = " ".join(str(x) for x in evidence) if isinstance(evidence, list) else str(evidence or "")
        evidence_changed = any(path and path in ev_text for path in changed)
        if evidence_changed or key in pending_rules or (key in delta_detected_rules and override.get("verdict") in ("符合", "不适用")):
            result.pop(key, None)
    review = result.get("_review") or {}
    review.update({
        "reviewed_files": plan.get("scan_files", []),
        "not_reviewed": [
            "其余文件继承基线，本轮未重新审查",
        ] + ["%s：%s" % (x.get("path", ""), x.get("reason", "")) for x in plan.get("not_reviewed", [])],
        "notes": "增量复核：局部规则初筛 + 历史问题证据校验；非局部检测器未重新执行",
    })
    result["_review"] = review
    path = os.path.join(run_dir, "overrides.effective.json")
    write_json(path, result)
    return path


def _steps_for_incremental(changes, plan):
    inherited = [
        ("envcheck", "环境预检"), ("background", "项目背景初调"), ("vulns", "依赖漏洞查询"),
        ("surface", "攻击面初勘"), ("auth", "鉴权覆盖分析"), ("endpointdisp", "匿名接口处置对账"),
        ("sanitization", "脱敏副本识别"), ("outbound", "外部连接清单"), ("secrets", "密钥凭据清单"),
        ("exposure", "暴露面与开关扫描"), ("mechanism", "机制体检"), ("identity", "身份参数溯源"),
        ("sink", "sink 扩展扫描"), ("bugscan", "代码级缺陷检测"), ("bizlogic", "业务逻辑检查清单"),
        ("leakscan", "敏感信息泄露检测"), ("redteam", "攻击者视角推演"), ("deps", "传递依赖解析"),
        ("history", "历史提交密钥扫描"), ("gateway", "网关/WAF 证据"), ("license", "许可证与恶意包检查"),
        ("coverage", "检测覆盖账本"),
    ]
    steps = [
        {"step": "changes", "title": "Git 变更采集", "desc": "基线与目标 commit 的连续变更", "status": "done",
         "reason": "", "artifacts": ["changes.json"]},
        {"step": "plan", "title": "增量范围规划", "desc": "局部重扫、历史复核与基线继承", "status": "done",
         "reason": "", "artifacts": ["review_plan.json"]},
    ]
    for key, title in inherited:
        steps.append({"step": key, "title": title, "desc": "基线快照证据", "status": "inherited",
                      "reason": "本轮未重新执行，不得解读为完成全量复验", "artifacts": []})
    return steps


def _delta_conclusion(issues, target, scope_incomplete=False):
    current = []
    for issue in issues:
        events = [e for e in issue.get("history", []) if e.get("commit") == target]
        if events or issue.get("first_seen_commit") == target or issue.get("fixed_commit") == target:
            current.append(issue)
    blocking = [i for i in current if i.get("kind") != "新增初筛候选" and
                i.get("status") in ("new", "reopened") and
                (i.get("redline") or i.get("severity") in ("critical", "high"))]
    pending = [i for i in current if i.get("status") in ("new", "reopened", "fixed_pending") or
               (i.get("verification") == "pending" and i.get("status") != "fixed")]
    if blocking:
        return "不通过（本次增量发现红线或高危新增/复发问题）"
    if pending or scope_incomplete:
        return "待人工确认（新增、复发或待关闭问题需要复核）"
    waived = [i for i in current if i.get("status") == "waived"]
    if waived:
        return "有条件通过（本次增量含已登记书面豁免，仅限增量覆盖范围）"
    return "未发现新增或复发问题（仅限本轮增量覆盖范围）"


def build_delta_report(run_dir, args, baseline, changes, plan, issues_doc, steps):
    from audit_pipeline import md_to_html
    issues = issues_doc.get("issues", [])
    target = changes["target_commit"]
    current = [i for i in issues if i.get("last_seen_commit") == target or i.get("fixed_commit") == target or
               any(e.get("commit") == target for e in i.get("history", []))]
    conclusion = _delta_conclusion(issues, target, bool(plan.get("not_reviewed")))
    counts = issue_counts(current)
    lines = [
        "# 代码安全增量审计报告", "",
        "- 项目：%s" % (args.project or "—"),
        "- 基线：`%s`（run `%s`）" % (changes["base_commit"], baseline["manifest"].get("run_id", "")),
        "- 目标：`%s`" % target,
        "- 提交：%d 个 ｜ 变更文件：%d 个 ｜ 局部重扫：%d 个" % (
            changes["summary"]["commits"], changes["summary"]["files"], plan["summary"]["scan_files"]),
        "- **增量结论：%s**" % conclusion,
        "", "> 本报告是“基线 + 本次变更”的快照复核，不等同于重新完成全量审计。基线继承范围及未执行检测器必须一并阅读。", "",
        "## 一、本轮范围", "",
        "- 局部重扫：%s" % ("、".join("`%s`" % p for p in plan["scan_files"]) or "无代码/配置文件变更"),
        "- 基线继承文件：%d 个（完整清单见 review_plan.json）" % len(plan.get("inherited_files", [])),
        "- 历史问题关联变更文件：%d 个" % plan["summary"]["recheck_files"],
        "- 未审查项：%d 个" % len(plan.get("not_reviewed", [])),
        "",
    ]
    if plan.get("not_rechecked_detectors"):
        lines += ["本轮未重新执行的非局部检测器：`%s`。其产物为基线证据，不表示本轮重新验证。" %
                  "、".join(plan["not_rechecked_detectors"]), ""]
    lines += ["## 二、问题变化", "",
              "新增 %d ｜ 持续/仍打开 %d ｜ 复发 %d ｜ 待关闭 %d ｜ 已关闭 %d" % (
                  counts.get("new", 0), counts.get("open", 0), counts.get("reopened", 0),
                  counts.get("fixed_pending", 0), counts.get("fixed", 0) + counts.get("obsolete", 0)), "",
              "| 问题 ID | 状态 | 级别 | 类型 | 问题 | 位置 | 本轮核验 |", "|---|---|---|---|---|---|---|"]
    for issue in current:
        ev = issue.get("evidence") or {}
        loc = ("%s:%s" % (ev.get("file", ""), ev.get("line", ""))).strip(":")
        lines.append("| `%s` | %s | %s | %s | %s | `%s` | %s |" % (
            issue.get("issue_id"), issue.get("status"), issue.get("severity"), issue.get("kind"),
            str(issue.get("title", "")).replace("|", "/"), loc or "—",
            str(issue.get("verification", "")).replace("|", "/")))
    if not current:
        lines.append("| — | 无变化 | — | — | 本轮没有新增、状态变化或仍需展示的活动问题 | — | 继承 |")
    lines += ["", "## 三、历史问题复核说明", "",
              "1. 关联文件未变化的问题继承原状态；原始证据仍存在时保持打开。",
              "2. 原始证据消失只进入 `fixed_pending`，必须由复核人提供复测证据后才能转为 `fixed`。",
              "3. 已关闭问题再次出现在有效判定结果中时标记 `reopened`，沿用原问题 ID。",
              "4. 局部扫描的 `not_found` 只覆盖本轮文件，不覆盖其他基线证据。", "",
              "## 四、提交清单", "",
              "| Commit | 作者 | 标题 |", "|---|---|---|"]
    for c in changes.get("commits", []):
        lines.append("| `%s` | %s | %s |" % (c["commit"][:12], c["author"], c["subject"].replace("|", "/")))
    if not changes.get("commits"):
        lines.append("| — | — | 基线与目标 commit 相同，无新增提交 |")
    md = "\n".join(lines) + "\n"
    with open(os.path.join(run_dir, "delta_report.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    if md_to_html:
        with open(os.path.join(run_dir, "delta_report.html"), "w", encoding="utf-8") as fh:
            fh.write(md_to_html(md, "代码安全增量审计报告 - %s" % (args.project or "项目")))
    doc = {
        "schema": "code-audit/delta/v1", "generated_at": utcnow(),
        "base_commit": changes["base_commit"], "target_commit": target,
        "baseline_run_id": baseline["manifest"].get("run_id"), "conclusion": conclusion,
        "scope": {"scan_files": plan["scan_files"], "inherited_files": plan["inherited_files"],
                  "not_reviewed": plan["not_reviewed"], "not_rechecked_detectors": plan.get("not_rechecked_detectors", [])},
        "counts": counts, "items": current,
    }
    write_json(os.path.join(run_dir, "delta_report.json"), doc)
    return conclusion


def run_incremental(args, baseline, changes, plan, out_root):
    from audit_pipeline import build_final, run_step
    from audit_snapshot import create_run_dir
    root = os.path.abspath(args.root)
    started = utcnow()
    run_id, run_dir = create_run_dir(out_root, changes["target_commit"])
    copy_baseline_artifacts(baseline["run_dir"], run_dir)
    mark_redteam_inherited(run_dir, changes["base_commit"], changes["target_commit"])
    P = lambda name: os.path.join(run_dir, name)
    write_json(P("changes.json"), changes)
    with open(P("changes.md"), "w", encoding="utf-8") as fh:
        from git_changes import build_md as changes_md
        fh.write(changes_md(changes))
    write_json(P("review_plan.json"), plan)
    with open(P("review_plan.md"), "w", encoding="utf-8") as fh:
        fh.write(plan_md(plan))
    rechecks = recheck_previous_issues(root, baseline.get("issues", []), changes, plan)
    # 供人工 override 失效判断使用的规则映射。
    old_by_id = {i.get("issue_id"): i for i in baseline.get("issues", [])}
    for row in rechecks:
        row["rule_id"] = (old_by_id.get(row.get("issue_id")) or {}).get("rule_id")
    write_json(P("recheck.json"), {"schema": "code-audit/recheck/v1", "generated_at": utcnow(), "items": rechecks})

    baseline_findings = load_json(os.path.join(baseline["run_dir"], "findings.json"))
    if not baseline_findings:
        raise RuntimeError("基线缺少 findings.json，无法合并局部结果")
    empty_meta = deepcopy(baseline_findings.get("meta") or {})
    empty_meta.update({
        "generated_at": utcnow(), "root": root, "files_scanned": 0, "files": [],
        "file_hashes": {}, "scope": "partial", "summary": {},
    })
    delta_doc = {"meta": empty_meta, "findings": []}
    if plan["scan_files"]:
        cmd = [root, "--level", args.level, "--files-from", P("review_plan.json"),
               "--json", P("delta_findings.json"), "--md", P("delta_findings.md"), "--quiet"]
        if os.path.exists(P("stack.json")):
            cmd += ["--scan-json", P("stack.json")]
        if os.path.exists(P("vulns.json")):
            cmd += ["--vulns-json", P("vulns.json")]
        ok, dur, msg = run_step("audit_engine.py", cmd)
        if not ok:
            raise RuntimeError("局部规则初筛失败：%s" % msg)
        delta_doc = load_json(P("delta_findings.json"), delta_doc)
    else:
        write_json(P("delta_findings.json"), delta_doc)

    requested = set(plan.get("scan_files") or [])
    actual = set((delta_doc.get("meta") or {}).get("files") or [])
    skipped = sorted(requested - actual)
    if skipped:
        plan["requested_scan_files"] = sorted(requested)
        plan["scan_files"] = sorted(actual)
        plan["skipped_files"] = [{"path": p, "reason": "文件在精确扫描阶段被跳过（缺失/二进制/超限/不可读）"}
                                  for p in skipped]
        plan["not_reviewed"] = list(plan.get("not_reviewed") or []) + plan["skipped_files"]
        plan["inherited_files"] = sorted(set(plan.get("inherited_files") or []) | set(skipped))
        plan["summary"]["scan_files"] = len(actual)
        plan["summary"]["inherited_files"] = len(plan["inherited_files"])
        plan["summary"]["not_reviewed"] = len(plan["not_reviewed"])
        write_json(P("review_plan.json"), plan)
        with open(P("review_plan.md"), "w", encoding="utf-8") as fh:
            fh.write(plan_md(plan))

    hash_errors = verify_scanned_file_hashes(root, changes["target_commit"],
                                             (delta_doc.get("meta") or {}).get("file_hashes") or {})
    if hash_errors:
        raise RuntimeError("增量扫描内容与目标 commit 不一致，拒绝发布快照：%s" % hash_errors[:3])

    merged = merge_findings(baseline_findings, delta_doc, plan)
    write_json(P("findings.json"), merged)
    ov = effective_overrides(baseline["run_dir"], delta_doc, rechecks, plan, run_dir,
                             getattr(args, "overrides", None))
    jargs = [P("findings.json"), "--overrides", ov, "--json", P("judgment.json"),
             "--md", P("judgment.md"), "--quiet"]
    if args.context:
        jargs += ["--context", args.context]
    ok, dur, msg = run_step("judge.py", jargs)
    if not ok:
        raise RuntimeError("增量判定失败：%s" % msg)
    shutil.copy2(ov, P("overrides.json"))
    rargs = ["--judgment", P("judgment.json"), "--findings", P("findings.json"),
             "--project", args.project, "--auditor", args.auditor, "--scope", args.scope,
             "--out", P("report.md"), "--html", P("report.html"), "--quiet"]
    if os.path.exists(P("stack.json")):
        rargs += ["--scan", P("stack.json")]
    if os.path.exists(P("vulns.json")):
        rargs += ["--vulns", P("vulns.json")]
    ok, dur, msg = run_step("report.py", rargs)
    if not ok:
        raise RuntimeError("增量报告生成失败：%s" % msg)

    current = collect_current_issues(run_dir, root, changes["target_commit"])
    current += new_screening_candidates(baseline_findings, delta_doc, root, changes["target_commit"])
    current = mark_fresh_evidence(current, delta_doc, root)
    issues = merge_issue_history(current, baseline.get("issues", []), changes["target_commit"],
                                 mode="incremental", renames=plan.get("renames"))
    issues = apply_recheck(issues, rechecks)
    warnings = []
    if getattr(args, "issue_reviews", None):
        issues, warnings = apply_issue_reviews(issues, args.issue_reviews, changes["target_commit"])
    issues_doc = write_issues(run_dir, issues, changes["target_commit"], changes["base_commit"], warnings)

    steps = _steps_for_incremental(changes, plan)
    steps += [
        {"step": "screen", "title": "局部规则初筛", "desc": "仅扫描变更文件", "status": "done", "reason": "",
         "artifacts": ["delta_findings.json"]},
        {"step": "recheck", "title": "历史问题复核", "desc": "原证据快速定位与待关闭状态", "status": "done",
         "reason": "", "artifacts": ["recheck.json"]},
        {"step": "judge", "title": "当前快照判定", "desc": "基线合并后重新判定", "status": "done", "reason": "",
         "artifacts": ["judgment.json"]},
        {"step": "report", "title": "审计报告", "desc": "当前快照正式报告", "status": "done", "reason": "",
         "artifacts": ["report.md"]},
    ]
    args.audit_mode = "incremental"
    args.baseline_manifest = baseline["manifest"]
    args.changes_doc = changes
    args.review_plan = plan
    args.issues_doc = issues_doc
    build_final(run_dir, args, steps, started)
    steps.append({"step": "final", "title": "最终报告", "desc": "合并当前快照", "status": "done", "reason": "",
                  "artifacts": ["final_report.md", "final_report.html"]})
    ok, dur, msg = run_step("summary_report.py", [run_dir, "--project", args.project,
                            "--json", P("summary_report.json"), "--md", P("summary_report.md"),
                            "--html", P("summary_report.html"), "--quiet"])
    if not ok:
        raise RuntimeError("增量问题汇总失败：%s" % msg)
    steps.append({"step": "summary", "title": "简易版问题汇总", "desc": "当前活动问题", "status": "done", "reason": "",
                  "artifacts": ["summary_report.md", "summary_report.html", "summary_report.json"]})
    conclusion = build_delta_report(run_dir, args, baseline, changes, plan, issues_doc, steps)
    write_json(P("pipeline.json"), {
        "meta": {"project": args.project, "root": root, "out": run_dir, "level": args.level,
                 "audit_mode": "incremental", "baseline_commit": changes["base_commit"],
                 "target_commit": changes["target_commit"], "started_at": started,
                 "finished_at": utcnow(), "boundary": "基线+增量；非全量复验"},
        "steps": steps,
    })
    coverage = {
        "source_files": merged.get("meta", {}).get("files", []),
        "scan_files": plan["scan_files"], "inherited_files": plan["inherited_files"],
        "not_reviewed": plan["not_reviewed"], "not_rechecked_detectors": plan.get("not_rechecked_detectors", []),
    }
    publication_errors = []
    if resolve_commit(root, "HEAD") != changes["target_commit"]:
        publication_errors.append("扫描期间 HEAD 已变化")
    if not tracked_worktree_clean(root):
        publication_errors.append("扫描期间出现未提交的 tracked 修改")
    excludes = []
    rel = os.path.relpath(out_root, root).replace(os.sep, "/")
    if rel != "." and not rel.startswith("../"):
        excludes.append(rel)
    remaining_untracked = untracked_files(root, excludes)
    if remaining_untracked:
        publication_errors.append("扫描期间出现未跟踪/ignored 文件：%s" % remaining_untracked[:5])
    if publication_errors:
        raise RuntimeError("增量发布前一致性校验失败，latest 未更新：%s" % "；".join(publication_errors))
    build_manifest(run_id, run_dir, "incremental", root, args.project, changes["target_commit"],
                   current_compatibility(args.level, _context(args), args.scope), baseline=baseline,
                   root_full_audit_id=baseline["manifest"].get("root_full_audit_id", ""),
                   commit_bound=True, coverage=coverage, extra={"delta_conclusion": conclusion})
    write_latest(out_root, run_id, run_dir)
    mirror_run(run_dir, out_root)
    if not args.quiet:
        print("增量审计产物：%s" % run_dir)
        print("增量结论：%s" % conclusion)
    return 0


def finalize_full_snapshot(args, run_id, run_dir, out_root, baseline, steps):
    """全量流水线完成后建立问题台账与 commit 绑定快照。"""
    root = os.path.abspath(args.root)
    source_root = os.path.abspath(getattr(args, "scan_root", root))
    findings = load_json(os.path.join(run_dir, "findings.json"), {}) or {}
    target = ""
    untracked = []
    commit_bound = False
    binding_errors = []
    try:
        target = resolve_commit(root, getattr(args, "target", None) or "HEAD")
        untracked = list(getattr(args, "scan_untracked", []) or [])
        if getattr(args, "scan_snapshot", False):
            binding_errors += verify_scanned_file_hashes(
                root, target, (findings.get("meta") or {}).get("file_hashes") or {})
            if resolve_commit(root, "HEAD") != target:
                binding_errors.append("全量扫描期间 HEAD 已变化")
            if not tracked_worktree_clean(root):
                binding_errors.append("全量扫描结束后工作区存在 tracked 修改")
            excludes = []
            rel = os.path.relpath(out_root, root).replace(os.sep, "/")
            if rel != "." and not rel.startswith("../"):
                excludes.append(rel)
            remaining = untracked_files(root, excludes)
            if remaining:
                binding_errors.append("全量扫描结束后出现未跟踪/ignored 文件：%s" % remaining[:5])
            commit_bound = not binding_errors
        else:
            binding_errors.append(getattr(args, "scan_snapshot_error", "") or "未使用 commit 快照")
    except GitChangeError as exc:
        binding_errors.append(str(exc))
        commit_bound = False
    previous = baseline.get("issues", []) if baseline and not baseline.get("legacy") else []
    current = collect_current_issues(run_dir, source_root, target)
    issues = merge_issue_history(current, previous, target, mode="full")
    warnings = []
    if getattr(args, "issue_reviews", None):
        issues, warnings = apply_issue_reviews(issues, args.issue_reviews, target)
    issues_doc = write_issues(run_dir, issues, target, warnings=warnings)
    # 初次最终报告生成时 issues 尚未建立；台账落地后重建一次，确保 fixed/obsolete
    # 不会继续出现在待复核/P2，fixed_pending 与 summary 使用同一生命周期口径。
    from audit_pipeline import build_final, run_step
    args.issues_doc = issues_doc
    pipeline_doc = load_json(os.path.join(run_dir, "pipeline.json"), {}) or {}
    build_final(run_dir, args, steps, (pipeline_doc.get("meta") or {}).get("started_at") or utcnow())
    ok, dur, msg = run_step("summary_report.py", [run_dir, "--project", args.project,
                            "--json", os.path.join(run_dir, "summary_report.json"),
                            "--md", os.path.join(run_dir, "summary_report.md"),
                            "--html", os.path.join(run_dir, "summary_report.html"), "--quiet"])
    if not ok:
        raise RuntimeError("全量快照问题汇总回写失败：%s" % msg)
    coverage = {
        "source_files": (findings.get("meta") or {}).get("files", []),
        "scan_files": (findings.get("meta") or {}).get("files", []),
        "inherited_files": [], "not_reviewed": [], "not_rechecked_detectors": [],
        "commit_bound": commit_bound,
    }
    build_manifest(run_id, run_dir, "full", root, args.project, target,
                   current_compatibility(args.level, _context(args), args.scope), baseline=baseline,
                   root_full_audit_id=run_id, commit_bound=commit_bound, coverage=coverage,
                   extra={"untracked_files": untracked if target else [], "commit_binding_errors": binding_errors,
                          "scan_mode": "commit_snapshot" if getattr(args, "scan_snapshot", False) else "worktree"})
    if source_root != root:
        for name in os.listdir(run_dir):
            path = os.path.join(run_dir, name)
            if not os.path.isfile(path) or not name.endswith((".json", ".md", ".html")):
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            if source_root in text:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text.replace(source_root, root))
    write_latest(out_root, run_id, run_dir)
    mirror_run(run_dir, out_root)
    return issues_doc
