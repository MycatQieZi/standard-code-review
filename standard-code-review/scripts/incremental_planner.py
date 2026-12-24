#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段2增量范围规划与历史问题证据复核。"""
import json
import os
from datetime import datetime, timezone

from audit_snapshot import ACTIVE_STATUSES, CLOSED_STATUSES, file_extension, norm_path, norm_text, project_file, stable_hash
from git_changes import scope_changes_to_audit_root

CODE_EXTENSIONS = {
    ".py", ".java", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".c", ".h",
    ".cpp", ".cc", ".cxx", ".hpp", ".cs", ".php", ".rb", ".sh", ".yml", ".yaml",
    ".json", ".xml", ".properties", ".conf", ".env",
}
IGNORED_EXTENSIONS = {".md", ".markdown", ".rst", ".txt", ".png", ".jpg", ".jpeg", ".gif", ".pdf"}
NON_LOCAL_DETECTORS = [
    "attack_surface", "auth_coverage", "exposure", "mechanism", "identity", "sink",
    "bugscan", "bizlogic", "leakscan", "redteam", "deps", "history", "gateway", "license",
]


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def plan_incremental(root, changes, previous_issues, baseline_coverage=None):
    changes = scope_changes_to_audit_root(changes, root)
    files = changes.get("files", [])
    renames = {r.get("old_path"): r.get("path") for r in files
               if r.get("status") == "R" and r.get("old_path")}
    full_reasons = []
    for row in changes.get("outside_files", []):
        full_reasons.append("变更越过被审目录边界：%s" % row.get("path", ""))
    if not changes.get("tracked_worktree_clean", False):
        full_reasons.append("工作区存在已跟踪文件的未提交修改，不能保证扫描内容等于目标 commit")
    if not changes.get("signals_analysis_complete", True):
        full_reasons.append("diff 超过风险信号分析上限，无法可靠界定影响范围")
    if changes.get("untracked_files"):
        full_reasons.append("审计范围存在未跟踪/ignored 文件，不能绑定到目标 commit")
    for row in files:
        signals = set(row.get("signals") or [])
        if row.get("outside_scope"):
            continue
        if "dependency" in signals:
            full_reasons.append("依赖/构建清单变化：%s" % row["path"])
        if "route_or_auth" in signals:
            full_reasons.append("路由或鉴权边界变化：%s" % row["path"])
        if "crypto_or_token" in signals:
            full_reasons.append("加密/签名/令牌实现变化：%s" % row["path"])
        if "global_config" in signals:
            full_reasons.append("全局配置变化：%s" % row["path"])

    scan_files, removed_files, not_reviewed = [], [], list(changes.get("not_reviewed") or [])
    for row in files:
        path = norm_path(row.get("path"))
        if row.get("old_path") and row.get("status") == "R":
            removed_files.append(norm_path(row.get("old_path")))
        if row.get("status") == "D":
            removed_files.append(path)
            continue
        ext = file_extension(path)
        if row.get("binary"):
            continue
        if ext in CODE_EXTENSIONS and os.path.isfile(os.path.join(root, path)):
            scan_files.append(path)
        elif ext not in IGNORED_EXTENSIONS:
            not_reviewed.append({"path": path, "reason": "阶段2局部规则引擎不支持该文件类型"})

    previous_paths = {
        (issue.get("evidence") or {}).get("file")
        for issue in previous_issues
        if issue.get("status") in ACTIVE_STATUSES and (issue.get("evidence") or {}).get("file")
    }
    changed_paths = {norm_path(r.get("path")) for r in files} | {
        norm_path(r.get("old_path")) for r in files if r.get("old_path") and r.get("status") == "R"}
    baseline_files = set((baseline_coverage or {}).get("source_files") or [])
    inherited_files = sorted(baseline_files - set(scan_files) - set(removed_files))
    source_changed = any(file_extension(p) in CODE_EXTENSIONS
                         for p in list(scan_files) + list(removed_files))
    stale = [name for name in NON_LOCAL_DETECTORS] if source_changed else []
    plan = {
        "schema": "code-audit/review-plan/v1",
        "generated_at": utcnow(),
        "mode": "incremental",
        "base_commit": changes.get("base_commit"),
        "target_commit": changes.get("target_commit"),
        "requires_full": sorted(set(full_reasons)),
        "scan_files": sorted(set(scan_files)),
        "removed_files": sorted(set(removed_files)),
        "renames": renames,
        "changed_files": sorted(changed_paths),
        "history_files": sorted(previous_paths),
        "recheck_files": sorted(previous_paths & changed_paths),
        "inherited_files": inherited_files,
        "not_reviewed": not_reviewed,
        "not_rechecked_detectors": stale,
        "limitations": [
            "阶段2只重新执行局部规则初筛；其他检测维度保留基线快照，不视为本轮重新验证。"
        ] if source_changed else [],
        "summary": {
            "scan_files": len(set(scan_files)),
            "removed_files": len(set(removed_files)),
            "recheck_files": len(previous_paths & changed_paths),
            "inherited_files": len(inherited_files),
            "not_reviewed": len(not_reviewed),
        },
    }
    return plan


def _read_lines(root, path):
    full = project_file(root, path)
    if not full:
        return []
    try:
        with open(full, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()
    except OSError:
        return []


def recheck_previous_issues(root, previous_issues, changes, plan):
    """对全部历史活动问题做轻量校验；证据消失只进入 fixed_pending。"""
    file_rows = {r.get("path"): r for r in changes.get("files", [])}
    old_rows = {r.get("old_path"): r for r in changes.get("files", []) if r.get("old_path") and r.get("status") == "R"}
    renames = plan.get("renames") or {}
    target = changes.get("target_commit", "")
    rows = []
    for old in previous_issues:
        if old.get("status") in CLOSED_STATUSES:
            continue
        issue = json.loads(json.dumps(old))
        is_redteam = issue.get("kind") in ("攻击链", "待验证攻击链", "代码级 Bug") or any(
            ref.get("artifact") == "redteam.json" for ref in issue.get("source_refs", []) or [])
        evidence = issue.get("evidence") or {}
        old_path = norm_path(evidence.get("file"))
        path = renames.get(old_path, old_path)
        change = file_rows.get(path) or old_rows.get(old_path)
        result = {
            "issue_id": issue.get("issue_id"),
            "target_commit": target,
            "status": "open" if issue.get("status") in ("new", "reopened") else issue.get("status", "open"),
            "verification": "inherited",
            "note": "关联证据未变更，继承历史结论",
            "evidence": {"file": path} if path else {},
        }
        if is_redteam:
            result["verification"] = "pending"
            result["freshness"] = "inherited"
            result["note"] = "红队结论仅继承为待复核，不视为本轮重新验证"
        if not path:
            rows.append(result)
            continue
        full_path = project_file(root, path)
        if not full_path or not os.path.isfile(full_path):
            result.update({"status": "fixed_pending", "verification": "pending",
                           "note": "原证据文件已删除或重命名后不可定位；须人工确认关闭或迁移"})
            rows.append(result)
            continue
        if not change:
            rows.append(result)
            continue
        raw_hash = evidence.get("raw_line_hash")
        if not raw_hash:
            result.update({"verification": "pending", "note": "文件已变更但旧报告缺少原始证据指纹，保持问题打开并待人工复核"})
            if is_redteam:
                result["freshness"] = "stale"
                result["note"] = "红队旧报告缺少原始证据指纹；保持原生命周期并等待完整复核"
            if result["status"] != "waived" and not (is_redteam and result["status"] == "fixed_pending"):
                result["status"] = "open"
            rows.append(result)
            continue
        lines = _read_lines(root, path)
        matched_line = 0
        for idx, line in enumerate(lines, 1):
            if stable_hash(norm_text(line)) == raw_hash:
                matched_line = idx
                break
        if matched_line:
            if result["status"] != "waived" and not (is_redteam and result["status"] == "fixed_pending"):
                result["status"] = "open"
            result["verification"] = "pending" if is_redteam else "verified"
            result["note"] = ("变更后仍定位到原始证据行，但完整攻击链未重新复核" if is_redteam
                              else "变更后仍定位到原始证据行；问题保持打开")
            result["evidence"].update({"line": matched_line})
        elif is_redteam:
            result.update({"status": "fixed_pending" if old.get("status") == "fixed_pending" else "open",
                           "verification": "pending", "freshness": "stale",
                           "note": "红队原始证据行已变化；完整攻击链待人工复核，不自动判为已修复"})
        else:
            result.update({"status": "fixed_pending", "verification": "pending",
                           "note": "变更后未再定位到原始证据；进入待关闭确认，不自动判为已修复"})
        rows.append(result)
    return rows


def build_md(plan):
    lines = [
        "# 增量审计复核计划", "",
        "- 基线：`%s`" % plan.get("base_commit", ""),
        "- 目标：`%s`" % plan.get("target_commit", ""),
        "- 局部重扫文件：%d ｜ 历史问题关联变更文件：%d ｜ 继承文件：%d" % (
            plan["summary"]["scan_files"], plan["summary"]["recheck_files"], plan["summary"]["inherited_files"]),
        "", "## 局部重扫范围", "",
    ]
    lines += ["- `%s`" % p for p in plan["scan_files"]] or ["- 无代码/配置变更，仅复核历史问题状态。"]
    lines += ["", "## 继承范围", "", "本轮未重新审计的基线文件共 %d 个，完整清单见 review_plan.json。" % len(plan["inherited_files"])]
    if plan.get("not_rechecked_detectors"):
        lines += ["", "## 本轮未重新执行的检测维度", "",
                  "以下检测器产物作为历史快照保留，不表示本轮重新执行：%s。" % "、".join(plan["not_rechecked_detectors"])]
    if plan.get("not_reviewed"):
        lines += ["", "## 未审查项", ""]
        lines += ["- `%s`：%s" % (x.get("path", ""), x.get("reason", "")) for x in plan["not_reviewed"]]
    return "\n".join(lines) + "\n"
