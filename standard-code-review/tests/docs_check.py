#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""文档一致性与示例检查（零依赖，Python 3.8+）。

检查 SKILL/references 中的本地链接、脚本引用、CLI 示例参数、JSON 代码块、
references/examples 下的最小合法产物，以及高风险误导表述和敏感本机路径。
"""
import argparse
import ast
import json
import os
import re
import sys
from urllib.parse import unquote

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
SCRIPTS = os.path.join(SKILL, "scripts")
EXAMPLES = os.path.join(SKILL, "references", "examples")
MD_FILES = [os.path.join(SKILL, "SKILL.md")]
if os.path.isdir(os.path.join(SKILL, "references")):
    for name in sorted(os.listdir(os.path.join(SKILL, "references"))):
        if name.endswith(".md"):
            MD_FILES.append(os.path.join(SKILL, "references", name))

SCHEMAS = {
    "manifest.example.json": ("code-audit/manifest/v1", ["run_id", "audit_mode", "target_commit", "commit_bound", "compatibility", "coverage", "artifacts"]),
    "latest.example.json": ("code-audit/latest/v1", ["run_id", "run_dir", "manifest", "updated_at"]),
    "issues.example.json": ("code-audit/issues/v2", ["target_commit", "counts", "warnings", "issues"]),
    "changes.example.json": ("code-audit/changes/v1", ["repository_root", "base_commit", "target_commit", "commits", "files", "summary", "tracked_worktree_clean"]),
    "review_plan.example.json": ("code-audit/review-plan/v1", ["mode", "base_commit", "target_commit", "requires_full", "scan_files", "inherited_files", "not_reviewed", "summary"]),
    "recheck.example.json": ("code-audit/recheck/v1", ["generated_at", "items"]),
    "delta_report.example.json": ("code-audit/delta/v1", ["base_commit", "target_commit", "baseline_run_id", "conclusion", "scope", "counts", "items"]),
    "pipeline.example.json": (None, ["meta", "steps"]),
    "summary_report.example.json": ("code-audit/summary/v1", ["generated_at", "project", "conclusion", "sources", "missing_sources", "severity_counts", "items"]),
    "delta_findings.example.json": (None, ["meta", "findings"]),
    "overrides.example.json": (None, []),
    "issue_reviews.example.json": (None, ["reviews"]),
    "attack_paths.example.json": (None, ["paths", "bugs"]),
}
ISSUE_STATUSES = {"new", "open", "fixed_pending", "fixed", "reopened", "waived", "obsolete"}
STEP_STATUSES = {"done", "failed", "skipped", "not_executed", "inherited", "partial"}
SEVERITIES = {"critical", "high", "medium", "low", "unrated", "pending"}
BANNED_PHRASES = [
    "inherited=本轮已执行", "fixed_pending=已修复", "局部 not_found = 全项目通过",
    "基线继承即本轮已执行", "无需证据即可关闭",
]
SENSITIVE_RE = re.compile(r"(?:/Users/|/tmp/|/home/|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
EXPECTED_DEFAULTS = {
    "audit_pipeline.py": {"--mode": "auto", "--target": "HEAD", "--level": "L1"},
    "audit_engine.py": {"--level": "L1", "--max-bytes": 5 * 1024 * 1024},
    "scan_stack.py": {"--max-bytes": 5 * 1024 * 1024},
    "lookup_vulns.py": {"--batch-size": 500, "--timeout": 30},
    "history_secrets.py": {"--max-commits": 300},
    "deps_resolve.py": {"--timeout": 180},
    "license_check.py": {"--timeout": 10},
    "audit_snapshot.py": {"--level": "L1", "--context": "{}", "--scope": ""},
}


def load_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def markdown_files():
    return [p for p in MD_FILES if os.path.isfile(p)]


def check_links_and_refs(errors):
    link_re = re.compile(r"\[[^\]]*\]\(\s*(?:<([^>]+)>|([^\s)]+))")
    path_re = re.compile(r"\b((?:scripts|references|rules|tests)/[A-Za-z0-9_./-]+\.(?:py|md|json))")
    for path in markdown_files():
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        base = os.path.dirname(path)
        for match in link_re.finditer(text):
            target = (match.group(1) or match.group(2) or "").strip()
            if not target or target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target = unquote(target.split("#", 1)[0])
            if not target or "<" in target or ">" in target or target.startswith("/"):
                continue
            if not os.path.exists(os.path.normpath(os.path.join(base, target))):
                errors.append("%s：失效链接 %s" % (os.path.relpath(path, SKILL), target))
        for match in path_re.finditer(text):
            rel = match.group(1)
            if not os.path.exists(os.path.join(SKILL, rel)):
                errors.append("%s：引用不存在 %s" % (os.path.relpath(path, SKILL), rel))


def argparse_options(script):
    with open(script, "r", encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=script)
    options = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or node.func.attr != "add_argument":
            continue
        for arg in node.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith("--"):
                options.add(arg.value)
    return options


def literal_default(node):
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError):
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mult, ast.Div, ast.Add, ast.Sub)):
            left, right = literal_default(node.left), literal_default(node.right)
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.Div):
                return left / right
            if isinstance(node.op, ast.Add):
                return left + right
            return left - right
        raise ValueError("not a literal")


def argparse_defaults(script):
    with open(script, "r", encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=script)
    defaults = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or node.func.attr != "add_argument":
            continue
        option = next((arg.value for arg in node.args if isinstance(arg, ast.Constant) and
                       isinstance(arg.value, str) and arg.value.startswith("--")), None)
        if not option:
            continue
        for keyword in node.keywords:
            if keyword.arg == "default":
                try:
                    defaults[option] = literal_default(keyword.value)
                except ValueError:
                    pass
    return defaults


def bash_commands(text):
    commands = []
    in_bash = False
    pending = ""
    for line in text.splitlines():
        if line.strip().startswith("```"):
            if in_bash and pending:
                commands.append(pending)
                pending = ""
            in_bash = line.strip() == "```bash" if not in_bash else False
            continue
        if not in_bash:
            continue
        stripped = line.strip()
        if pending:
            pending += " " + stripped
        else:
            pending = stripped
        if pending.endswith("\\"):
            pending = pending[:-1].rstrip()
        else:
            commands.append(pending)
            pending = ""
    return [c for c in commands if c]


def check_cli(errors):
    options = {}
    for name in os.listdir(SCRIPTS):
        if name.endswith(".py"):
            options[name] = argparse_options(os.path.join(SCRIPTS, name))
    for path in markdown_files():
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        commands = bash_commands(text)
        commands += re.findall(r"python3[^\n`]*", text)
        seen = set()
        for command in commands:
            match = re.search(r"scripts/([A-Za-z0-9_]+\.py)", command)
            if not match or command in seen:
                continue
            seen.add(command)
            script = match.group(1)
            if script not in options:
                errors.append("%s：示例引用未知脚本 %s" % (os.path.relpath(path, SKILL), script))
                continue
            for option in re.findall(r"--[A-Za-z0-9][A-Za-z0-9-]*", command):
                if option not in options[script]:
                    errors.append("%s：%s 不支持示例参数 %s" % (
                        os.path.relpath(path, SKILL), script, option))


def check_cli_defaults(errors):
    for name, expected in EXPECTED_DEFAULTS.items():
        actual = argparse_defaults(os.path.join(SCRIPTS, name))
        for option, value in expected.items():
            if actual.get(option) != value:
                errors.append("%s：%s 默认值应为 %r，实际 %r；若属有意变更须同步文档和本检查" % (
                    name, option, value, actual.get(option)))


def json_blocks(text):
    return re.findall(r"```json\s*\n(.*?)```", text, flags=re.S)


def check_json_examples(errors):
    for path in markdown_files():
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        for idx, block in enumerate(json_blocks(text), 1):
            try:
                json.loads(block)
            except ValueError as exc:
                errors.append("%s：第 %d 个 JSON 代码块无效：%s" % (os.path.relpath(path, SKILL), idx, exc))
    if not os.path.isdir(EXAMPLES):
        errors.append("缺少 references/examples 示例目录")
        return
    for name, (schema, required) in sorted(SCHEMAS.items()):
        path = os.path.join(EXAMPLES, name)
        if not os.path.isfile(path):
            errors.append("缺少示例 references/examples/%s" % name)
            continue
        try:
            doc = load_json(path)
        except ValueError as exc:
            errors.append("%s：JSON 无效：%s" % (name, exc))
            continue
        if schema and doc.get("schema") != schema:
            errors.append("%s：schema 应为 %s，实际 %s" % (name, schema, doc.get("schema")))
        for key in required:
            if key not in doc:
                errors.append("%s：缺少顶层字段 %s" % (name, key))
        validate_example(name, doc, errors)


def validate_example(name, doc, errors):
    if name == "manifest.example.json":
        if doc.get("audit_mode") not in ("full", "incremental"):
            errors.append("manifest：audit_mode 非法")
        if not isinstance(doc.get("commit_bound"), bool):
            errors.append("manifest：commit_bound 必须为布尔值")
    elif name == "issues.example.json":
        for issue in doc.get("issues", []):
            if issue.get("status") not in ISSUE_STATUSES:
                errors.append("issues：非法状态 %s" % issue.get("status"))
            for key in ("issue_id", "fingerprint", "identity", "evidence", "source_refs", "history"):
                if key not in issue:
                    errors.append("issues：问题缺少 %s" % key)
    elif name == "review_plan.example.json" and doc.get("mode") != "incremental":
        errors.append("review_plan：示例模式必须为 incremental")
    elif name == "recheck.example.json":
        for row in doc.get("items", []):
            if row.get("status") not in ISSUE_STATUSES:
                errors.append("recheck：非法状态 %s" % row.get("status"))
    elif name == "pipeline.example.json":
        for row in doc.get("steps", []):
            if row.get("status") not in STEP_STATUSES:
                errors.append("pipeline：非法步骤状态 %s" % row.get("status"))
    elif name == "summary_report.example.json":
        for row in doc.get("items", []):
            if row.get("severity") not in SEVERITIES:
                errors.append("summary：非法严重度 %s" % row.get("severity"))
    elif name == "delta_findings.example.json":
        meta = doc.get("meta") or {}
        for key in ("scope", "files", "file_hashes", "files_scanned"):
            if key not in meta:
                errors.append("delta_findings：meta 缺少 %s" % key)
        if set((meta.get("file_hashes") or {})) != set(meta.get("files") or []):
            errors.append("delta_findings：files 与 file_hashes 的路径集合不一致")
    elif name == "issue_reviews.example.json":
        for row in doc.get("reviews", []):
            if row.get("status") in ("fixed", "obsolete", "waived") and (not row.get("evidence") or not row.get("reviewer")):
                errors.append("issue_reviews：关闭/豁免缺少 evidence 或 reviewer")
            if row.get("status") == "waived" and not row.get("waiver_ref"):
                errors.append("issue_reviews：豁免缺少 waiver_ref")


def check_required_docs_and_language(errors):
    required = {
        "references/output-schema.md": ["manifest.json", "issues.json", "changes.json", "review_plan.json", "recheck.json", "delta_report.json", "commit_bound", "fixed_pending"],
        "references/troubleshooting.md": ["latest.json", "commit_bound", "fixed_pending", "symlink", "export-ignore", "ignored", "overrides.json"],
        "references/documentation-audit.md": ["生产者", "消费者", "CLI", "文档差距"],
    }
    for rel, needles in required.items():
        path = os.path.join(SKILL, rel)
        if not os.path.isfile(path):
            errors.append("缺少文档 %s" % rel)
            continue
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        for needle in needles:
            if needle not in text:
                errors.append("%s：缺少必要主题 %s" % (rel, needle))
    for path in markdown_files() + [os.path.join(EXAMPLES, n) for n in SCHEMAS if os.path.isfile(os.path.join(EXAMPLES, n))]:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        for phrase in BANNED_PHRASES:
            if phrase in text:
                errors.append("%s：包含禁止性误导表述 %s" % (os.path.relpath(path, SKILL), phrase))
        match = SENSITIVE_RE.search(text)
        if match:
            errors.append("%s：包含本机/临时敏感路径或私钥标记 %s" % (os.path.relpath(path, SKILL), match.group(0)))


def main():
    ap = argparse.ArgumentParser(description="文档链接、CLI、JSON 示例与结论口径检查")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    errors = []
    checks = [check_links_and_refs, check_cli, check_cli_defaults, check_json_examples, check_required_docs_and_language]
    for check in checks:
        try:
            check(errors)
        except Exception as exc:
            errors.append("%s 执行异常：%r" % (check.__name__, exc))
    if not args.quiet:
        for error in errors:
            print("[FAIL] %s" % error)
    print("文档检查：%d 项检查器，%d 个错误" % (len(checks), len(errors)))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
