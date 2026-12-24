#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""代码审计检测引擎（AUTO 层）。

职责边界（来自融合设计的全局规则）：
- 只读默认：绝不修改源码、不自动修复、不提交。
- 证据与结论分离：本引擎只产出「规则ID + 位置 + 事实」，不产出"符合/不符合"结论。
- 未执行要落盘：无输入或无法执行的规则写 status=not_executed + reason，绝不写"通过"。
- 单一写入者：只写 findings.json；判定矩阵由 judge.py 独占写入。

零依赖，Python 3.8+ 标准库。
"""
import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

from audit_snapshot import file_extension, finding_fingerprint

SKIP_DIRS = {
    ".git", ".svn", ".hg", "node_modules", "vendor", "dist", "build", "target",
    "__pycache__", ".venv", "venv", ".idea", ".vscode", ".gradle", ".m2",
    "coverage", ".next", ".nuxt", "Pods", "DerivedData", ".audit",
}
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".pdf", ".zip", ".gz",
    ".tar", ".jar", ".war", ".class", ".pyc", ".so", ".dll", ".exe", ".woff",
    ".woff2", ".ttf", ".eot", ".min.js",
}
LANG_BY_EXT = {
    ".py": "python", ".java": "java", ".js": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".go": "go", ".rs": "rust",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp",
    ".hpp": "cpp", ".cs": "csharp", ".php": "php", ".rb": "ruby",
    ".sh": "shell", ".yml": "yaml", ".yaml": "yaml", ".json": "json",
    ".xml": "xml", ".properties": "properties", ".conf": "config", ".env": "env",
}
FLAG_MAP = {"I": re.IGNORECASE, "M": re.MULTILINE, "S": re.DOTALL}


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def fnmatch(name, pattern):
    """glob 匹配：完整路径或 basename 任一命中即可（*.py 应匹配 src/app.py）。"""
    import fnmatch as _f
    return _f.fnmatch(name, pattern) or _f.fnmatch(os.path.basename(name), pattern)


def collect_files(root, max_bytes, include_globs, exclude_globs):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            ext = file_extension(name)
            if ext in SKIP_EXT:
                continue
            rel = os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/")
            if any(fnmatch(rel, g) for g in exclude_globs):
                continue
            if include_globs and not any(fnmatch(rel, g) for g in include_globs):
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > max_bytes:
                    continue
                with open(path, "rb") as fh:
                    raw = fh.read()
                if b"\x00" in raw[:4096]:
                    continue
                text = raw.decode("utf-8", errors="replace")
            except (OSError, IOError):
                continue
            out.append({"rel": rel, "lang": LANG_BY_EXT.get(ext, ""), "sha256": hashlib.sha256(raw).hexdigest(),
                        "text": text, "lines": text.splitlines()})
    return out


def collect_exact_files(root, max_bytes, include_globs, exclude_globs, exact_files):
    """按明确文件清单读取，空清单表示不扫描，不能退化为全量遍历。"""
    out = []
    for rel in exact_files:
        rel = str(rel).replace("\\", "/").lstrip("/")
        if not rel or rel.startswith("../") or "/../" in rel:
            continue
        if any(fnmatch(rel, g) for g in exclude_globs):
            continue
        if include_globs and not any(fnmatch(rel, g) for g in include_globs):
            continue
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            continue
        ext = file_extension(rel)
        if ext in SKIP_EXT:
            continue
        try:
            if os.path.getsize(path) > max_bytes:
                continue
            with open(path, "rb") as fh:
                raw = fh.read()
            if b"\x00" in raw[:4096]:
                continue
            text = raw.decode("utf-8", errors="replace")
        except (OSError, IOError):
            continue
        out.append({"rel": rel, "lang": LANG_BY_EXT.get(ext, ""), "sha256": hashlib.sha256(raw).hexdigest(),
                    "text": text, "lines": text.splitlines()})
    return out


def mask_secret(s):
    """证据脱敏：覆盖疑似凭据/证件/卡号，避免报告二次泄露。"""
    s = re.sub(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(-----END)",
               r"\1[REDACTED]\2", s, flags=re.S)
    s = re.sub(r"((?:secret|token|password|passwd|api[_-]?key|appsecret)\s*[:=]\s*['\"])[^'\"]{4,}(['\"])",
               lambda m: m.group(1) + "[REDACTED]" + m.group(2), s, flags=re.I)
    # 配置文件形态：键名可含点号（sm2.req.private.key=...），值可不加引号
    s = re.sub(r"(?i)((?:secret|token|password|passwd|private[._-]?key|api[._-]?key|appsecret)[A-Za-z0-9_.-]*\s*[:=]\s*[\"']?)[A-Za-z0-9+/=_\-]{4,}([\"']?)",
               lambda m: m.group(1) + "[REDACTED]" + m.group(2), s)
    # 兜底：32 位以上十六进制/高熵串（密钥、摘要常量）一律脱敏
    s = re.sub(r"\b[A-Fa-f0-9]{32,}\b", "[REDACTED]", s)
    s = re.sub(r"\b\d{17}[0-9Xx]\b", "[ID_REDACTED]", s)
    s = re.sub(r"\b\d{16,19}\b", "[CARD_REDACTED]", s)
    return s


def make_finding(rule, status, evidence, location=None, reason=None, note=None):
    f = {
        "finding_id": "",
        "rule_id": rule["id"],
        "clause": rule["clause"],
        "title": rule["title"],
        "level": rule["level"],
        "severity_base": rule["sev"],
        "waivable": rule["waivable"],
        "automation": rule["auto"],
        "gb": rule["gb"],
        "top10": rule["top10"],
        "source_ref": rule["source_ref"],
        "status": status,
        "evidence": evidence,
        "rule_version": rule.get("_rules_version", "1.0.0"),
        "detected_at": utcnow(),
    }
    if location:
        f["location"] = location
    f["fingerprint"] = finding_fingerprint(rule["id"], status, location)
    if reason:
        f["reason"] = reason
    if note:
        f["note"] = note
    return f


def level_ge(rule_level, threshold):
    return {"L1": 1, "L2": 2, "L3": 3}.get(rule_level, 1) >= {"L1": 1, "L2": 2, "L3": 3}.get(threshold, 1)


def level_le(rule_level, applicable):
    """适用级别语义：L1 适用于所有应用，L2 适用于处理敏感数据/资金/身份/核心流程的应用（含 L1）。
    因此以应用级别 applicable 运行时，激活规则级别 <= applicable 的全部规则（L2 → L1+L2）。"""
    return {"L1": 1, "L2": 2, "L3": 3}.get(rule_level, 1) <= {"L1": 1, "L2": 2, "L3": 3}.get(applicable, 1)


def run_regex(rule, files, findings):
    pats = rule["det"].get("patterns", [])
    hit = 0
    for p in pats:
        flags = 0
        for ch in p.get("flags", ["I"]):
            flags |= FLAG_MAP.get(ch, 0)
        try:
            rx = re.compile(p["re"], flags)
        except re.error as exc:
            findings.append(make_finding(rule, "not_executed", "",
                                         reason="正则编译失败: %s" % exc))
            continue
        langs, globs, excludes = set(p.get("langs", [])), p.get("globs", []), p.get("exclude", [])
        for f in files:
            if langs and f["lang"] and f["lang"] not in langs:
                continue
            if globs and not any(fnmatch(f["rel"], g) for g in globs):
                continue
            if any(fnmatch(f["rel"], g) for g in excludes):
                continue
            for idx, line in enumerate(f["lines"], 1):
                if rx.search(line):
                    hit += 1
                    findings.append(make_finding(
                        rule, "detected", "命中：%s" % p["label"],
                        location={"file": f["rel"], "line": idx,
                                  "snippet": mask_secret(line.strip())[:200]},
                        note="工具初筛，须人工确认是否构成真实缺陷（规范3.2）"))
    if hit == 0:
        findings.append(make_finding(
            rule, "not_found", "已扫描 %d 个文件，未命中该规则检测模式" % len(files),
            note="未命中不等于符合；须人工复核"))


def run_config(rule, files, findings):
    """配置类检测：只陈述源码中是否发现配置事实，不下结论（配置可能在网关/运维层）。"""
    for chk in rule["det"].get("checks", []):
        key, label = chk.get("key"), chk.get("label", "")
        if key == "has_header":
            name = chk.get("value", "")
            found = [f["rel"] for f in files if name.lower() in f["text"].lower()]
            if found:
                findings.append(make_finding(
                    rule, "detected", "源码中发现 %s 配置：%s" % (name, ", ".join(found[:5])),
                    note="仅证明源码出现该配置，实际响应头须运行时核验"))
            else:
                findings.append(make_finding(
                    rule, "not_found", "源码中未发现 %s 配置" % name,
                    reason="可能配置于网关/反向代理/WAF，本引擎只看代码",
                    note="未发现不等于不符合，须人工确认实际部署配置"))
        elif key == "forbid_pattern":
            try:
                rx = re.compile(chk.get("value", ""), re.I)
            except re.error as exc:
                findings.append(make_finding(rule, "not_executed", "",
                                             reason="配置正则编译失败: %s" % exc))
                continue
            hits = 0
            for f in files:
                for idx, line in enumerate(f["lines"], 1):
                    if rx.search(line):
                        hits += 1
                        findings.append(make_finding(
                            rule, "detected", label,
                            location={"file": f["rel"], "line": idx,
                                      "snippet": mask_secret(line.strip())[:200]},
                            note="工具初筛，须人工确认"))
            if hits == 0:
                findings.append(make_finding(rule, "not_found", "未命中：%s" % label))
        elif key == "require_all_headers":
            attrs = chk.get("value", [])
            cookie_files = [f for f in files if re.search(r"(?i)(cookie|set[-_]?cookie)", f["text"])]
            if not cookie_files:
                findings.append(make_finding(rule, "not_found", "源码中未发现 Cookie 设置",
                                             note="可能由框架默认配置，须人工确认"))
                continue
            for f in cookie_files:
                missing = [a for a in attrs if not re.search(r"(?i)\b%s\b" % re.escape(a), f["text"])]
                if missing:
                    findings.append(make_finding(
                        rule, "detected", "%s 中 Cookie 配置未见属性：%s" % (f["rel"], ", ".join(missing)),
                        note="文本检测可能漏报跨文件配置，须人工确认"))
                else:
                    findings.append(make_finding(rule, "not_found", "%s 中 Cookie 配置含全部属性" % f["rel"],
                                                 note="仅文本层面，运行时须核验"))
        else:
            findings.append(make_finding(rule, "not_executed", "", reason="未知配置检查类型: %s" % key))


def run_dependency(rule, scan_json, vulns_json, findings):
    if not scan_json:
        findings.append(make_finding(
            rule, "not_executed", "",
            reason="未提供 scan_stack.py 产物（--scan-json），无法核查 SBOM/依赖漏洞",
            note="须补做技术栈扫描后再判定，不得写通过"))
        return
    try:
        with open(scan_json, "r", encoding="utf-8") as fh:
            scan = json.load(fh)
    except (OSError, ValueError) as exc:
        findings.append(make_finding(rule, "not_executed", "", reason="读取扫描产物失败: %s" % exc))
        return
    comps = scan.get("findings", [])
    unpinned = [c for c in comps if not c.get("pinned")]
    evidence = "SBOM 组件 %d 个，其中未锁定版本 %d 个（来源：%s）" % (
        len(comps), len(unpinned), os.path.basename(scan_json))
    if unpinned:
        evidence += "；未锁定：%s" % ", ".join(
            "%s@%s" % (c.get("name"), c.get("version") or "?") for c in unpinned[:8])
    if vulns_json:
        try:
            with open(vulns_json, "r", encoding="utf-8") as fh:
                vul = json.load(fh)
            s = vul.get("summary", {})
            sev = s.get("severity_counts", {})
            hi = int(sev.get("CRITICAL", 0) or 0) + int(sev.get("HIGH", 0) or 0)
            evidence += "；OSV 漏洞总数 %d（CRITICAL/HIGH %d）" % (s.get("total_vulns", 0), hi)
        except (OSError, ValueError) as exc:
            findings.append(make_finding(rule, "not_executed", "", reason="读取漏洞产物失败: %s" % exc))
            return
    else:
        evidence += "；未提供漏洞查询产物（--vulns-json），漏洞维度未执行"
    findings.append(make_finding(
        rule, "detected", evidence,
        note="SCA 事实清单；是否存在不可接受漏洞由判定层结合修复版本人工确认"))


def run_manual(rule, findings):
    findings.append(make_finding(
        rule, "manual_required", rule["det"].get("note", "需人工判定"),
        note="该规则为 SEMI/MANUAL，本引擎不自动下结论；须人工采集证据后判定"))


def write_md(path, doc):
    m = doc["meta"]
    lines = [
        "# 代码审计检测报告（AUTO 初筛）", "",
        "- 生成时间：%s" % m["generated_at"],
        "- 项目根目录：`%s`" % m["root"],
        "- 规则库版本：%s（%s）" % (m["rules_version"], m["spec_source"]),
        "- 适用级别：%s ｜ 扫描文件：%d" % (m["level"], m["files_scanned"]), "",
        "> 本报告只列工具初筛事实，**不构成审计结论**。人工复核后由判定器生成符合性判定。", "",
        "## 汇总", "", "| 状态 | 数量 |", "|---|---|",
    ]
    for k in ("detected", "not_found", "not_executed", "manual_required"):
        lines.append("| %s | %d |" % (k, m["summary"].get(k, 0)))
    lines += ["", "## 检测发现", ""]
    for f in doc["findings"]:
        lines.append("### %s [%s] %s" % (f["rule_id"], f["status"], f["title"]))
        lines.append("- 条款：%s ｜ 级别：%s ｜ 基础缺陷级：%s" %
                     (f["clause"], f["level"], f["severity_base"]))
        lines.append("- 依据：%s" % "; ".join(f["source_ref"]))
        lines.append("- 事实：%s" % (f["evidence"] or "（无）"))
        if "location" in f:
            loc = f["location"]
            where = loc.get("file", "")
            if loc.get("line"):
                where += ":%s" % loc["line"]
            lines.append("- 位置：`%s`" % where)
            if loc.get("snippet"):
                lines.append("  ```")
                lines.append("  " + loc["snippet"])
                lines.append("  ```")
        if f.get("reason"):
            lines.append("- 未执行原因：%s" % f["reason"])
        if f.get("note"):
            lines.append("- 说明：%s" % f["note"])
        lines.append("")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="代码审计检测引擎（只读初筛）")
    ap.add_argument("root", help="项目根目录")
    ap.add_argument("--rules", help="rules.json 路径（默认取 skill 内 rules/rules.json）")
    ap.add_argument("--json", dest="json_out", help="输出 findings JSON")
    ap.add_argument("--md", dest="md_out", help="输出 Markdown 报告")
    ap.add_argument("--level", default="L1", choices=["L1", "L2", "L3"],
                    help="应用适用级别（默认 L1）；按累积语义激活 <= 该级别的规则（L2 → L1+L2，L3 → 全部）")
    ap.add_argument("--scan-json", help="scan_stack.py 产物（dependency 规则用）")
    ap.add_argument("--vulns-json", help="lookup_vulns.py 产物（dependency 规则用）")
    ap.add_argument("--include", default="", help="只包含文件 glob，逗号分隔")
    ap.add_argument("--exclude", default="", help="排除文件 glob，逗号分隔")
    ap.add_argument("--files-from", help="精确扫描文件清单（JSON 数组或含 scan_files 的 review_plan）；空数组表示不扫描")
    ap.add_argument("--max-bytes", type=int, default=5 * 1024 * 1024, help="跳过超大文件（默认5MB）")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    rules_path = args.rules or os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                            "..", "rules", "rules.json")
    with open(rules_path, "r", encoding="utf-8") as fh:
        bank = json.load(fh)
    version = bank["meta"]["version"]
    rules = []
    for r in bank["rules"]:
        r = dict(r)
        r["_rules_version"] = version
        if level_le(r["level"], args.level):
            rules.append(r)

    include_globs = [g.strip() for g in args.include.split(",") if g.strip()]
    exclude_globs = [g.strip() for g in args.exclude.split(",") if g.strip()]
    exact_files = None
    if args.files_from:
        with open(args.files_from, "r", encoding="utf-8") as fh:
            file_doc = json.load(fh)
        exact_files = file_doc.get("scan_files", []) if isinstance(file_doc, dict) else file_doc
        if not isinstance(exact_files, list):
            raise ValueError("--files-from 必须是 JSON 数组或含 scan_files 数组的对象")
    if exact_files is None:
        files = collect_files(args.root, args.max_bytes, include_globs, exclude_globs)
    else:
        files = collect_exact_files(args.root, args.max_bytes, include_globs, exclude_globs, exact_files)

    findings = []
    seq = {}
    for rule in rules:
        before = len(findings)
        strat = rule["det"]["strategy"]
        if strat == "regex":
            run_regex(rule, files, findings)
        elif strat == "config":
            run_config(rule, files, findings)
        elif strat == "dependency":
            run_dependency(rule, args.scan_json, args.vulns_json, findings)
        elif strat == "manual":
            run_manual(rule, findings)
        else:
            findings.append(make_finding(rule, "not_executed", "",
                                         reason="未知检测策略: %s" % strat))
        for i, idx in enumerate(range(before, len(findings)), 1):
            findings[idx]["finding_id"] = "%s#%02d" % (rule["id"], i)

    summary = {}
    for f in findings:
        summary[f["status"]] = summary.get(f["status"], 0) + 1
    doc = {
        "meta": {
            "generated_at": utcnow(),
            "root": os.path.abspath(args.root),
            "rules_version": version,
            "spec_source": bank["meta"]["spec_source"],
            "level": args.level,
            "files_scanned": len(files),
            "files": [f["rel"] for f in files],
            "file_hashes": {f["rel"]: f["sha256"] for f in files},
            "scope": "full" if exact_files is None and not include_globs else "partial",
            "summary": summary,
            "boundary": "只读初筛；证据与结论分离；未执行要落盘；不构成审计结论（规范3.2）",
        },
        "findings": findings,
    }
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        write_md(args.md_out, doc)
    if not args.quiet:
        print("扫描文件: %d ｜ 适用级别: %s ｜ 规则: %d" % (len(files), args.level, len(rules)))
        print("发现统计: %s" % summary)
        if not args.json_out and not args.md_out:
            print("\n(未指定输出文件；用 --json/--md 落盘)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
