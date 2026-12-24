#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""身份参数溯源（L2 轻量数据流 · 补规则盲区：越权/IDOR 候选）。

做法：找出「来自请求的身份字段」（DTO 字段 / @RequestParam / @RequestHeader / @PathVariable /
HttpServletRequest.getParameter），再在方法体内检查该字段是否被直接当身份使用，以及同一方法是否
存在「从 token/会话上下文取身份」的绑定或比对。没有上下文绑定就直接用请求里的 custNo/certNo/mobile
——列为越权候选（须人工确认，可能是合法的本人操作入参）。

输出：identity.json / identity.md
边界：只读静态启发式，不产生审计结论；「候选」不等于漏洞。零依赖，Python 3.8+。
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from _file_cache import ProjectFiles

SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", "vendor", ".rebel", ".audit",
             ".idea", "out", "bin", "obj", "__pycache__", ".venv", "venv"}
IDENTITY_FIELDS = ("custNo", "custId", "acctNo", "fundAcco", "certNo", "idNo", "mobile", "phone",
                   "userId", "openId", "unionId", "cardNo", "bankAcco", "tradeAcco")
FIELD_ALT = "|".join(IDENTITY_FIELDS)
FIELD_DEF_RE = re.compile(r"(?m)^\s*(?:(?:private|protected|public)\s+)?(?:final\s+)?String\s+(" + FIELD_ALT + r")\s*(?:;|,|=\s*null\s*;)\s*$")
METHOD_RE = re.compile(
    r"(?:(?:public|private|protected|static|final|synchronized|abstract|native)\s+)+"
    r"[\w<>\[\],.?\s]+\s+(\w+)\s*\(([^)]{0,600})\)\s*(?:throws\s+[\w.,\s]+)?\{")
CONTEXT_PATTERNS = [
    ("getCustNo()", re.compile(r"(?<![\w.])(?:this\.)?getCustNo\s*\(\s*\)")),
    ("tokenEntity.getCustNo", re.compile(r"tokenEntity\s*\.\s*getCustNo\s*\(")),
    ("getToken(", re.compile(r"\.\s*getToken\s*\(|(?<![\w.])getToken\s*\(")),
    ("RequestContext", re.compile(r"RequestContext")),
    ("SecurityContextHolder", re.compile(r"SecurityContextHolder")),
    ("@AuthenticationPrincipal", re.compile(r"@AuthenticationPrincipal")),
    ("getSession(", re.compile(r"getSession\s*\(")),
    ("loginUser/currentUser", re.compile(r"getLoginUser|getCurrentUser|getUserInfo\s*\(")),
]
REQUEST_SOURCE_RE = re.compile(r"(?:@RequestParam|@RequestHeader|@PathVariable|getParameter\s*\(|getHeader\s*\()")
EMPTY_CHECK_RE = re.compile(r"(?:isEmpty|isBlank|isNotEmpty|isNotBlank)\s*\(\s*[\w.]*\.\s*get\w+\s*\(\s*\)\s*\)")
GETTER_ALT = "|".join(f[0].upper() + f[1:] for f in IDENTITY_FIELDS)
COMPARE_RE = re.compile(r"\.\s*get(?:" + GETTER_ALT + r")\s*\(\s*\)\s*\)?\s*\.\s*equals\s*\(|"
                        r"\.\s*equals\s*\(\s*[\w.]*\.\s*get(?:" + GETTER_ALT + r")\s*\(\s*\)")


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def iter_java(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            if fn.endswith(".java"):
                p = os.path.join(dirpath, fn)
                if "/src/test/" in p.replace("\\", "/").lower():
                    continue
                yield p


def rel(root, p):
    return os.path.relpath(p, root).replace("\\", "/")


def strip_comments(s):
    s = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def snippet(text, line, limit=160):
    lines = text.splitlines()
    return lines[line - 1].strip()[:limit] if 1 <= line <= len(lines) else ""


def brace_body(text, open_pos):
    depth, i, n = 0, open_pos, len(text)
    while i < n:
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i]
        i += 1
    return None


def parse_params(raw):
    """拆方法参数为 [(annotation_text, type, name)]。"""
    out, depth, cur = [], 0, ""
    for ch in raw:
        if ch in "(<":
            depth += 1
        elif ch in ")>":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    res = []
    for p in out:
        p = p.strip()
        if not p:
            continue
        m = re.match(r"^(@\w+(?:\([^)]*\))?)\s+(.+)$", p)
        ann, rest = ("", p)
        if m:
            ann, rest = m.group(1), m.group(2).strip()
        rest = re.sub(r"^final\s+", "", rest)
        parts = rest.split()
        if len(parts) >= 2:
            res.append((ann, parts[-2], parts[-1]))
    return res


def scan(root):
    # 使用共享文件缓存
    pf = ProjectFiles(root, SKIP_DIRS, code_ext={".java"})
    texts = {}
    for rel_path in pf.java_files():
        if "/src/test/" in rel_path.lower():
            continue
        text = pf.get_text(rel_path)
        if text:
            texts[rel_path] = text

    # 1) 含身份字段的 DTO 类
    dto_fields = {}
    for f, t in texts.items():
        c = pf.get_stripped(f)
        cls = re.search(r"\bclass\s+(\w+)", c)
        if not cls:
            continue
        fields = set(FIELD_DEF_RE.findall(c))
        if fields:
            dto_fields[cls.group(1)] = fields

    # 2) 逐方法追踪
    findings = []
    scanned = 0
    for f, t in texts.items():
        c = pf.get_stripped(f)
        for m in METHOD_RE.finditer(c):
            name, raw_params = m.group(1), m.group(2)
            body = brace_body(c, m.end() - 1)
            if body is None or len(body) > 40000:
                continue
            params = parse_params(raw_params)
            req_fields = {}  # field -> source
            for ann, ptype, pname in params:
                if ann.startswith("@RequestBody") or ptype in dto_fields:
                    for fld in dto_fields.get(ptype, ()):
                        req_fields[fld] = "%s(%s)" % ("@RequestBody" if ann.startswith("@RequestBody") else "DTO", ptype)
                elif REQUEST_SOURCE_RE.search(ann) and pname in IDENTITY_FIELDS:
                    src = "Header" if ann.startswith("@RequestHeader") else ("Path" if ann.startswith("@PathVariable") else "Param")
                    req_fields[pname] = "@%s %s" % (src, pname)
            # 请求参数原生读取：request.getParameter("custNo")
            for mm in re.finditer(r'get(?:Parameter|Header)\s*\(\s*"(' + FIELD_ALT + r')"', body):
                req_fields.setdefault(mm.group(1), "request.getParameter/Header")
            if not req_fields:
                continue
            scanned += 1

            body_txt = body
            ctx_kw = [label for label, rx in CONTEXT_PATTERNS if rx.search(body_txt)]
            base_line = m.start()
            for fld, source in sorted(req_fields.items()):
                getter = r"\.\s*get" + fld[0].upper() + fld[1:] + r"\s*\(\s*\)"
                hit_lines = []
                for lm in re.finditer(getter, body_txt):
                    ln = line_of(c, m.end() - 1 + lm.start())
                    line_text = snippet(t, ln)
                    if EMPTY_CHECK_RE.search(line_text):
                        continue  # 仅判空，不算身份使用
                    hit_lines.append((ln, line_text))
                if not hit_lines:
                    continue
                compared = any(COMPARE_RE.search(snippet(t, ln)) for ln, _ in hit_lines)
                if compared:
                    status = "bound"
                    why = "请求身份字段 %s.%s（来源 %s）与上下文身份做了比对（须确认比对失败时已拒绝）" % (name, fld, source)
                elif ctx_kw:
                    status = "context_available"
                    why = "方法内存在上下文身份（%s），但请求字段 %s 仍被直接使用，须确认已用上下文身份覆盖/校验" % (
                        "、".join(ctx_kw[:3]), fld)
                else:
                    status = "unbound"
                    why = "请求身份字段 %s（来源 %s）被直接使用，方法内未见从 token/会话取身份的绑定或比对——越权候选" % (fld, source)
                for ln, line_text in hit_lines[:3]:
                    findings.append({"method": name, "file": f, "line": ln, "field": fld, "source": source,
                                     "status": status, "snippet": line_text, "why": why})

    order = {"unbound": 0, "context_available": 1, "bound": 2}
    findings.sort(key=lambda x: (order.get(x["status"], 9), x["file"], x["line"]))
    stats = {"dto_classes": len(dto_fields), "methods_with_request_identity": scanned,
             "unbound": sum(1 for x in findings if x["status"] == "unbound"),
             "context_available": sum(1 for x in findings if x["status"] == "context_available"),
             "bound": sum(1 for x in findings if x["status"] == "bound")}
    return {
        "meta": {"root": os.path.abspath(root), "generated_at": utcnow(),
                 "note": "轻量数据流启发式：未绑定的请求身份字段只是越权候选，需人工确认（本人操作入参属正常）；不构成审计结论"},
        "stats": stats,
        "fields_checked": list(IDENTITY_FIELDS),
        "findings": findings,
    }


STATUS_LABEL = {"unbound": "候选（未见绑定）", "context_available": "有上下文但字段仍被用", "bound": "已与上下文比对"}


def write_md(path, doc):
    st = doc["stats"]
    lines = ["# 身份参数溯源（L2 · 越权/IDOR 候选）", "",
             "- 目录：%s" % doc["meta"]["root"], "- 生成时间：%s" % doc["meta"]["generated_at"],
             "- DTO 类（含身份字段）%d 个 ｜ 涉及请求身份字段的方法 %d 个 ｜ **未绑定候选 %d** ｜ 有上下文但字段仍被用 %d ｜ 已比对 %d" % (
                 st["dto_classes"], st["methods_with_request_identity"], st["unbound"],
                 st["context_available"], st["bound"]), ""]
    if not doc["findings"]:
        lines += ["未发现请求身份字段被直接使用的场景。", ""]
    else:
        lines += ["| 状态 | 方法 | 字段 | 来源 | 位置 | 代码 |", "|---|---|---|---|---|---|"]
        for x in doc["findings"][:120]:
            lines.append("| %s | %s | %s | %s | `%s:%d` | `%s` |" % (
                STATUS_LABEL.get(x["status"], x["status"]), x["method"], x["field"], x["source"],
                x["file"], x["line"], x["snippet"].replace("|", "/")))
        if len(doc["findings"]) > 120:
            lines.append("")
            lines.append("（仅列前 120 条，完整清单见 identity.json）")
        lines.append("")
    lines += ["## 说明", "",
              "- 判定口径：请求字段（DTO/@RequestParam/@RequestHeader/@PathVariable/getParameter）被当身份使用 → 看方法内是否有 token/会话身份绑定或比对。",
              "- 仅判空（isEmpty/isBlank）不算身份使用；`bound` 只表示存在比对，仍需确认比对失败时**拒绝**而不是忽略。",
              "- 本清单为越权候选，须人工确认（如本人修改本人信息时带 custNo 属正常业务）。"]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="身份参数溯源（只读）")
    ap.add_argument("root")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--md", dest="md_out")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    doc = scan(args.root)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        write_md(args.md_out, doc)
    if not args.quiet:
        st = doc["stats"]
        print("身份参数溯源：DTO %d ｜ 方法 %d ｜ 未绑定候选 %d ｜ 有上下文 %d ｜ 已比对 %d" % (
            st["dto_classes"], st["methods_with_request_identity"], st["unbound"],
            st["context_available"], st["bound"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
