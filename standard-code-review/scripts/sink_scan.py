#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sink 扩展（L2 轻量数据流：source→sink 候选）。

在规则初筛之外，把「危险汇聚点」按类别扫出来并做最轻量的来源关联：
- 若同方法的参数（或 request.getParameter/getHeader 读取）直接出现在 sink 所在语句 → source=参数直达
- 否则 → source=未知（需人工确认是否可控）

类别：SQL 拼接 / 命令执行 / 模板与表达式 / 反序列化 / XXE / 文件与路径 / SSRF·外部请求 / 日志拼接。
XXE 额外判断同文件是否设置了安全特性（disallow-doctype-decl 等），已设置则不算候选。

输出：sinks.json / sinks.md
边界：只读启发式，候选不等于漏洞；不产生审计结论。零依赖，Python 3.8+。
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
METHOD_RE = re.compile(
    r"(?:(?:public|private|protected|static|final|synchronized|abstract|native)\s+)+"
    r"[\w<>\[\],.?\s]+\s+(\w+)\s*\(([^)]{0,600})\)\s*(?:throws\s+[\w.,\s]+)?\{")
XXE_SAFE_RE = re.compile(r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|setFeature\s*\(|ACCESS_EXTERNAL_DTD|external-general-entities")

SINKS = [
    ("SQL 拼接", re.compile(r'(?i:"[^"]*\b(?:select|insert|update|delete)\b[^"]*"\s*\+|'
                           r'(?:query|execute|prepareStatement|createQuery|createNativeQuery)\s*\([^;]*\+)'),
     "SQL 由字符串拼接构造"),
    ("命令执行", re.compile(r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|new\s+ProcessBuilder\s*\(|\.exec\s*\(\s*[^)]*\+"),
     "命令执行汇聚点"),
    ("模板与表达式", re.compile(r"SpelExpressionParser|parseExpression\s*\(|ScriptEngine|ScriptEngineManager|\.eval\s*\(|"
                             r"Ognl\.|OgnlContext|Template\.process|VelocityEngine|FreeMarkerConfig|StringTemplate"),
     "模板/表达式/脚本求值汇聚点"),
    ("反序列化", re.compile(r"ObjectInputStream|readObject\s*\(|XMLDecoder|Yaml\s*\.\s*load\s*\(|fromXml|XStream"),
     "反序列化汇聚点"),
    ("XXE", re.compile(r"DocumentBuilderFactory\s*\.newInstance|SAXParserFactory\s*\.newInstance|"
                      r"XMLInputFactory\s*\.newInstance|SAXReader|TransformerFactory\s*\.newInstance|DocumentBuilder\b"),
     "XML 解析器（未关闭外部实体即 XXE）"),
    ("文件与路径", re.compile(r"new\s+File\s*\(|Paths\.get\s*\(|new\s+FileInputStream\s*\(|new\s+FileOutputStream\s*\(|"
                           r"\.transferTo\s*\(|Files\.(?:write|read|copy|delete|newInputStream|newOutputStream)\s*\("),
     "文件读写/路径拼接汇聚点"),
    ("SSRF·外部请求", re.compile(r"new\s+URL\s*\(|RestTemplate|restfulDirect|getResponseFromZt|HttpUtil\.|"
                              r"HttpClient|OkHttpClient|WebClient|URLConnection"),
     "外部请求汇聚点（URL 可控即 SSRF）"),
    ("日志拼接", re.compile(r"log(?:ger)?\.(?:info|error|warn|debug|trace)\s*\([^;]*\+"),
     "日志字符串拼接（请求参数含换行可致日志注入/伪造）"),
]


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


def brace_end(text, open_pos):
    depth, i, n = 0, open_pos, len(text)
    while i < n:
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n


def parse_param_names(raw):
    names = []
    depth, cur = 0, ""
    for ch in raw:
        if ch in "(<":
            depth += 1
        elif ch in ")>":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts = cur.split()
            if len(parts) >= 2:
                names.append(parts[-1])
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts = cur.split()
        if len(parts) >= 2:
            names.append(parts[-1])
    return names


def scan(root):
    findings, files = [], 0
    
    # 使用共享文件缓存
    pf = ProjectFiles(root, SKIP_DIRS, code_ext={".java"})
    
    for rel_path in pf.java_files():
        # 跳过测试文件
        if "/src/test/" in rel_path.lower():
            continue
        
        t = pf.get_text(rel_path)
        if not t:
            continue
            
        files += 1
        c = pf.get_stripped(rel_path)
        methods = []
        for m in METHOD_RE.finditer(c):
            end = brace_end(c, m.end() - 1)
            methods.append((m.group(1), parse_param_names(m.group(2)), m.start(), end))
        xxe_safe = bool(XXE_SAFE_RE.search(c))
        for cat, rx, desc in SINKS:
            if cat == "XXE" and xxe_safe:
                continue
            for m in rx.finditer(c):
                ln = line_of(c, m.start())
                lines = pf.get_lines(rel_path)
                line_txt = lines[ln - 1].strip() if 1 <= ln <= len(lines) else ""
                if line_txt.startswith(("//", "/*", "*")):
                    continue
                host = None
                for name, params, s0, e0 in methods:
                    if s0 <= m.start() <= e0:
                        host = (name, params)
                        break
                srcs = []
                if host:
                    for pn in host[1]:
                        if pn and re.search(r"\b" + re.escape(pn) + r"\b", line_txt):
                            srcs.append("参数 " + pn)
                if "getParameter(" in line_txt or "getHeader(" in line_txt:
                    srcs.append("request 读取")
                source = "、".join(dict.fromkeys(srcs)) or "未知（需人工）"
                conf = "参数直达" if srcs else "需人工"
                if cat == "日志拼接" and not srcs:
                    continue  # 无请求来源的日志拼接噪声大，不列
                findings.append({"category": cat, "file": rel_path, "line": ln, "method": host[0] if host else "",
                                 "snippet": line_txt[:180], "desc": desc, "source": source, "confidence": conf})

    # 每类最多保留 60 条参数直达优先
    by_cat, out = {}, []
    for f in sorted(findings, key=lambda x: (0 if x["confidence"] == "参数直达" else 1, x["file"], x["line"])):
        n = by_cat.get(f["category"], 0)
        if n >= 60:
            continue
        by_cat[f["category"]] = n + 1
        out.append(f)
    stats = {"files_scanned": files, "total": len(out),
             "param_reachable": sum(1 for f in out if f["confidence"] == "参数直达")}
    cats = {}
    for f in out:
        cats[f["category"]] = cats.get(f["category"], 0) + 1
    stats["by_category"] = cats
    return {
        "meta": {"root": os.path.abspath(root), "generated_at": utcnow(),
                 "note": "轻量 source→sink 候选：参数直达≠可利用，需结合框架/校验/白名单人工确认；不构成审计结论"},
        "stats": stats,
        "findings": out,
    }


def write_md(path, doc):
    st = doc["stats"]
    lines = ["# sink 扩展扫描（L2 · source→sink 候选）", "",
             "- 目录：%s" % doc["meta"]["root"], "- 生成时间：%s" % doc["meta"]["generated_at"],
             "- 扫描 Java 文件 %d ｜ 候选 %d 条（参数直达 %d）" % (st["files_scanned"], st["total"], st["param_reachable"]),
             "- 分类：%s" % ("；".join("%s %d" % (k, v) for k, v in sorted(st["by_category"].items(), key=lambda kv: -kv[1])) or "无"),
             ""]
    cur = None
    for f in doc["findings"]:
        if f["category"] != cur:
            cur = f["category"]
            lines += ["## %s" % cur, "", "| 位置 | 来源 | 置信 | 代码 |", "|---|---|---|---|"]
        lines.append("| `%s:%d` | %s | %s | `%s` |" % (
            f["file"], f["line"], f["source"], f["confidence"], f["snippet"].replace("|", "/")))
    if doc["findings"]:
        lines.append("")
    lines.append("> 只读启发式：source 只在同方法参数/request 读取与 sink 同行时标注「参数直达」，其余为「需人工」；候选须人工确认。")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="sink 扩展扫描（只读）")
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
        print("sink 扫描：候选 %d 条（参数直达 %d）｜ %s" % (
            doc["stats"]["total"], doc["stats"]["param_reachable"],
            "、".join("%s=%d" % (k, v) for k, v in doc["stats"]["by_category"].items()) or "无"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
