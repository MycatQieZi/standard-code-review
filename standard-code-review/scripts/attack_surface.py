#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""攻击面初勘（攻击者视角第 1 步）：只读提取「门」与「危险器材」。

给红队推演（redteam.py / 人工）提供原料，不下结论：
- 入口点：HTTP 路由（Spring / FastAPI / Flask / Express）
- 鉴权配置：拦截器/过滤器注册、放行白名单（excludePathPatterns / permitAll ...）
- 危险汇聚点（sinks）：命令执行、SQL 拼接、反序列化、文件上传下载、SSRF、XXE、
  表达式注入、弱算法、硬编码凭据、日志打敏感字段、弱随机数

边界：只读；不改源码；命中只是「可疑面」，是否可利用由后续攻击链推演与人工确认。
零依赖，Python 3.8+。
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
CODE_EXT = {".java", ".py", ".js", ".ts", ".go", ".cs", ".php", ".rb", ".kt"}
CONF_EXT = {".properties", ".yml", ".yaml", ".env", ".ini"}
MAX_BYTES = 400000

ENDPOINT_PATTERNS = [
    ("java", re.compile(
        r"@(Request|Get|Post|Put|Delete|Patch)Mapping\s*\(([^)]{0,300})\)", re.S)),
    ("python", re.compile(
        r"@(?:app|router|bp|blueprint)\.(get|post|put|delete|patch|route)\s*\(\s*[\"']([^\"']+)[\"']")),
    ("node", re.compile(
        r"\b(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*[\"']([^\"']+)[\"']")),
]

AUTH_PATTERNS = [
    ("放行白名单", re.compile(r"excludePathPatterns|permitAll\(|excluding\(|ignoreUrl|noAuth|whiteList|whitelist", re.I)),
    ("拦截/过滤注册", re.compile(r"addInterceptors|addPathPatterns|addFilter|FilterRegistrationBean|urlPatterns|HandlerInterceptor", re.I)),
    ("注解放行", re.compile(r"@PermitAll|@IgnoreAuth|@Anonymous|@PreAuthorize\(\s*[\"']permitAll")),
]

SINK_CATEGORIES = [
    ("命令执行", re.compile(r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder|os\.system|subprocess\.(call|run|Popen)|child_process\.(exec|spawn)|exec\.Command")),
    ("SQL 拼接", re.compile(r"createStatement\s*\(|Statement\b|\.execute\s*\([^)]*\+|\"(?:\s*SELECT|\s*INSERT|\s*UPDATE|\s*DELETE)[^\"]*\"\s*\+", re.I)),
    ("反序列化", re.compile(r"ObjectInputStream|readObject\s*\(|JSON\.parse|pickle\.loads?|unserialize|XMLDecoder|Yaml\.load")),
    ("文件上传/下载", re.compile(r"MultipartFile|FileInputStream|FileOutputStream|\.transferTo\(|Paths\.get\(|new\s+File\s*\(")),
    ("SSRF/外部调用", re.compile(r"new\s+URL\(|HttpURLConnection|RestTemplate|HttpClients|OkHttpClient|WebClient|requests\.(get|post)|axios\.(get|post)|fetch\(")),
    ("XXE/XML", re.compile(r"DocumentBuilderFactory|SAXParserFactory|SAXReader|XMLInputFactory|XmlMapper|TransformerFactory")),
    ("表达式/动态执行", re.compile(r"SpelExpression|parseExpression|Ognl|MVEL|eval\s*\(|new\s+Function\s*\(|ScriptEngine")),
    ("弱算法", re.compile(r"\b(MD5|SHA-?1|DES|RC4|3DES|ECB)\b|HmacSHA1")),
    ("硬编码凭据", re.compile(r"(?i)(private[._-]?key|secret[._-]?key|api[._-]?key|appsecret|access[._-]?token)\s*[:=]\s*[\"']?[A-Za-z0-9+/=_-]{16,}")),
    ("日志打敏感字段", re.compile(r"(?i)log(ger)?\.(info|debug|warn|error)\([^)]*\b(token|password|passwd|pwd|secret|certNo|idCard|mobile|cardNo|bankAcco)\b")),
    ("弱随机数", re.compile(r"Math\.random\s*\(|new\s+Random\s*\(|random\.random\s*\(")),
]

LINE_PATTERNS = {
    "sql": re.compile(r"getConnection|jdbcTemplate|JdbcTemplate|sqlSession|@Query", re.I),
    "http": re.compile(r"RequestMapping|GetMapping|PostMapping|RestController|@Controller", re.I),
}


# 凭据脱敏：敏感键后的字面量、私钥/长 base64 或 hex 串 → [REDACTED]（产物可能随报告分发，不能带真实密钥）
_REDACT_KV = re.compile(r'(?i)((?:password|passwd|pwd|secret|key|token|credential)\w*\s*[=:]\s*["\']?)([^"\'\s;,)]{6,})')
_REDACT_BLOB = re.compile(r"\b(?=[A-Za-z0-9+/=\\-]{32,}\b)(?=[A-Za-z0-9+/=\\-]*[0-9])(?=[A-Za-z0-9+/=\\-]*[A-Za-z])[A-Za-z0-9+/=\\-]{32,}")
_REDACT_PK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)


def redact(snippet):
    s = _REDACT_PK.sub("[REDACTED PRIVATE KEY]", snippet)
    s = _REDACT_KV.sub(lambda m: m.group(1) + "[REDACTED]", s)
    return _REDACT_BLOB.sub("[REDACTED]", s)


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext in CODE_EXT or fn.endswith((".properties", ".yml", ".yaml", ".env", ".ini")):
                yield os.path.join(dirpath, fn)


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return None


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def rel(root, path):
    return os.path.relpath(path, root).replace("\\", "/")


def extract_endpoints(relpath, text, ext):
    out = []
    if ext == ".java":
        for m in ENDPOINT_PATTERNS[0][1].finditer(text):
            kind, args = m.group(1), m.group(2)
            pm = re.search(r"[\"']([^\"']*)[\"']", args)
            path = pm.group(1) if pm else ""
            if kind != "Request" and not path:
                path = ""
            # 方法名：注解后最近一个 public/private 方法声明
            tail = text[m.end():m.end() + 600]
            mm = re.search(r"(public|private|protected)\s+[\w<>\[\], ?]+\s+(\w+)\s*\(", tail)
            handler = mm.group(2) if mm else ""
            method = {"Request": "ANY", "Get": "GET", "Post": "POST", "Put": "PUT",
                      "Delete": "DELETE", "Patch": "PATCH"}[kind]
            out.append({"method": method, "path": path, "handler": handler,
                        "file": relpath, "line": line_of(text, m.start())})
    elif ext == ".py":
        for m in ENDPOINT_PATTERNS[1][1].finditer(text):
            out.append({"method": m.group(1).upper(), "path": m.group(2), "handler": "",
                        "file": relpath, "line": line_of(text, m.start())})
    else:
        for m in ENDPOINT_PATTERNS[2][1].finditer(text):
            out.append({"method": m.group(1).upper(), "path": m.group(2), "handler": "",
                        "file": relpath, "line": line_of(text, m.start())})
    return out


def scan(root):
    files = list(iter_files(root))
    endpoints, auth_config, sinks = [], [], {k: [] for k, _ in SINK_CATEGORIES}
    secret_files = (".properties", ".yml", ".yaml", ".env", ".ini")

    for p in files:
        text = read_text(p)
        if not text:
            continue
        rp = rel(root, p)
        ext = os.path.splitext(p)[1].lower()
        base = os.path.basename(p)

        if ext in CODE_EXT or base.endswith(secret_files):
            # 入口点只在代码文件里找
            if ext in CODE_EXT:
                endpoints.extend(extract_endpoints(rp, text, ext))

            for label, rx in AUTH_PATTERNS:
                for m in rx.finditer(text):
                    ln = line_of(text, m.start())
                    snippet = redact(text.splitlines()[ln - 1].strip()[:180])
                    auth_config.append({"kind": label, "file": rp, "line": ln, "snippet": snippet})

            for cat, rx in SINK_CATEGORIES:
                for m in rx.finditer(text):
                    ln = line_of(text, m.start())
                    snippet = redact(text.splitlines()[ln - 1].strip()[:180])
                    sinks[cat].append({"file": rp, "line": ln, "snippet": snippet})

    # 去重（同文件同行同类别）
    def dedup(items):
        seen, out = set(), []
        for it in items:
            k = (it.get("file"), it.get("line"), it.get("path"), it.get("snippet"))
            if k in seen:
                continue
            seen.add(k)
            out.append(it)
        return out

    endpoints = dedup(endpoints)
    auth_config = dedup(auth_config)
    for k in sinks:
        sinks[k] = dedup(sinks[k])

    return {
        "meta": {"root": os.path.abspath(root), "generated_at": utcnow(),
                 "files_scanned": len(files), "note": "只读初勘，命中为可疑面，不构成结论"},
        "stats": {
            "endpoints": len(endpoints),
            "auth_config": len(auth_config),
            "sinks": {k: len(v) for k, v in sinks.items()},
        },
        "endpoints": endpoints,
        "auth_config": auth_config,
        "sinks": sinks,
    }


def write_md(path, doc):
    st = doc["stats"]
    lines = ["# 攻击面初勘（攻击者视角第 1 步）", "",
             "- 目录：%s" % doc["meta"]["root"],
             "- 生成时间：%s" % doc["meta"]["generated_at"],
             "- 扫描文件：%d" % doc["meta"]["files_scanned"], "",
             "> 只读初勘：列出攻击者能看到的「门」（入口点）与鉴权放行配置、「危险器材」（汇聚点），",
             "> 是否可利用由后续攻击链推演（redteam.py）逐条核实，本清单不构成漏洞结论。", "",
             "## 一、概览", "",
             "| 项 | 数量 |", "|---|---|",
             "| 对外入口点 | %d |" % st["endpoints"],
             "| 鉴权/放行配置命中 | %d |" % st["auth_config"]]
    for k, v in st["sinks"].items():
        lines.append("| 汇聚点·%s | %d |" % (k, v))
    lines.append("")

    lines += ["## 二、对外入口点（按路径前缀粗分）", ""]
    by_prefix = {}
    for e in doc["endpoints"]:
        p = e["path"] or "(未解析出路径)"
        key = "/".join(p.strip("/").split("/")[:2]) or "/"
        by_prefix.setdefault(key, []).append(e)
    lines += ["| 路径前缀 | 入口数 | 示例 |", "|---|---|---|"]
    for k in sorted(by_prefix, key=lambda x: -len(by_prefix[x])):
        ex = by_prefix[k][0]
        lines.append("| /%s | %d | %s %s（%s:%d） |" % (
            k.strip("/"), len(by_prefix[k]), ex["method"], ex["path"] or "-", ex["file"], ex["line"]))
    lines.append("")

    lines += ["## 三、鉴权/放行配置（需人工确认放行范围）", ""]
    for a in doc["auth_config"][:80]:
        lines.append("- [%s] `%s:%d` —— `%s`" % (a["kind"], a["file"], a["line"], a["snippet"]))
    if len(doc["auth_config"]) > 80:
        lines.append("- ……其余 %d 条见 surface.json" % (len(doc["auth_config"]) - 80))
    lines.append("")

    lines += ["## 四、危险汇聚点分布", "",
              "| 类别 | 命中数 | 样例位置 |", "|---|---|---|"]
    for k, v in doc["sinks"].items():
        ex = ("%s:%d" % (v[0]["file"], v[0]["line"])) if v else "-"
        lines.append("| %s | %d | %s |" % (k, len(v), ex))
    lines.append("")

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="攻击面初勘（只读）")
    ap.add_argument("root", help="项目根目录")
    ap.add_argument("--json", dest="json_out", help="输出 surface.json")
    ap.add_argument("--md", dest="md_out", help="输出 surface.md")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    doc = scan(args.root)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        write_md(args.md_out, doc)
    if not args.quiet:
        print("入口点 %d ｜ 鉴权配置 %d ｜ 汇聚点 %s" % (
            doc["stats"]["endpoints"], doc["stats"]["auth_config"],
            ", ".join("%s=%d" % (k, v) for k, v in doc["stats"]["sinks"].items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
