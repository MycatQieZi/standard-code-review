#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""暴露面与开关扫描（L1 · 补规则盲区）。

专门抓「配置/默认值/调试残留」这一类规则难命中的问题：
- 测试挡板开关：配置键与代码分支（h5Test 模式、@Value("${...test...}")、if ("1".equals(xxx))）
- 调试/管理端点：actuator 全暴露、swagger/springdoc、stacktrace 回显、druid 监控页
- CORS 通配与缺省安全头
- 代码中的明文 http 地址（非本地/示例域）
- 弱默认口令/测试口令

边界：只读、启发式；命中为候选，需人工确认（尤其开关当前值以配置为准）。零依赖 Python 3.8+。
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
CONF_EXT = (".properties", ".yml", ".yaml", ".env", ".ini", ".conf")
CODE_EXT = (".java", ".py", ".js", ".ts", ".go", ".cs", ".kt", ".xml")

# ---- 规则表：(类别, 正则, 说明, globs) ----
CONF_RULES = [
    ("测试开关", re.compile(r"(?im)^\s*([A-Za-z0-9_.-]*(?:h5test|mock|stub|testswitch|test_switch|debug)\w*)\s*[=:]\s*(\S+)\s*$"),
     "配置文件中存在测试/调试开关（记录当前值，值为 1/true 即高危）"),
    ("管理/调试端点",
     re.compile(r"(?im)^\s*(management\.endpoints\.web\.exposure\.include|springdoc\.api-docs\.enabled|"
                r"knife4j\.enable|spring\.mvc\.servlet\.load-on-startup|server\.error\.include-stacktrace|"
                r"druid\.stat-view-servlet\.enabled|spring\.swagger\.enabled)\s*[=:]\s*(\S+)\s*$"),
     "调试/管理端点或堆栈回显相关配置（值需人工确认是否暴露公网）"),
    ("弱口令/测试口令",
     re.compile(r"(?im)^\s*([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token)[A-Za-z0-9_.-]*)\s*[=:]\s*"
                r"(?:\"|')?(123456|12345678|admin|admin123|000000|888888|test|root|changeme)(?:\"|')?\s*$"),
     "配置文件存在弱/默认口令"),
]

SWITCH_KEYS = r"(?:h5_?test|test_?switch|test_?flag|mock|stub|debug|sandbox|is_?test|dummy)"
TRUTHY = {"1", "true", "on", "yes", "y"}

MAGIC_CONST = r'["\'](?:88888888|000000|666666|111111)["\']'
AUTH_IDENT = r'(?i:(?:\w+\s*\.\s*)*\w*(?:pwd|passw|token|verifycode|smscode|captcha|sign|otp|pin|secret|requestno|magic|bypass|skip)\w*)'
CALL = r'(?:\s*\(\s*\))?'	# 允许 getter 形态：xxx.getRequestNo()

CODE_RULES = [
    ("测试开关分支",
     re.compile(r'(?i)@Value\(\s*"\$\{[^}]*' + SWITCH_KEYS + r'[^}]*\}"\s*\)'),
     "代码读取测试/挡板开关配置"),
    ("测试开关分支",
     re.compile(r'(?i)if\s*\(\s*(?:"1"|"true"|"on"|"y")\s*\.equals\(\s*\w*' + SWITCH_KEYS + r'\w*\s*\)\s*\)'),
     "代码中存在按开关值走测试分支的逻辑"),
    ("直通/后门常量",
     # 常量比较的对方必须是「认证要素/请求标识」类标识符（口令/令牌/验证码/签名/requestNo…），
     # 否则 "000000".equals(fundCode) 这类业务代码会被误报
     re.compile(MAGIC_CONST + r'\s*\.\s*equals\(\s*' + AUTH_IDENT + CALL + r'\s*\)'
                r'|' + AUTH_IDENT + CALL + r'\s*\.\s*equals\(\s*' + MAGIC_CONST + r'\s*\)'
                r'|(?i:(?<![A-Za-z])(?:requestNo|token|pwd|password|passwd|code|verifyCode|smsCode|sign)\w*\s*[=!]+\s*' + MAGIC_CONST + r')'),
     "疑似直通常量（固定验证码/口令/令牌）"),
    ("固定常量比较",
     re.compile(MAGIC_CONST + r'\s*\.\s*equals\('),
     "与固定弱常量比较，但对方不是认证要素标识符（多为业务特殊值，如基金代码 000000），需人工确认非直通逻辑"),
    ("CORS 通配", re.compile(r'@CrossOrigin(?!\s*\(\s*(?:origins|originPatterns))|'
                           r'allowedOrigins\(\s*"\*"|allowedOriginPatterns\(\s*"\*"|'
                           r'allowedOrigins\(\s*"\*"|Access-Control-Allow-Origin\s*[:=]\s*\*'),
     "CORS 放行任意来源（@CrossOrigin 缺省即允许任意来源）"),
    ("明文 http 地址", re.compile(r'"http://([A-Za-z0-9._:-]+)'),
     "代码中硬编码 http 明文地址（排除 localhost/示例域）"),
]

SKIP_HTTP_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "example", "example.com", "w3.org", "schemas")


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            low = fn.lower()
            if low.endswith(CONF_EXT) or low.endswith(CODE_EXT):
                yield p


def rel(root, p):
    return os.path.relpath(p, root).replace("\\", "/")


def scan(root):
    items = []
    files = 0
    for p in iter_files(root):
        try:
            if os.path.getsize(p) > 1_500_000:
                continue
            text = open(p, "r", encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        files += 1
        rp = rel(root, p)
        low = os.path.basename(p).lower()
        is_conf = low.endswith(CONF_EXT)
        rules = CONF_RULES + CODE_RULES if is_conf else CODE_RULES
        for cat, rx, desc in rules:
            for m in rx.finditer(text):
                ln = text.count("\n", 0, m.start()) + 1
                snip = text.splitlines()[ln - 1].strip()[:180]
                if snip.startswith(("//", "/*", "*", "#")):
                    continue  # 注释行不计
                if cat == "固定常量比较" and any(
                        other.match(text[m.start():m.end()]) for _, other, _ in CODE_RULES if other is not rx):
                    continue  # 已被更具体的规则命中（如直通/后门常量），不重复计
                item_desc = desc
                if cat == "明文 http 地址":
                    host = m.group(1).split("/")[0].split(":")[0]
                    if any(h in host.lower() for h in SKIP_HTTP_HOSTS):
                        continue
                if cat == "测试开关" and m.lastindex and m.lastindex >= 2:
                    val = (m.group(2) or "").strip().strip("\"'").lower()
                    if val.startswith("$") or val.startswith("{"):
                        continue  # 占位符，非实际取值
                    if val in TRUTHY:
                        item_desc = "测试/调试开关当前为开启状态（值为 %s），若为挡板/调试入口且可外部访问即为高危" % val
                    else:
                        item_desc = "存在测试/调试开关配置（当前值 %s；需确认生产档是否开启）" % val
                items.append({"category": cat, "file": rp, "line": ln, "snippet": snip, "desc": item_desc})

    # 去重
    seen, dedup = set(), []
    bypass_lines = {(it["file"], it["line"]) for it in items if it["category"] == "直通/后门常量"}
    for it in items:
        k = (it["category"], it["file"], it["line"])
        if k in seen:
            continue
        if it["category"] == "固定常量比较" and (it["file"], it["line"]) in bypass_lines:
            continue  # 同一行已被判为直通常量，不再重复计为「固定常量比较」
        seen.add(k)
        dedup.append(it)
    stats = {}
    for it in dedup:
        stats[it["category"]] = stats.get(it["category"], 0) + 1
    return {
        "meta": {"root": os.path.abspath(root), "generated_at": utcnow(), "files_scanned": files,
                 "note": "静态暴露面初筛，开关/端点是否可被外部访问需部署证据确认；不构成审计结论"},
        "stats": stats,
        "items": dedup,
    }


def write_md(path, doc):
    lines = ["# 暴露面与开关扫描（L1）", "",
             "- 目录：%s" % doc["meta"]["root"],
             "- 生成时间：%s" % doc["meta"]["generated_at"],
             "- 扫描文件：%d" % doc["meta"]["files_scanned"], ""]
    if doc["stats"]:
        lines += ["| 类别 | 数量 |", "|---|---|"]
        for k, v in sorted(doc["stats"].items(), key=lambda kv: -kv[1]):
            lines.append("| %s | %d |" % (k, v))
        lines.append("")
    else:
        lines += ["未命中配置/暴露面可疑项。", ""]
    cur = None
    for it in doc["items"]:
        if it["category"] != cur:
            cur = it["category"]
            lines += ["## %s" % cur, ""]
        lines.append("- `%s:%d` —— `%s`" % (it["file"], it["line"], it["snippet"]))
    lines.append("")
    lines.append("> 只读初筛：开关是否生效看配置值；端点是否对外看网关/部署。命中仅为候选，须人工确认。")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="暴露面与开关扫描（只读）")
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
        print("暴露面初筛：%s" % (", ".join("%s=%d" % (k, v) for k, v in doc["stats"].items()) or "无命中"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
