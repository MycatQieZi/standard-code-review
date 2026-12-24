#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""脱敏副本识别（审计前置声明）。

被审代码若是「脱敏副本」（口令/密钥/连接串被占位符替换），则：
- 「未发现硬编码密钥」「口令为强口令」这类**配置类符合结论对真实仓库不成立**；
- 基于占位符的漏洞/许可证判断也可能是假阴性。

本脚本只回答一个问题：本次被审目录是否疑似脱敏副本，以及有多少敏感配置项是占位符。
**不输出任何配置值**（只输出键名、位置与形态）。

输出：sanitization.json / sanitization.md
边界：只读、启发式；status 为 sanitized_suspected 时，报告必须声明「配置类结论须对真实仓库复核」。零依赖 Python 3.8+。
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", "vendor", ".rebel", ".audit",
             ".idea", "out", "bin", "obj", "__pycache__", ".venv", "venv"}
CONF_EXT = (".properties", ".yml", ".yaml", ".env", ".ini", ".conf", ".cfg", ".xml", ".json")

SENS_KEY = re.compile(r"(?i)^[\w.\-\[\]]*(?:password|passwd|pwd|secret|token|credential|private|appkey|api[_-]?key|"
                      r"access[_-]?key|keystore|truststore|storepass|keypass|sm2|sm4|aes|des|\bkey\b|[_.]key$)[\w.\-\[\]]*$")
PLACEHOLDERS = [
    ("环境占位符 ${...}", re.compile(r"\$\{[^}]*\}|\{\{[^}]*\}\}|<%[^%]*%>|#\{[^}]*\}|@@[^@]*@@")),
    ("掩码星号", re.compile(r"^\s*\*{3,}\s*$")),
    ("掩码 x 串", re.compile(r"(?i)^x{4,}|\*{3,}")),
    ("REDACTED 标记", re.compile(r"(?i)\[REDACTED\]|<masked>|redacted|masked|已脱敏|脱敏")),
    ("全同字符", re.compile(r"^(\W{1})\1{3,}$")),
]
ENV_REF = re.compile(r"\$\{env\.|os\.environ|System\.getenv|ENV\[", re.I)


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def iter_conf(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            if fn.lower().endswith(CONF_EXT):
                p = os.path.join(dirpath, fn)
                if os.path.getsize(p) <= 1_500_000:
                    yield p


def value_form(value):
    """返回 (form, detail)；绝不返回 value 本身。"""
    v = (value or "").strip().strip("\"'")
    if v == "":
        return "empty", "空值"
    for name, rx in PLACEHOLDERS:
        if rx.search(v):
            return "placeholder", name
    if ENV_REF.search(v):
        return "env_ref", "引用环境变量/系统属性"
    if v.lower() in ("changeme", "change_me", "todo", "xxx", "请修改", "待填写"):
        return "placeholder", "待填写标记"
    return "literal", "长度 %d" % len(v)


def scan(root):
    pf_files = {}
    items = []
    for p in iter_conf(root):
        rp = os.path.relpath(p, root).replace("\\", "/")
        try:
            text = open(p, "r", encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        pf_files[rp] = 1
        if p.lower().endswith((".xml", ".json")):
            # <password>${...}</password> / "password": "${...}"
            for m in re.finditer(r"(?is)<([\w.\-]*(?:password|secret|key|token)[\w.\-]*)>\s*([^<]{0,200}?)\s*</\1>"
                                 r'|"([\w.\-]*(?:password|secret|key|token)[\w.\-]*)"\s*:\s*"([^"]{0,200})"', text):
                key = m.group(1) or m.group(3)
                val = m.group(2) or m.group(4) or ""
                form, detail = value_form(val)
                items.append({"file": rp, "line": text.count("\n", 0, m.start()) + 1, "key": key,
                              "form": form, "detail": detail})
            continue
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s[0] in "#;!":
                continue
            m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*[=:]\s*(.*)$", s)
            if not m:
                continue
            key, val = m.group(1), m.group(2)
            if not SENS_KEY.search(key):
                continue
            form, detail = value_form(val.split("#")[0] if not val.strip().startswith(("'", '"')) else val)
            items.append({"file": rp, "line": i, "key": key, "form": form, "detail": detail})

    sensitive = len(items)
    placeholders = [x for x in items if x["form"] in ("placeholder", "empty")]
    files_with_ph = sorted({x["file"] for x in placeholders})
    if sensitive == 0:
        status, reason = "not_applicable", "未在配置文件中发现敏感配置项"
    elif placeholders:
        status = "sanitized_suspected"
        reason = ("%d/%d 个敏感配置项为占位符/空值（涉及 %d 个文件），被审目录疑似脱敏副本；"
                  "「未发现硬编码密钥」「口令合规」等配置类结论对真实仓库不成立，须对真实仓库复核"
                  % (len(placeholders), sensitive, len(files_with_ph)))
    else:
        status, reason = "clean", "敏感配置项均为实际取值形态（仍须人工核验是否硬编码）"
    return {
        "schema": "code-audit/sanitization/v1",
        "generated_at": utcnow(),
        "root": os.path.abspath(root),
        "status": status,
        "reason": reason,
        "stats": {"conf_files": len(pf_files), "sensitive_items": sensitive,
                  "placeholder_items": len(placeholders), "placeholder_files": len(files_with_ph),
                  "literal_items": sum(1 for x in items if x["form"] == "literal")},
        "items": items,
        "boundary": "只识别配置值形态，不输出任何配置值；status 不构成审计结论，只决定报告必须声明的前置限制",
    }


def to_markdown(doc):
    lines = ["# 脱敏副本识别", "",
             "- 目录：`%s`" % doc["root"],
             "- 生成时间：%s" % doc["generated_at"],
             "- 状态：**%s** —— %s" % (doc["status"], doc["reason"]), "",
             "| 指标 | 数量 |", "|---|---|",
             "| 配置文件 | %d |" % doc["stats"]["conf_files"],
             "| 敏感配置项 | %d |" % doc["stats"]["sensitive_items"],
             "| 其中占位符/空值 | %d |" % doc["stats"]["placeholder_items"],
             "| 其中实际取值形态 | %d |" % doc["stats"]["literal_items"], ""]
    if doc["items"]:
        lines += ["| 文件 | 行 | 键 | 形态 | 说明 |", "|---|---|---|---|---|"]
        for x in doc["items"]:
            lines.append("| `%s` | %d | `%s` | %s | %s |" % (x["file"], x["line"], x["key"], x["form"], x["detail"]))
        lines.append("")
    lines.append("> 只输出键名与形态，不输出配置值。若状态为 sanitized_suspected，最终报告须声明："
                 "配置类结论（硬编码密钥、口令强度、连接加密、2.6.2/2.6.5/2.9.1 等）须对真实仓库复核。")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="脱敏副本识别（只读）")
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
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(doc))
    if not args.quiet:
        print("脱敏副本识别：%s（敏感项 %d / 占位符 %d）" % (
            doc["status"], doc["stats"]["sensitive_items"], doc["stats"]["placeholder_items"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
