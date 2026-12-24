#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""密钥与凭据清单（secret inventory）。

规范 2.6.2（禁止硬编码密钥/口令/私钥）与 2.7.1（敏感数据范围）人工判定时，需要先回答：
「这个项目一共有哪些密钥/口令/私钥，在哪里，是什么形态（占位符 / 环境引用 / 字面量 / 空值），字面量有多长、是否弱值」。
没有这份清单，人工复核只能凭 detector 命中零散地看，容易漏掉命名不规则的密钥。

输出：secrets.json / secrets.md —— **只输出键名、位置、形态、长度、是否弱值，绝不输出值本身**。
边界：只读；清单用于人工判定取材，不产生三态判定；零依赖 Python 3.8+。
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", "vendor", ".rebel", ".audit",
             ".idea", "out", "bin", "obj", "__pycache__", ".venv", "venv"}
CONF_EXT = (".properties", ".yml", ".yaml", ".env", ".ini", ".conf", ".cfg")
CODE_EXT = (".java", ".kt", ".py", ".js", ".ts", ".go", ".cs")

SENS_KEY_CONF = re.compile(r"(?i)(?:password|passwd|pwd|secret|token|credential|appkey|api[_-]?key|access[_-]?key|"
                           r"private[_-]?key|keystore|storepass|keypass|(?:^|[._-])key(?:$|[._-])|sm2|sm4|aes|des|iv|salt|sign)")
SENS_KEY_CODE = re.compile(r"(?i)(?:secret|password|passwd|pwd|token|appkey|apikey|accesskey|privatekey|private_key|"
                           r"(?:^|_)(?:key|iv|salt)(?:$|_)|signkey|sign_key|(?:aes|des|sm2|sm4|sm3)key)")
# 明显不是密钥的常量名后缀（算法列表/版本/头名/开关等）
NOT_SECRET_NAME = re.compile(r"(?i)(?:algorithm|algorithms|version|header|headers|name|names|type|prefix|suffix|"
                             r"path|file|dir|enabled|flag|format|charset|encoding|pattern|regex|method|url|uri)$")
ASSIGN_CODE = re.compile(r"(?:(?:private|public|protected)\s+)?(?:static\s+)?(?:final\s+)?String\s+"
                         r"([A-Za-z_]\w*)\s*=\s*\"([^\"]{8,})\"")
PUT_CODE = re.compile(r"\.put\(\s*\"([\w.\-]+)\"\s*,\s*\"([^\"]{8,})\"\s*\)")
KEYBLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
WEAK = {"123456", "12345678", "123456789", "admin", "root", "password", "test", "111111", "000000", "888888", "changeme"}


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def form_of(v):
    v = (v or "").strip().strip("\"'")
    if v == "":
        return "empty", 0, False
    if re.search(r"\$\{|\{\{|<%|env\.|getenv", v, re.I):
        return "placeholder/env_ref", len(v), False
    weak = v.lower() in WEAK or len(set(v)) <= 2
    return "literal", len(v), weak


def scan(root):
    items = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            low = fn.lower()
            if not low.endswith(CONF_EXT + CODE_EXT):
                continue
            p = os.path.join(dirpath, fn)
            if os.path.getsize(p) > 1_500_000:
                continue
            try:
                text = open(p, "r", encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            rp = os.path.relpath(p, root).replace("\\", "/")
            if low.endswith(CONF_EXT):
                for i, line in enumerate(text.splitlines(), 1):
                    s = line.strip()
                    if not s or s[0] in "#;!":
                        continue
                    m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*[=:]\s*(.*)$", s)
                    if not m or not SENS_KEY_CONF.search(m.group(1)):
                        continue
                    form, length, weak = form_of(m.group(2).split(" #")[0])
                    items.append({"kind": "配置项", "file": rp, "line": i, "name": m.group(1),
                                  "form": form, "length": length, "weak": weak})
            else:
                for m in ASSIGN_CODE.finditer(text):
                    if not SENS_KEY_CODE.search(m.group(1)) or NOT_SECRET_NAME.search(m.group(1)):
                        continue
                    form, length, weak = form_of(m.group(2))
                    items.append({"kind": "代码常量", "file": rp, "line": text.count("\n", 0, m.start()) + 1,
                                  "name": m.group(1), "form": form, "length": length, "weak": weak})
                for m in PUT_CODE.finditer(text):
                    if not SENS_KEY_CODE.search(m.group(1)):
                        continue
                    form, length, weak = form_of(m.group(2))
                    items.append({"kind": "Map 字面量", "file": rp, "line": text.count("\n", 0, m.start()) + 1,
                                  "name": m.group(1), "form": form, "length": length, "weak": weak})
                for m in KEYBLOCK.finditer(text):
                    items.append({"kind": "私钥块", "file": rp, "line": text.count("\n", 0, m.start()) + 1,
                                  "name": "PRIVATE KEY BLOCK", "form": "literal", "length": 0, "weak": False})
    stats = {"total": len(items),
             "by_form": {}, "by_kind": {},
             "literal_in_code": sum(1 for x in items if x["form"] == "literal" and x["kind"] in ("代码常量", "Map 字面量", "私钥块")),
             "weak_literals": sum(1 for x in items if x["weak"]),
             "private_key_blocks": sum(1 for x in items if x["kind"] == "私钥块")}
    for x in items:
        stats["by_form"][x["form"]] = stats["by_form"].get(x["form"], 0) + 1
        stats["by_kind"][x["kind"]] = stats["by_kind"].get(x["kind"], 0) + 1
    return {
        "schema": "code-audit/secret-inventory/v1",
        "generated_at": utcnow(),
        "root": os.path.abspath(root),
        "stats": stats,
        "items": items,
        "boundary": "只输出键名/位置/形态/长度/是否弱值，不输出值；清单用于人工判定取材，不产生三态判定",
    }


def to_markdown(doc):
    lines = ["# 密钥与凭据清单", "",
             "- 目录：`%s`" % doc["root"],
             "- 生成时间：%s" % doc["generated_at"],
             "- 共 %d 项：形态 %s；种类 %s" % (
                 doc["stats"]["total"],
                 "、".join("%s %d" % kv for kv in sorted(doc["stats"]["by_form"].items())) or "无",
                 "、".join("%s %d" % kv for kv in sorted(doc["stats"]["by_kind"].items())) or "无"),
             "- **代码内字面量 %d 项 ｜ 弱值 %d 项 ｜ 私钥块 %d 处**" % (
                 doc["stats"]["literal_in_code"], doc["stats"]["weak_literals"], doc["stats"]["private_key_blocks"]),
             "", "> 本清单不输出任何值。人工判定 2.6.2 时须逐项确认：字面量是否真实密钥（而非示例/测试值）、"
             "是否随代码入库、是否已轮换；判定 2.7.1 时据此圈定敏感数据范围。", ""]
    if doc["items"]:
        lines += ["| 种类 | 位置 | 名称 | 形态 | 长度 | 弱值 |", "|---|---|---|---|---|---|"]
        for x in doc["items"]:
            lines.append("| %s | `%s:%d` | `%s` | %s | %s | %s |" % (
                x["kind"], x["file"], x["line"], x["name"], x["form"], x["length"] or "—", "是" if x["weak"] else "—"))
        lines.append("")
    else:
        lines += ["未发现密钥/凭据类配置项或常量（可能由配置中心/KMS 注入，须核对部署环境）。", ""]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="密钥与凭据清单（只读）")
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
        print("密钥凭据清单：%d 项（代码内字面量 %d，弱值 %d，私钥块 %d）" % (
            doc["stats"]["total"], doc["stats"]["literal_in_code"], doc["stats"]["weak_literals"], doc["stats"]["private_key_blocks"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
