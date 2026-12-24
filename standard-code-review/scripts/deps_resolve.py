#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""传递依赖解析（P2 · 供应链盲区补位）。

直接依赖由 scan_stack.py 盘点；传递依赖（Maven 依赖树里的间接依赖）需要构建证据：
- 优先读取 `--tree-file`（`mvn dependency:tree -DoutputType=text` 的文本输出）；
- 否则若本机有 mvn，尝试在线下运行 `mvn -q -o dependency:tree`（可用 `--online` 放开网络）；
- 都没有则**显式记 not_executed**，并列出 stack.json 中未解析版本（未固定/占位符）的组件，绝不声称已解析。

输出：deps_tree.json / deps_tree.md
边界：只读；不修改 pom、不写本地仓库改动。零依赖，Python 3.8+。
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

TREE_LINE_RE = re.compile(r"^[\s|+\-\\]*([\w.\-]+):([\w.\-]+):([\w.\-]+):([\w.\-${}]+)(?::([\w.\-]+))?")
SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", ".audit", ".rebel", "__pycache__"}


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def jload(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


def parse_tree(text):
    comps = []
    for raw in text.splitlines():
        line = raw.replace("[INFO]", "").rstrip()
        if not line.strip():
            continue
        if "--- dependency:" in line:
            continue
        m = TREE_LINE_RE.match(line)
        if not m:
            continue
        g, a, typ, ver, scope = m.groups()
        prefix_len = m.start(1)
        comps.append({"groupId": g, "artifactId": a, "type": typ, "version": ver,
                      "scope": scope or "compile", "direct": prefix_len <= 4})
    # 去重（保留 direct 优先）
    uniq = {}
    for c in comps:
        k = (c["groupId"], c["artifactId"], c["version"])
        if k not in uniq or c["direct"]:
            uniq[k] = c
    return sorted(uniq.values(), key=lambda c: (not c["direct"], c["groupId"], c["artifactId"]))


def main():
    ap = argparse.ArgumentParser(description="传递依赖解析（读取/运行 mvn dependency:tree）")
    ap.add_argument("root")
    ap.add_argument("--stack", help="stack.json 路径（用于列出未解析版本）")
    ap.add_argument("--tree-file", help="已有 mvn dependency:tree 文本输出")
    ap.add_argument("--online", action="store_true", help="允许 mvn 联网（默认 -o 离线）")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--md", dest="md_out")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    root = os.path.abspath(args.root)

    stack = jload(args.stack) if args.stack else jload(os.path.join(root, ".audit", "stack.json"))
    unresolved = []
    if stack:
        for f in stack.get("findings", []):
            if not f.get("pinned") or not f.get("version"):
                unresolved.append({"name": f.get("name"), "ecosystem": f.get("ecosystem"),
                                   "version_raw": f.get("version_raw") or f.get("version") or "",
                                   "source": f.get("source"), "line": f.get("line")})

    status, reason, comps, source_used = "not_executed", "", [], ""
    tree_text = ""
    if args.tree_file and os.path.exists(args.tree_file):
        tree_text = open(args.tree_file, "r", encoding="utf-8", errors="ignore").read()
        source_used = os.path.abspath(args.tree_file)
    else:
        mvn = shutil.which("mvn")
        pom = os.path.join(root, "pom.xml")
        if mvn and os.path.exists(pom):
            cmd = [mvn, "-q"] + ([] if args.online else ["-o"]) + ["dependency:tree", "-DoutputType=text"]
            try:
                p = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=args.timeout)
                tree_text = p.stdout or ""
                source_used = "mvn dependency:tree"
                if p.returncode != 0 and not tree_text.strip():
                    reason = "mvn 执行失败：%s" % ((p.stderr or "").strip().splitlines()[-1:] or ["unknown"])[0]
                    tree_text = ""
            except Exception as exc:
                reason = "mvn 执行异常：%s" % exc
        elif not mvn:
            reason = "本机未找到 mvn，且未提供 --tree-file（可用 mvn dependency:tree -DoutputType=text > tree.txt 后传入）"
        else:
            reason = "项目根目录无 pom.xml，无法运行 mvn dependency:tree"

    if tree_text.strip():
        comps = parse_tree(tree_text)
        if comps:
            status, reason = "done", ""
        else:
            status, reason = "not_executed", "依赖树文本无法解析出组件（可能不是 Maven 项目）"

    direct = [c for c in comps if c["direct"]]
    transitive = [c for c in comps if not c["direct"]]
    doc = {
        "meta": {"root": root, "generated_at": utcnow(),
                 "note": "依赖树来源：%s；not_executed 时不得声称传递依赖已核查" % (source_used or "无")},
        "status": status, "reason": reason,
        "stats": {"status": status, "components": len(comps), "direct": len(direct),
                  "transitive": len(transitive), "unresolved_from_stack": len(unresolved)},
        "components": comps,
        "unresolved": unresolved,
    }
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        lines = ["# 传递依赖解析（供应链）", "",
                 "- 目录：%s" % root, "- 生成时间：%s" % doc["meta"]["generated_at"],
                 "- 状态：**%s**%s" % (status, ("（%s）" % reason) if reason else ""),
                 "- 组件 %d（直接 %d / 传递 %d）｜ stack.json 未解析版本 %d 个" % (
                     len(comps), len(direct), len(transitive), len(unresolved)), ""]
        if status != "done":
            lines += ["> 传递依赖**未解析**：需提供 `mvn dependency:tree -DoutputType=text` 输出（`--tree-file`）或安装 mvn 后重跑；"
                      "在此之前传递依赖的漏洞/许可证均属未检，不得声称已覆盖。", ""]
        if unresolved:
            lines += ["## 未解析版本（直接依赖，需人工确认）", ""]
            seen = set()
            for u in unresolved:
                k = (u["name"], u["version_raw"])
                if k in seen:
                    continue
                seen.add(k)
                lines.append("- `%s` %s（`%s:%s`）" % (
                    u["name"], ("版本=%s" % u["version_raw"]) if u["version_raw"] else "版本未知",
                    u["source"] or "?", u["line"] or "?"))
            lines.append("")
        if comps:
            lines += ["## 依赖清单（前 100 条）", "", "| 组件 | 版本 | 范围 | 直接/传递 |", "|---|---|---|---|"]
            for c in comps[:100]:
                lines.append("| %s:%s | %s | %s | %s |" % (
                    c["groupId"], c["artifactId"], c["version"], c["scope"], "直接" if c["direct"] else "传递"))
            lines.append("")
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
    if not args.quiet:
        print("传递依赖解析：%s ｜ 组件 %d（直接 %d / 传递 %d）｜ 未解析 %d%s" % (
            status, len(comps), len(direct), len(transitive), len(unresolved), ("（%s）" % reason) if reason else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
