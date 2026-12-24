#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""历史提交密钥扫描（P2 · 规则盲区：当前文件已删、但 git 历史仍在的凭据）。

读取 git 提交历史的新增行（git log -p），按 gitleaks 同类规则匹配凭据：
私钥块 / AWS AK / 阿里云 LTAI / 通用 password·secret·token·apikey 赋值 / jdbc 带口令 / 长十六进制密钥。
命中片段做脱敏（[REDACTED]）；非 git 仓库或无提交时显式记 not_executed。

输出：history_secrets.json / history_secrets.md
边界：只读；不 checkout、不改历史、不访问网络。零依赖，Python 3.8+。
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

RULES = [
    ("私钥块", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("AWS AccessKey", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("阿里云 AccessKey", re.compile(r"\bLTAI[0-9A-Za-z]{12,24}\b")),
    ("jdbc 口令", re.compile(r"(?i)jdbc:[a-z0-9:]+//[^\s\"']*?(?:password|pwd)=[^&;\s\"']+")),
    ("SM2/长密钥赋值", re.compile(r"(?i)(?:private[._-]?key|sm2[._-]?\w*private\w*|secret[._-]?key)\s*[:=]\s*[\"']?[A-Za-z0-9+/=]{24,}")),
    ("通用凭据赋值", re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|appsecret|access[_-]?token|token)\b\s*[:=]\s*[\"']?[A-Za-z0-9+/=_\-]{10,}")),
]
MASK_RE = re.compile(r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|appsecret|access[_-]?token|token|private[._-]?key)\s*[:=]\s*[\"']?)([^\"'\s,;]+)")
HEX_RE = re.compile(r"\b[A-Fa-f0-9]{32,}\b")
MAX_LINE = 300000
SKIP_FILE_RE = re.compile(r"(?i)\.(?:png|jpe?g|gif|zip|jar|war|class|so|dll|ttf|woff|pdf|mp4)$")


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def mask(s):
    s = MASK_RE.sub(lambda m: m.group(1) + "[REDACTED]", s)
    s = HEX_RE.sub("[REDACTED]", s)
    return s[:200]


def main():
    ap = argparse.ArgumentParser(description="历史提交密钥扫描（只读）")
    ap.add_argument("root")
    ap.add_argument("--max-commits", type=int, default=300)
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--md", dest="md_out")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    root = os.path.abspath(args.root)

    status, reason, commits, hits = "not_executed", "", 0, []
    git = shutil.which("git")
    if not git:
        reason = "本机未找到 git"
    else:
        chk = subprocess.run([git, "-C", root, "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True)
        if chk.returncode != 0 or chk.stdout.strip() != "true":
            reason = "目录不在 git 仓库内（无 .git / 无提交历史），无法扫描历史提交"
    if not reason:
        try:
            top = subprocess.run([git, "-C", root, "rev-parse", "--show-toplevel"], capture_output=True, text=True, timeout=20)
            repo_root = top.stdout.strip() or root
            log = subprocess.run(
                [git, "-C", repo_root, "log", "-p", "--all", "--no-color", "--unified=0",
                 "--max-count=%d" % args.max_commits, "-M", "--pretty=format:__COMMIT__%H|%ad|%an"],
                capture_output=True, text=True, timeout=180, errors="ignore")
            if log.returncode != 0:
                reason = "git log 执行失败：%s" % (log.stderr or "").strip()[:160]
            else:
                status = "done"
                cur_commit, cur_date, cur_author, cur_file, cur_line = "", "", "", "", 0
                for raw in log.stdout.splitlines():
                    if not raw:
                        continue
                    if raw.startswith("__COMMIT__"):
                        parts = raw[len("__COMMIT__"):].split("|", 2)
                        cur_commit, cur_date, cur_author = (parts + ["", "", ""])[:3]
                        cur_file, cur_line = "", 0
                        commits += 1
                        continue
                    if raw.startswith("+++ "):
                        cur_file = raw[4:].strip()
                        if cur_file.startswith("b/"):
                            cur_file = cur_file[2:]
                        if cur_file == "/dev/null" or SKIP_FILE_RE.search(cur_file):
                            cur_file = ""
                        continue
                    if raw.startswith("---") or raw.startswith("@@"):
                        if raw.startswith("@@"):
                            m = re.search(r"\+(\d+)", raw)
                            cur_line = int(m.group(1)) if m else 0
                        continue
                    if raw.startswith("+") and cur_file:
                        content = raw[1:]
                        if len(content) > MAX_LINE:
                            continue
                        for rname, rx in RULES:
                            if rx.search(content):
                                hits.append({"rule": rname, "file": cur_file, "line": cur_line,
                                             "commit": cur_commit[:10], "date": cur_date, "author": cur_author,
                                             "snippet": mask(content.strip())})
                                break
                        cur_line += 1
        except Exception as exc:
            reason = "git log 执行异常：%s" % exc

    # 去重（同文件同规则同片段，保留首次出现）
    seen, uniq = set(), []
    for h in hits:
        k = (h["rule"], h["file"], h["snippet"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(h)
    by_rule = {}
    for h in uniq:
        by_rule[h["rule"]] = by_rule.get(h["rule"], 0) + 1
    doc = {
        "meta": {"root": root, "generated_at": utcnow(),
                 "note": "历史提交密钥扫描为只读正则初筛，命中已脱敏，须人工确认是否仍有效并轮换；不构成审计结论"},
        "status": status, "reason": reason,
        "stats": {"status": status, "commits_scanned": commits, "hits": len(uniq), "by_rule": by_rule},
        "hits": uniq,
    }
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        lines = ["# 历史提交密钥扫描（git 历史）", "",
                 "- 目录：%s" % root, "- 生成时间：%s" % doc["meta"]["generated_at"],
                 "- 状态：**%s**%s" % (status, ("（%s）" % reason) if reason else ""),
                 "- 扫描提交 %d ｜ 命中 %d（%s）" % (commits, len(uniq),
                                                "；".join("%s %d" % (k, v) for k, v in by_rule.items()) or "无"),
                 ""]
        if status != "done":
            lines += ["> 历史提交**未扫描**：需在完整 git 仓库中运行本脚本；在此之前不得声称历史密钥已核查。", ""]
        if uniq:
            lines += ["| 规则 | 文件:行 | 提交 | 时间 | 片段（已脱敏） |", "|---|---|---|---|---|"]
            for h in uniq[:100]:
                lines.append("| %s | `%s:%s` | `%s` | %s | `%s` |" % (
                    h["rule"], h["file"], h["line"], h["commit"], h["date"], h["snippet"].replace("|", "/")))
            lines.append("")
        lines += ["> 只读正则初筛：命中仅代表历史提交中出现过疑似凭据，须确认当前是否有效；若有效须立即轮换并从历史清除。"]
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
    if not args.quiet:
        print("历史提交密钥扫描：%s ｜ 提交 %d ｜ 命中 %d%s" % (
            status, commits, len(uniq), ("（%s）" % reason) if reason else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
