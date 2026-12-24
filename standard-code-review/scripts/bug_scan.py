#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D13 代码级缺陷检测器（补规则盲区）。

覆盖 5 类高频 Java 代码缺陷模式：
1. catch 吞噬返回原值（异常被吞，返回默认值或原值）
2. 链式 getX().equals（空指针风险）
3. 资源未关闭（FileInputStream/Connection 等未在 try-with-resources 中）
4. static SimpleDateFormat（线程不安全）
5. @Transactional 自调用（同类方法调用导致事务失效）

输出：bug_scan.json / bug_scan.md
边界：只产候选清单，不产生三态判定；不修改 judgment.json。零依赖，Python 3.8+。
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

# 缺陷模式定义
BUG_PATTERNS = [
    {
        "id": "D13-01",
        "type": "异常吞噬返回原值",
        "pattern": re.compile(
            r"catch\s*\([^)]+\)\s*\{[^}]*(?:return\s+[^;]+;|return\s*;)[^}]*\}",
            re.S
        ),
        "exclude": re.compile(r"(?:log\.|LOGGER\.|logger\.|throw\s+|System\.err)"),
        "desc": "catch 块中直接 return，未记录日志或重新抛出",
        "fix": "至少记录日志 log.error(...); 考虑是否需要向上抛出",
        "confidence": "高"
    },
    {
        "id": "D13-02",
        "type": "链式 getX().equals",
        "pattern": re.compile(
            r"\.\s*get\w+\s*\(\s*\)\s*\.\s*(?:equals|compareTo|hashCode)\s*\("
        ),
        "exclude": None,
        "desc": "链式调用 getX().equals()，若 getX() 返回 null 则 NPE",
        "fix": "先判空：if (obj.getX() != null) obj.getX().equals(...); 或使用 Objects.equals()",
        "confidence": "中"
    },
    {
        "id": "D13-03",
        "type": "资源未关闭",
        "pattern": re.compile(
            r"new\s+(?:FileInputStream|FileOutputStream|Connection|Statement|ResultSet)\s*\("
        ),
        "exclude": re.compile(r"try\s*\(|\.close\s*\("),
        "desc": "资源对象未在 try-with-resources 中创建，可能未关闭",
        "fix": "使用 try-with-resources：try (var res = new ...) { ... }",
        "confidence": "中"
    },
    {
        "id": "D13-04",
        "type": "static SimpleDateFormat",
        "pattern": re.compile(
            r"(?:static|private\s+static|public\s+static)\s+(?:final\s+)?SimpleDateFormat"
        ),
        "exclude": None,
        "desc": "SimpleDateFormat 是线程不安全的，static 共享实例会导致并发问题",
        "fix": "改用 ThreadLocal<SimpleDateFormat> 或 java.time.DateTimeFormatter（线程安全）",
        "confidence": "高"
    },
    {
        "id": "D13-05",
        "type": "@Transactional 自调用",
        "pattern": re.compile(
            r"@Transactional[^}]*?(?:public|private|protected)\s+\w+\s+\w+\s*\([^)]*\)\s*\{[^}]*?this\.\w+\s*\("
        ),
        "exclude": None,
        "desc": "@Transactional 标注的方法通过 this. 调用同类其他方法，事务可能失效",
        "fix": "将被调用方法提取到另一个 Bean，或通过 AopContext.currentProxy() 调用",
        "confidence": "低"
    }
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


def snippet(text, line, limit=160):
    lines = text.splitlines()
    return lines[line - 1].strip()[:limit] if 1 <= line <= len(lines) else ""


def scan_file(root, path, patterns):
    """扫描单个文件，返回命中的缺陷列表。"""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            raw = fh.read()
    except OSError:
        return []

    text = strip_comments(raw)
    findings = []

    for pat in patterns:
        for m in pat["pattern"].finditer(text):
            # 排除条件检查
            if pat["exclude"]:
                context_start = max(0, m.start() - 200)
                context_end = min(len(text), m.end() + 200)
                context = text[context_start:context_end]
                if pat["exclude"].search(context):
                    continue

            line = line_of(text, m.start())
            findings.append({
                "id": "",
                "type": pat["type"],
                "file": rel(root, path),
                "line": line,
                "snippet": snippet(raw, line),
                "confidence": pat["confidence"],
                "fix": pat["fix"],
                "desc": pat["desc"]
            })

    return findings


def scan(root):
    """扫描整个项目，返回所有缺陷。"""
    all_findings = []
    files_scanned = 0
    
    # 使用共享文件缓存
    pf = ProjectFiles(root, SKIP_DIRS, code_ext={".java"})
    
    for rel_path in pf.java_files():
        # 跳过测试文件
        if "/src/test/" in rel_path.lower():
            continue
        
        raw = pf.get_text(rel_path)
        if not raw:
            continue
        
        files_scanned += 1
        text = pf.get_stripped(rel_path)
        lines = pf.get_lines(rel_path)

        for pat in BUG_PATTERNS:
            for m in pat["pattern"].finditer(text):
                # 排除条件检查
                if pat["exclude"]:
                    context_start = max(0, m.start() - 200)
                    context_end = min(len(text), m.end() + 200)
                    context = text[context_start:context_end]
                    if pat["exclude"].search(context):
                        continue

                line = line_of(text, m.start())
                all_findings.append({
                    "id": "",
                    "type": pat["type"],
                    "file": rel_path,
                    "line": line,
                    "snippet": snippet(raw, line),
                    "confidence": pat["confidence"],
                    "fix": pat["fix"],
                    "desc": pat["desc"]
                })

    # 分配 ID
    for i, f in enumerate(all_findings, 1):
        f["id"] = "BUG-%03d" % i

    # 统计
    by_type = {}
    for f in all_findings:
        by_type[f["type"]] = by_type.get(f["type"], 0) + 1

    return {
        "schema": "code-audit/bug-report/v1",
        "generated_at": utcnow(),
        "root": os.path.abspath(root),
        "stats": {
            "files_scanned": files_scanned,
            "total_bugs": len(all_findings),
            "by_type": by_type
        },
        "findings": all_findings
    }


def to_markdown(report):
    """生成 Markdown 报告。"""
    lines = [
        "# D13 代码级缺陷检测报告", "",
        "- 生成时间：%s" % report["generated_at"],
        "- 项目根目录：`%s`" % report["root"],
        "- 扫描文件：%d" % report["stats"]["files_scanned"],
        "- 检出缺陷：**%d**" % report["stats"]["total_bugs"], "",
        "> 本报告只列候选缺陷，**不构成审计结论**。须人工复核后确认是否构成真实缺陷。", "",
        "## 缺陷类型分布", "",
        "| 类型 | 数量 |", "|---|---|"
    ]
    for t, c in report["stats"]["by_type"].items():
        lines.append("| %s | %d |" % (t, c))

    lines += ["", "## 缺陷清单", ""]
    for f in report["findings"]:
        lines.append("### %s [%s] %s" % (f["id"], f["confidence"], f["type"]))
        lines.append("- 位置：`%s:%d`" % (f["file"], f["line"]))
        lines.append("- 说明：%s" % f["desc"])
        lines.append("- 代码：")
        lines.append("  ```")
        lines.append("  " + f["snippet"])
        lines.append("  ```")
        lines.append("- 修复建议：%s" % f["fix"])
        lines.append("")

    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="D13 代码级缺陷检测器（只读初筛）")
    ap.add_argument("root", help="项目根目录")
    ap.add_argument("--json", dest="json_out", help="输出 JSON 报告")
    ap.add_argument("--md", dest="md_out", help="输出 Markdown 报告")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    report = scan(args.root)

    if args.json_out:
        try:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(report, fh, ensure_ascii=False, indent=2)
        except OSError as exc:
            print("error: cannot write JSON: %s" % exc, file=sys.stderr)
            return 2

    if args.md_out:
        try:
            md = to_markdown(report)
            with open(args.md_out, "w", encoding="utf-8") as fh:
                fh.write(md)
        except OSError as exc:
            print("error: cannot write Markdown: %s" % exc, file=sys.stderr)
            return 2

    if not args.quiet:
        print("扫描文件: %d ｜ 检出缺陷: %d" % (report["stats"]["files_scanned"], report["stats"]["total_bugs"]))
        if not args.json_out and not args.md_out:
            print("\n(未指定输出文件；用 --json/--md 落盘)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
