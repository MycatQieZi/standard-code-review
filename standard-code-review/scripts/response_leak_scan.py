#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D12 敏感信息泄露检测器（响应体/异常回显）。

覆盖 5 类敏感信息泄露模式：
1. 响应对象包含敏感字段（password/cardNo/certNo/idNo/bankAcco/mobile）
2. 异常堆栈直接返回给客户端（e.printStackTrace() + response.getWriter().write(e.getMessage())）
3. 全局异常处理器返回异常详情（@ControllerAdvice + ResponseEntity<body>）
4. 日志中打印完整敏感信息（log.info("certNo=" + certNo)）
5. 错误响应包含系统细节（stacktrace/SQL error/connection refused）

输出：response_leak.json / response_leak.md
边界：只产候选清单，不产生三态判定。零依赖，Python 3.8+。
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

# 敏感字段
SENSITIVE_FIELDS = [
    "password", "passwd", "pwd", "secret", "token", "apiKey", "api_key",
    "cardNo", "certNo", "idNo", "idCard", "bankAcco", "bankCard",
    "mobile", "phone", "email", "address"
]

SENSITIVE_FIELD_RE = re.compile(
    r"(?i)\b(" + "|".join(SENSITIVE_FIELDS) + r")\b"
)

# 同一行出现这些标记 → 视为已脱敏打印，不计入 D12-04/04b/06
MASKED_RE = re.compile(r"(?i)mask|desensit|脱敏|掩码|omit|省略|\*\*\*\*|\[REDACTED\]")

# 检测模式
LEAK_PATTERNS = [
    {
        "id": "D12-01",
        "type": "响应对象包含敏感字段",
        "pattern": re.compile(
            r"(?:class|record)\s+\w*(?:Response|VO|DTO|Result|Output)\w*\s*\{[^}]*(?:private|public)\s+\w+\s+(" +
            "|".join(SENSITIVE_FIELDS) + r")\s*[;=]"
        , re.S),
        "desc": "响应/视图对象中定义了敏感字段，可能直接序列化返回给客户端",
        "fix": "使用 @JsonIgnore 排除敏感字段，或在返回前手动置空/脱敏",
        "confidence": "中"
    },
    {
        "id": "D12-02",
        "type": "异常堆栈直接返回",
        "pattern": re.compile(
            r"catch\s*\([^)]+\)\s*\{[^}]*(?:printStackTrace|log\.(?:error|warn))[^}]*"
            r"(?:response\.getWriter\(\)\.write|response\.getOutputStream\(\)\.write|out\.print)[^}]*"
            r"(?:getMessage|toString|getStackTrace)"
        , re.S),
        "desc": "catch 块中记录异常后，将异常消息直接写入响应流",
        "fix": "返回通用错误消息（如'系统异常，请稍后重试'），不暴露异常详情",
        "confidence": "高"
    },
    {
        "id": "D12-03",
        "type": "全局异常处理器返回异常详情",
        "pattern": re.compile(
            r"@ControllerAdvice[^}]*@ExceptionHandler[^}]*"
            r"(?:ResponseEntity|ModelAndView|@ResponseBody)[^}]*(?:ex\.getMessage|e\.getMessage|cause\.getMessage)"
        , re.S),
        "desc": "@ControllerAdvice 全局异常处理器将异常消息直接返回给客户端",
        "fix": "返回通用错误码和消息，记录详细异常到日志但不暴露给前端",
        "confidence": "高"
    },
    {
        "id": "D12-04",
        "type": "日志打印完整敏感信息",
        "pattern": re.compile(
            r"log\.(?:info|debug|warn|error|trace)\s*\([^)]*(?:certNo|idCard|cardNo|bankAcco|password|mobile)[^)]*\+"
        ),
        "desc": "日志中拼接打印完整敏感信息（证件号/卡号/手机号/密码）",
        "fix": "日志中只打印脱敏后的信息（如 certNo.substring(0,4) + '****'）",
        "confidence": "高"
    },
    {
        "id": "D12-04b",
        "type": "日志打印敏感变量（占位符/拼接）",
        # 敏感标识符以「实参」形态出现（后跟 ) , +），而不是只出现在文案字符串里；
        # 覆盖 log.info("token = {}", token) / log.info("pwd:{}", pwd) / log.debug(u.getMobile() + "")
        "pattern": re.compile(
            r"\b(?:log|logger|LOG|LOGGER|_log|LOGGER)\s*\.\s*(?:info|debug|warn|error|trace)\s*\([^;]{0,240}?"
            r"(?:\b(?:token|accessToken|refreshToken|password|passwd|pwd|secret|privateKey|private_key|certNo|idNo|idCard|"
            r"cardNo|bankCard|bankAcco|mobile|phone|smsCode|verifyCode|tradePwd|loginPwd)\w*\s*(?:\)|,|\s*\+)"
            r"|\bget(?:Token|Password|Passwd|Pwd|Secret|PrivateKey|CertNo|IdCard|CardNo|BankCard|BankAcco|Mobile|Phone)\w*\(\s*\)\s*(?:\)|,|\s*\+))",
            re.I),
        "desc": "日志语句把令牌/口令/证件号/卡号/手机号/验证码等敏感变量作为实参完整打印（占位符或拼接形式）",
        "fix": "删除该日志，或只打印脱敏值（如 maskJsonString / substring(0,3)+\"****\"）",
        "confidence": "高"
    },
    {
        "id": "D12-06",
        "type": "日志序列化打印完整报文对象",
        # log.xxx(..., JSON.toJSONString(xxxIn))：入参/出参整体序列化后进日志，口令等字段随之落盘
        "pattern": re.compile(
            r"\b(?:log|logger|LOG|LOGGER|_log|LOGGER)\s*\.\s*(?:info|debug|warn|error|trace)\s*\([^;]{0,200}?"
            r"(?:JSON|JSONObject|JSONArray|JSONUtil|JsonUtils|JsonUtil|ObjectMapper|mapper|Gson|gson|JSON\.toJSONString)"
            r"\s*\.\s*(?:toJSONString|toJsonStr|toJson|writeValueAsString|stringify|toJSON)\s*\(\s*"
            r"([A-Za-z_]\w*)\s*\)",
            re.S),
        "desc": "日志语句把请求/响应/实体对象整体序列化打印，口令、证件号、卡号等字段可能明文落盘",
        "fix": "打印前经脱敏工具处理（如 DataMaskUtils.maskJsonString），或只打印关键字段（请求号、返回码）",
        "confidence": "中"
    },
    {
        "id": "D12-05",
        "type": "错误响应包含系统细节",
        "pattern": re.compile(
            r"(?:response\.sendError|response\.setStatus)\s*\([^)]*(?:SQLException|ClassNotFoundException|"
            r"Connection refused|timeout|stackTrace|at \w+\.\w+\()"
        , re.I),
        "desc": "错误响应中包含 SQL 异常/类名/堆栈等系统细节",
        "fix": "返回通用 HTTP 状态码和错误消息，系统细节只记录到日志",
        "confidence": "中"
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


def scan_file(pf, rel_path, patterns):
    """扫描单个文件，返回命中的缺陷列表。"""
    raw = pf.get_text(rel_path)
    if not raw:
        return []

    text = pf.get_stripped(rel_path)
    findings = []

    for pat in patterns:
        for m in pat["pattern"].finditer(text):
            line = line_of(text, m.start())
            src = snippet(raw, line)
            raw_lines = raw.splitlines()
            window = "\n".join(raw_lines[max(0, line - 2):line + 1])  # 多行语句：前后各看一行
            # 已脱敏的打印不计（mask / 脱敏 / omit / 省略 出现在同一语句附近）
            if pat["id"] in ("D12-04", "D12-04b", "D12-06") and MASKED_RE.search(window):
                continue
            findings.append({
                "id": "",
                "type": pat["type"],
                "file": rel_path,
                "line": line,
                "snippet": src,
                "confidence": pat["confidence"],
                "fix": pat["fix"],
                "desc": pat["desc"]
            })

    return findings


def scan(root):
    """扫描整个项目，返回所有缺陷。"""
    all_findings = []
    files_scanned = 0

    # 使用 ProjectFiles 共享缓存
    pf = ProjectFiles(root, skip_dirs=SKIP_DIRS, code_ext={".java"})

    for rel_path in pf.java_files():
        # 跳过测试文件
        if "/src/test/" in rel_path:
            continue
        
        files_scanned += 1
        findings = scan_file(pf, rel_path, LEAK_PATTERNS)
        all_findings.extend(findings)

    # 分配 ID
    for i, f in enumerate(all_findings, 1):
        f["id"] = "LEAK-%03d" % i

    # 统计
    by_type = {}
    for f in all_findings:
        by_type[f["type"]] = by_type.get(f["type"], 0) + 1

    return {
        "schema": "code-audit/leak-report/v1",
        "generated_at": utcnow(),
        "root": os.path.abspath(root),
        "stats": {
            "files_scanned": files_scanned,
            "total_leaks": len(all_findings),
            "by_type": by_type
        },
        "findings": all_findings
    }


def to_markdown(report):
    """生成 Markdown 报告。"""
    lines = [
        "# D12 敏感信息泄露检测报告", "",
        "- 生成时间：%s" % report["generated_at"],
        "- 项目根目录：`%s`" % report["root"],
        "- 扫描文件：%d" % report["stats"]["files_scanned"],
        "- 检出泄露风险：**%d**" % report["stats"]["total_leaks"], "",
        "> 本报告只列候选泄露风险，**不构成审计结论**。须人工复核后确认是否构成真实泄露。", "",
        "## 泄露类型分布", "",
        "| 类型 | 数量 |", "|---|---|"
    ]
    for t, c in report["stats"]["by_type"].items():
        lines.append("| %s | %d |" % (t, c))

    lines += ["", "## 泄露风险清单", ""]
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
    ap = argparse.ArgumentParser(description="D12 敏感信息泄露检测器（只读初筛）")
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
        print("扫描文件: %d ｜ 检出泄露风险: %d" % (report["stats"]["files_scanned"], report["stats"]["total_leaks"]))
        if not args.json_out and not args.md_out:
            print("\n(未指定输出文件；用 --json/--md 落盘)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
