#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""审计环境预检：在流水线开始前检查执行环境是否满足各步骤的前置条件。

检查项：
- Python 版本（>= 3.8）
- mvn 可用性 / --tree-file 是否提供
- git 仓库存在性
- OSV API 可达性
- 被审目录可读性与文件规模
- 网关/部署配置目录

输出：env_check.json / env_check.md
每个检查项给出 pass / warn / fail 三态，流水线据此决定哪些步骤可执行、哪些需降级。
零依赖，Python 3.8+。
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", "vendor", ".rebel", ".audit",
             ".idea", "out", "bin", "obj", "__pycache__", ".venv", "venv"}


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def check_python_version():
    v = sys.version_info
    ok = v.major == 3 and v.minor >= 8
    return {
        "check": "Python 版本",
        "status": "pass" if ok else "fail",
        "detail": "%d.%d.%d（要求 >= 3.8）" % (v.major, v.minor, v.micro),
        "impact": "所有脚本的运行时"
    }


def check_project_readable(root):
    if not os.path.isdir(root):
        return {"check": "被审目录", "status": "fail",
                "detail": "目录不存在: %s" % root,
                "impact": "所有步骤无法执行"}
    # 统计文件数
    count = 0
    java_count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            count += 1
            if fn.endswith(".java"):
                java_count += 1
    status = "pass" if count > 0 else "fail"
    return {"check": "被审目录", "status": status,
            "detail": "文件 %d 个（Java %d 个）" % (count, java_count),
            "impact": "所有扫描步骤"}


def check_mvn():
    mvn = shutil.which("mvn")
    if mvn:
        try:
            out = subprocess.check_output([mvn, "--version"], stderr=subprocess.STDOUT, timeout=10)
            ver = out.decode("utf-8", errors="replace").split("\n")[0]
            return {"check": "Maven", "status": "pass", "detail": ver,
                    "impact": "传递依赖解析（deps_resolve）"}
        except Exception:
            pass
    return {"check": "Maven", "status": "warn",
            "detail": "mvn 不可用；传递依赖解析需提供 --tree-file 或记为 not_executed",
            "impact": "传递依赖解析（deps_resolve）",
            "action": "安装 Maven 或在构建机执行 mvn dependency:tree > tree.txt"}


def check_git(root):
    git_dir = os.path.join(root, ".git")
    if os.path.isdir(git_dir):
        return {"check": "Git 仓库", "status": "pass",
                "detail": ".git 目录存在",
                "impact": "历史提交密钥扫描（history_secrets）"}
    # 检查是否在子目录中
    try:
        out = subprocess.check_output(["git", "-C", root, "rev-parse", "--is-inside-work-tree"],
                                      stderr=subprocess.STDOUT, timeout=5)
        if b"true" in out:
            return {"check": "Git 仓库", "status": "pass",
                    "detail": "位于 git 工作树内",
                    "impact": "历史提交密钥扫描（history_secrets）"}
    except Exception:
        pass
    return {"check": "Git 仓库", "status": "warn",
            "detail": "非 git 仓库；历史提交密钥扫描将记为 not_executed",
            "impact": "历史提交密钥扫描（history_secrets）",
            "action": "在完整 git 仓库中执行，或使用 --git-dir 指向源仓库"}


def check_osv_api(timeout=10):
    import urllib.request
    import urllib.error
    try:
        req = urllib.request.Request("https://api.osv.dev/v1/query",
                                     data=b'{"package":{"name":"requests","ecosystem":"PyPI"}}',
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                return {"check": "OSV API", "status": "pass",
                        "detail": "api.osv.dev 可达",
                        "impact": "依赖漏洞查询（lookup_vulns）"}
    except Exception as exc:
        return {"check": "OSV API", "status": "warn",
                "detail": "OSV API 不可达: %s；漏洞查询将失败或使用 --skip-vulns" % str(exc)[:100],
                "impact": "依赖漏洞查询（lookup_vulns）",
                "action": "检查网络连接，或使用 --skip-vulns 跳过"}
    return {"check": "OSV API", "status": "warn",
            "detail": "OSV API 响应异常",
            "impact": "依赖漏洞查询（lookup_vulns）"}


def check_gateway_config(root, config_dir=None):
    if config_dir and os.path.isdir(config_dir):
        files = []
        for dirpath, _, filenames in os.walk(config_dir):
            for fn in filenames:
                if fn.endswith((".conf", ".yaml", ".yml")):
                    files.append(os.path.join(dirpath, fn))
        if files:
            return {"check": "网关/部署配置", "status": "pass",
                    "detail": "配置目录 %s 中有 %d 个配置文件" % (config_dir, len(files)),
                    "impact": "网关/WAF 证据（gateway_evidence）"}
    # 检查项目内是否有 nginx/gateway 配置
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            low = fn.lower()
            if low in ("nginx.conf", "gateway.yml", "gateway.yaml", "apisix.yaml",
                       "kong.yml", "kong.yaml"):
                return {"check": "网关/部署配置", "status": "pass",
                        "detail": "项目内发现 %s" % fn,
                        "impact": "网关/WAF 证据（gateway_evidence）"}
        break  # 只检查顶层
    return {"check": "网关/部署配置", "status": "warn",
            "detail": "未发现网关/WAF 配置；匿名入口对外可达性不可判",
            "impact": "网关/WAF 证据（gateway_evidence）",
            "action": "向运维索取 nginx/网关/WAF 配置文件，放到被审目录或使用 --config-dir"}


def run_checks(root, config_dir=None, skip_osv=False):
    checks = [
        check_python_version(),
        check_project_readable(root),
        check_mvn(),
        check_git(root),
    ]
    if not skip_osv:
        checks.append(check_osv_api())
    checks.append(check_gateway_config(root, config_dir))

    pass_count = sum(1 for c in checks if c["status"] == "pass")
    warn_count = sum(1 for c in checks if c["status"] == "warn")
    fail_count = sum(1 for c in checks if c["status"] == "fail")

    # 判断可执行性
    can_run = fail_count == 0
    degraded = warn_count > 0

    return {
        "schema": "code-audit/env-check/v1",
        "generated_at": utcnow(),
        "root": os.path.abspath(root),
        "checks": checks,
        "summary": {
            "pass": pass_count,
            "warn": warn_count,
            "fail": fail_count,
            "can_run": can_run,
            "degraded": degraded
        }
    }


def to_markdown(report):
    lines = [
        "# 审计环境预检报告", "",
        "- 生成时间：%s" % report["generated_at"],
        "- 被审目录：`%s`" % report["root"], "",
        "## 检查结果", "",
        "| 检查项 | 状态 | 详情 | 影响范围 |",
        "|---|---|---|---|"
    ]
    for c in report["checks"]:
        icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}.get(c["status"], "?")
        lines.append("| %s | %s %s | %s | %s |" % (c["check"], icon, c["status"], c["detail"], c["impact"]))

    s = report["summary"]
    lines += ["", "## 总结", "",
              "- 通过 %d / 警告 %d / 失败 %d" % (s["pass"], s["warn"], s["fail"]),
              "- 可执行：%s" % ("是" if s["can_run"] else "**否**（有失败项）"),
              "- 降级运行：%s" % ("是（部分步骤将 not_executed）" if s["degraded"] else "否"), ""]

    actions = [c for c in report["checks"] if c.get("action")]
    if actions:
        lines += ["## 建议操作", ""]
        for c in actions:
            lines.append("- **%s**：%s" % (c["check"], c["action"]))
        lines.append("")

    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="审计环境预检")
    ap.add_argument("root", help="被审项目根目录")
    ap.add_argument("--config-dir", help="网关/部署配置目录")
    ap.add_argument("--skip-osv", action="store_true", help="跳过 OSV API 检查")
    ap.add_argument("--json", dest="json_out", help="输出 JSON 报告")
    ap.add_argument("--md", dest="md_out", help="输出 Markdown 报告")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    report = run_checks(args.root, args.config_dir, args.skip_osv)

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
        s = report["summary"]
        print("环境预检：通过 %d / 警告 %d / 失败 %d ｜ 可执行: %s" % (
            s["pass"], s["warn"], s["fail"], "是" if s["can_run"] else "否"))
        for c in report["checks"]:
            if c["status"] != "pass":
                print("  %s %s: %s" % (
                    {"warn": "⚠️", "fail": "❌"}.get(c["status"], "?"),
                    c["check"], c["detail"]))

    return 0 if report["summary"]["can_run"] else 1


if __name__ == "__main__":
    sys.exit(main())
