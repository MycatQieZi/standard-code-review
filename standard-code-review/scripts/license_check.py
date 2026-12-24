#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D14 许可证与恶意包检查器。

基于 deps_tree.json 的组件清单，检查：
1. 许可证合规性（GPL/AGPL 等高风险许可证）
2. 已知恶意包匹配

许可证查询通过 clearlydefined.io API（公开、免密钥）。
恶意包匹配基于本地 JSON 名单（references/malware_packages.json）。

输出：license_check.json / license_check.md
边界：只产候选清单，不产生审计结论。零依赖，Python 3.8+。
"""
import argparse
import json
import os
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone

# 高风险许可证（ copyleft / 商业不友好）
HIGH_RISK_LICENSES = {
    "GPL-2.0", "GPL-3.0", "AGPL-1.0", "AGPL-3.0", "LGPL-2.1", "LGPL-3.0",
    "MPL-2.0", "EUPL-1.1", "EUPL-1.2", "CPAL-1.0", "OSL-3.0"
}

MEDIUM_RISK_LICENSES = {
    "CDDL-1.0", "CDDL-1.1", "EPL-1.0", "EPL-2.0", "IPL-1.0",
    "Artistic-2.0", "Ruby", "SimPL-2.0"
}

CLEARLY_DEFINED_API = "https://api.clearlydefined.io/definitions"


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def query_license(purl, timeout=10):
    """通过 clearlydefined.io 查询组件许可证。"""
    # purl 格式：pkg:maven/com.example/artifact@1.0.0
    # clearlydefined 格式：maven/mavencentral/com.example/artifact/1.0.0
    if not purl or not purl.startswith("pkg:"):
        return None

    parts = purl[4:].split("/")
    if len(parts) < 2:
        return None

    ecosystem = parts[0]
    if ecosystem == "maven":
        if len(parts) < 3:
            return None
        group_artifact = "/".join(parts[1:-1]) if len(parts) > 3 else parts[1]
        version = parts[-1].split("@")[-1] if "@" in parts[-1] else parts[-1]
        cd_path = "maven/mavencentral/%s/%s" % (group_artifact, version)
    elif ecosystem == "npm":
        name = parts[1] if len(parts) > 1 else ""
        version = parts[-1].split("@")[-1] if "@" in parts[-1] else parts[-1]
        cd_path = "npm/npmjs/%s/%s" % (name.replace("@", "%40"), version)
    else:
        return None

    url = "%s/%s" % (CLEARLY_DEFINED_API, cd_path)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "code-audit/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            license_info = data.get("licensed", {}).get("declared", "")
            return license_info or None
    except Exception:
        return None


def classify_license(license_str):
    """将许可证分类为 high_risk / medium_risk / low_risk / unknown。"""
    if not license_str:
        return "unknown"
    license_upper = license_str.upper()
    for lic in HIGH_RISK_LICENSES:
        if lic in license_upper:
            return "high_risk"
    for lic in MEDIUM_RISK_LICENSES:
        if lic in license_upper:
            return "medium_risk"
    # 常见宽松许可证
    if any(x in license_upper for x in ["MIT", "APACHE", "BSD", "ISC", "UNLICENSE"]):
        return "low_risk"
    return "medium_risk"  # 未知许可证默认中等风险


def load_malware_list(skill_dir):
    """加载恶意包名单。"""
    malware_path = os.path.join(skill_dir, "references", "malware_packages.json")
    if not os.path.exists(malware_path):
        return set()
    try:
        with open(malware_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            return set(data.get("packages", []))
    except Exception:
        return set()


def scan(deps_tree_path, skill_dir, timeout=10, quiet=False):
    """扫描组件清单，检查许可证与恶意包。"""
    try:
        with open(deps_tree_path, "r", encoding="utf-8") as fh:
            deps = json.load(fh)
    except Exception as exc:
        return {
            "schema": "code-audit/license-check/v1",
            "generated_at": utcnow(),
            "error": "无法读取 deps_tree.json: %s" % str(exc),
            "status": "not_executed", "reason": "无法读取 deps_tree.json",
            "stats": {"total": 0, "queried": 0, "high_risk": 0, "medium_risk": 0, "low_risk": 0, "unknown": 0, "malware": 0},
            "findings": []
        }

    components = deps.get("components", [])
    malware_list = load_malware_list(skill_dir)
    if not components:
        # 依赖树未解析（如无 mvn）时 components 为空：这是「没测」，不是「没风险」
        return {
            "schema": "code-audit/license-check/v1",
            "generated_at": utcnow(),
            "status": "not_executed",
            "reason": deps.get("reason") or "deps_tree.json 无组件清单（传递依赖未解析），许可证与恶意包检查未执行",
            "stats": {"total": 0, "queried": 0, "high_risk": 0, "medium_risk": 0, "low_risk": 0, "unknown": 0, "malware": 0},
            "findings": []
        }

    findings = []
    stats = {"total": len(components), "queried": 0, "high_risk": 0, "medium_risk": 0, "low_risk": 0, "unknown": 0, "malware": 0}

    for comp in components:
        purl = comp.get("purl", "")
        name = comp.get("name", "")
        version = comp.get("version", "")

        # 检查恶意包
        if name in malware_list or purl in malware_list:
            findings.append({
                "type": "malware",
                "name": name,
                "version": version,
                "purl": purl,
                "risk": "critical",
                "detail": "匹配已知恶意包名单",
                "action": "立即移除并替换为安全替代品"
            })
            stats["malware"] += 1
            continue

        # 查询许可证
        license_str = query_license(purl, timeout)
        if license_str:
            stats["queried"] += 1
            risk = classify_license(license_str)
            if risk in ("high_risk", "medium_risk"):
                findings.append({
                    "type": "license",
                    "name": name,
                    "version": version,
                    "purl": purl,
                    "license": license_str,
                    "risk": risk,
                    "detail": "许可证 %s 属于 %s" % (license_str, "高风险（copyleft）" if risk == "high_risk" else "中等风险"),
                    "action": "评估是否符合项目许可证政策；高风险许可证可能要求开源衍生代码"
                })
                stats[risk] += 1
            else:
                stats[risk] += 1
        else:
            stats["unknown"] += 1

        if not quiet and stats["queried"] % 10 == 0 and stats["queried"] > 0:
            print("已查询 %d 个组件..." % stats["queried"], file=sys.stderr)

    return {
        "schema": "code-audit/license-check/v1",
        "generated_at": utcnow(),
        "stats": stats,
        "findings": findings
    }


def to_markdown(report):
    lines = [
        "# D14 许可证与恶意包检查报告", "",
        "- 生成时间：%s" % report["generated_at"],
        "- 组件总数：%d" % report["stats"]["total"],
        "- 已查询许可证：%d" % report["stats"]["queried"],
        "- 高风险许可证：**%d**" % report["stats"]["high_risk"],
        "- 中等风险许可证：%d" % report["stats"]["medium_risk"],
        "- 低风险许可证：%d" % report["stats"]["low_risk"],
        "- 未知许可证：%d" % report["stats"]["unknown"],
        "- 恶意包：**%d**" % report["stats"]["malware"], ""
    ]

    if report.get("error"):
        lines += ["> **错误**：%s" % report["error"], ""]
        return "\n".join(lines)

    st = report.get("status")
    if st == "not_executed":
        lines += ["> **未执行**：%s。**不得据此认定「无许可证风险 / 无恶意包」**；须先产出完整依赖树"
                  "（`mvn dependency:tree` 传入 `deps_resolve.py --tree-file`）后重跑。" % report.get("reason", ""), ""]
        return "\n".join(lines)
    if not report["findings"]:
        lines += ["> 已查询 %d 个组件，未发现高风险许可证或恶意包%s。" % (
            report["stats"]["queried"],
            "（**但 %s，未查询到的组件不能视为无风险**）" % report.get("reason", "") if st == "partial" else ""), ""]
        return "\n".join(lines)

    lines += ["## 风险清单", "",
              "| 类型 | 组件 | 版本 | 许可证/详情 | 风险 | 建议操作 |",
              "|---|---|---|---|---|---|"]
    for f in report["findings"]:
        lic_or_detail = f.get("license", f.get("detail", ""))
        lines.append("| %s | %s | %s | %s | %s | %s |" % (
            f["type"], f["name"], f["version"], lic_or_detail, f["risk"], f.get("action", "")))

    lines += ["", "## 说明", "",
              "- 高风险许可证（GPL/AGPL/LGPL 等 copyleft）可能要求开源衍生代码，商业项目需谨慎评估",
              "- 中等风险许可证（CDDL/EPL 等）通常允许闭名使用，但需遵守特定条件",
              "- 恶意包为已知存在恶意行为的组件，应立即移除",
              "- 许可证查询通过 clearlydefined.io API，部分组件可能未收录"]

    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="D14 许可证与恶意包检查器")
    ap.add_argument("deps_tree", help="deps_tree.json 路径")
    ap.add_argument("--skill-dir", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    help="技能目录（用于加载恶意包名单）")
    ap.add_argument("--timeout", type=int, default=10, help="API 查询超时（秒）")
    ap.add_argument("--json", dest="json_out", help="输出 JSON 报告")
    ap.add_argument("--md", dest="md_out", help="输出 Markdown 报告")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    report = scan(args.deps_tree, args.skill_dir, args.timeout, args.quiet)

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
        print("组件总数: %d ｜ 高风险: %d ｜ 恶意包: %d" % (
            report["stats"]["total"], report["stats"]["high_risk"], report["stats"]["malware"]))

    return 0


if __name__ == "__main__":
    sys.exit(main())
