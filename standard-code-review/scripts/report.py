#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""代码审计报告生成器（规范 5.4 十一要素）。

输入：scan_stack.py 清单 + lookup_vulns.py 漏洞 + audit_engine.py 初筛 + judge.py 判定
输出：Markdown 审计报告，满足规范 5.4 的 11 要素与 5.3 的 7 类证据要求。
边界：不产生新结论；工具初筛与人工结论分栏；符合性结论与实现层趋势分开呈现。
零依赖，Python 3.8+。
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

ELEMENTS = [
    "审计目的与范围", "审计准则与依据", "审计方法与工具", "代码分级说明",
    "逐条符合性判定矩阵", "发现的问题与分级", "整改建议", "残余风险说明",
    "不适用条款及理由", "审计结论", "审计人员与时间",
]

# 依据文件归类（规范附录一）：把逐条依据归并为「依据文件—涉及条款数—性质」，避免逐条刷屏
REF_PREFIX = re.compile(
    r"^(GB/T\s*\d{5}(?:-\d{4})?|JR/T\s*\d{4}(?:\.\d+)?(?:-\d{4})?|OWASP\s+ASVS|OWASP\s+Top\s*10(?:\s*2025)?|"
    r"PCI\s+DSS|ISO/IEC\s*\d+(?::\d{4})?|NIST\s+SP\s*800-\d+|网络安全法|数据安全法|个人信息保护法|密码法|"
    r"关键信息基础设施安全保护条例|商业银行应用程序接口安全管理规范|商业银行 API 安全管理规范|"
    r"移动互联网应用程序生命周期安全管理指南|安全编码通用要求|密评要求)")
KIND_OVERRIDE = {
    "GB/T 22239": ("国家标准", "强制引用"),
    "GB/T 39412": ("国家标准", "强制引用"),
    "GB/T 38674": ("国家标准", "推荐"),
    "GB/T 34943": ("国家标准", "推荐"),
    "GB/T 34944": ("国家标准", "推荐"),
    "GB/T 34946": ("国家标准", "推荐"),
    "GB/T 43698": ("国家标准", "推荐"),
    "JR/T 0071": ("行业标准", "强制（金融）"),
    "JR/T 0068": ("行业标准", "强制（网银）"),
    "OWASP ASVS": ("国际规范", "参考"),
    "OWASP Top 10 2025": ("国际规范", "参考"),
    "OWASP Top 10": ("国际规范", "参考"),
    "PCI DSS": ("国际规范", "参考（支付）"),
    "网络安全法": ("法律", "强制"),
    "数据安全法": ("法律", "强制"),
    "个人信息保护法": ("法律", "强制"),
    "密码法": ("法律", "强制"),
    "关键信息基础设施安全保护条例": ("行政法规", "强制"),
    "商业银行应用程序接口安全管理规范": ("行业标准", "推荐"),
    "商业银行 API 安全管理规范": ("行业标准", "推荐"),
    "移动互联网应用程序生命周期安全管理指南": ("行业标准", "推荐"),
    "安全编码通用要求": ("规范/要求", "推荐"),
    "密评要求": ("规范/要求", "推荐"),
}


def std_of(ref):
    """从一条依据字符串取出（依据文件, (类别, 性质)），去掉条款/节号尾巴。"""
    m = REF_PREFIX.match(ref or "")
    if not m:
        return (ref or "—"), ("其他", "参考")
    key = m.group(1)
    base = key.split("-")[0] if key.startswith(("GB/T", "JR/T")) else key
    return key, KIND_OVERRIDE.get(base, ("标准/规范", "参考"))


def classify(refs):
    """按依据文件归并：{名称: {kind, count, refs}}。"""
    grouped = {}
    for r in refs:
        name, kind = std_of(r)
        g = grouped.setdefault(name, {"kind": kind, "count": 0, "refs": set()})
        g["count"] += 1
        g["refs"].add(r)
    return grouped


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def load(path):
    if not path:
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


# ---------------- 正式交付版 HTML 渲染（零依赖） ----------------
HTML_CSS = """
:root{--ink:#1b1f24;--muted:#5b6570;--line:#d0d7de;--bg:#fff;--soft:#f6f8fa;--accent:#0b4f8a;}
*{box-sizing:border-box}
body{margin:0;background:#eef1f4;color:var(--ink);font:15px/1.75 "Noto Serif SC","Songti SC",Georgia,"PingFang SC",sans-serif}
.page{max-width:1020px;margin:32px auto;background:var(--bg);padding:56px 64px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
h1{font-size:26px;letter-spacing:1px;text-align:center;margin:0 0 8px}
h2{font-size:19px;border-left:4px solid var(--accent);padding-left:10px;margin:36px 0 12px}
h3{font-size:16px;margin:22px 0 8px}
h4{font-size:1.02em;margin:14px 0 6px;color:#1f2937}
.meta{color:var(--muted);font-size:13px;text-align:center;margin-bottom:28px}
table{border-collapse:collapse;width:100%;font-size:13px;margin:10px 0 18px}
th,td{border:1px solid var(--line);padding:6px 9px;vertical-align:top;text-align:left}
th{background:var(--soft);font-weight:600;white-space:nowrap}
tr:nth-child(even) td{background:#fbfcfd}
blockquote{margin:10px 0;padding:8px 14px;background:var(--soft);border-left:3px solid var(--accent);color:var(--ink)}
ul,ol{padding-left:22px;margin:8px 0}
li{margin:4px 0}
code{background:var(--soft);padding:1px 5px;border-radius:3px;font:13px/1.5 Menlo,Consolas,monospace}
hr{border:none;border-top:1px solid var(--line);margin:28px 0}
strong{font-weight:700}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;padding:24px 32px;max-width:none}}
"""


def _inline(text):
    t = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
    return t


def _cells(row):
    return [c.strip() for c in row.strip().strip("|").split("|")]


def md_to_html(md_text, title):
    out, i, n = [], 0, len(md_text.splitlines())
    lines = md_text.splitlines()
    while i < n:
        ln = lines[i]
        s = ln.strip()
        if not s:
            i += 1
            continue
        if s.startswith("#### "):
            out.append("<h4>%s</h4>" % _inline(s[5:]))
            i += 1
        elif s.startswith("### "):
            out.append("<h3>%s</h3>" % _inline(s[4:]))
            i += 1
        elif s.startswith("## "):
            out.append("<h2>%s</h2>" % _inline(s[3:]))
            i += 1
        elif s.startswith("# "):
            out.append("<h1>%s</h1>" % _inline(s[2:]))
            i += 1
        elif s == "---":
            out.append("<hr>")
            i += 1
        elif s.startswith("|"):
            rows = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(lines[i])
                i += 1
            head, body = rows[0], []
            for r in rows[1:]:
                if re.match(r"^\|[\s:\-|]+\|$", r.strip()):
                    continue
                body.append(r)
            out.append("<table><thead><tr>" + "".join(
                "<th>%s</th>" % _inline(c) for c in _cells(head)) + "</tr></thead><tbody>")
            for r in body:
                out.append("<tr>" + "".join("<td>%s</td>" % _inline(c) for c in _cells(r)) + "</tr>")
            out.append("</tbody></table>")
        elif s.startswith(">"):
            buf = []
            while i < n and lines[i].strip().startswith(">"):
                buf.append(_inline(lines[i].strip().lstrip(">").strip()))
                i += 1
            out.append("<blockquote>%s</blockquote>" % "<br>".join(buf))
        elif re.match(r"^- ", s):
            items = []
            while i < n and lines[i].strip().startswith("- "):
                items.append("<li>%s</li>" % _inline(lines[i].strip()[2:]))
                i += 1
            out.append("<ul>%s</ul>" % "".join(items))
        elif re.match(r"^\d+\. ", s):
            items = []
            while i < n and re.match(r"^\d+\. ", lines[i].strip()):
                items.append("<li>%s</li>" % _inline(re.sub(r"^\d+\.\s*", "", lines[i].strip())))
                i += 1
            out.append("<ol>%s</ol>" % "".join(items))
        else:
            buf = []
            while i < n and lines[i].strip() and not re.match(r"^([#>|\-]|\d+\. )", lines[i].strip()):
                buf.append(_inline(lines[i].strip()))
                i += 1
            out.append("<p>%s</p>" % " ".join(buf))
    html = ("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
            "<title>%s</title><style>%s</style></head><body><div class=\"page\">%s</div></body></html>"
            % (title, HTML_CSS, "\n".join(out)))
    return html


def main():
    import argparse
    ap = argparse.ArgumentParser(description="代码审计报告生成器（规范5.4 十一要素）")
    ap.add_argument("--judgment", required=True, help="judge.py 的 judgment.json")
    ap.add_argument("--findings", help="audit_engine.py 的 findings.json（初筛证据）")
    ap.add_argument("--scan", help="scan_stack.py 的 stack.json（SBOM 证据）")
    ap.add_argument("--vulns", help="lookup_vulns.py 的 vulns.json（SCA 证据）")
    ap.add_argument("--project", default="", help="项目名称")
    ap.add_argument("--auditor", default="", help="审计人员")
    ap.add_argument("--scope", default="", help="审计范围说明")
    ap.add_argument("--out", required=True, help="输出 Markdown 报告路径")
    ap.add_argument("--html", help="可选：同时输出 HTML 版报告（正式交付格式）")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    jd = load(args.judgment)
    fd = load(args.findings)
    sd = load(args.scan)
    vd = load(args.vulns)

    conclusion = jd["conclusion"]
    tm = jd["trend_metrics"]
    matrix = jd["matrix"]
    meta = jd["meta"]
    vc = jd["verdict_counts"]

    lines = []
    add = lines.append
    add("# 代码安全审计报告")
    add("")
    add("- 项目：%s" % (args.project or meta.get("project", "（未填写）")))
    add("- 生成时间：%s" % utcnow())
    add("- 规则库版本：%s" % meta.get("rules_version", "—"))
    if meta.get("audit_mode") == "incremental":
        add("- 审计模式：**增量复核（非全量复验）**")
        add("- 基线 commit：%s ｜ 目标 commit：%s" % (
            meta.get("baseline_commit") or "—", meta.get("target_commit") or "—"))
        add("- 范围：局部重扫与历史继承合并；局部未命中不覆盖基线其他范围")
    add("")

    # 结论先给（先结论后细节）
    add("## 审计结论")
    add("")
    add("**规范符合性结论：%s**" % conclusion["verdict"])
    add("")
    add("> %s" % conclusion["reason"])
    add("")
    add("合规度 %.1f%% / 风险指数 %d 为**实现层趋势度量，非规范评分**，不决定结论与门禁。"
        % (tm["compliance_pct"], tm["risk_index"]))
    add("")
    add("| 判定 | 数量 |")
    add("|---|---|")
    for k in ("符合", "不符合", "不适用", "待人工确认", "未执行"):
        add("| %s | %d |" % (k, vc.get(k, 0)))
    add("")

    # 1 目的与范围
    add("## 一、审计目的与范围")
    add("")
    add("目的：依据《代码编写与安全审计规范》验证代码是否满足不同级别的安全编写要求，形成可溯源的符合性判定。")
    add("")
    add("范围：%s" % (args.scope or ("项目代码库；规则集 %s 条" % len(matrix))))
    add("")

    # 2 准则与依据
    add("## 二、审计准则与依据")
    add("")
    add("- 核心准则：《代码编写与安全审计规范.docx》（V1.0）—— 规则与判定的唯一来源（逐条对应见第五节依据列）。")
    all_refs = []
    for m in matrix:
        all_refs.extend(m.get("source_ref", []))
    grouped = classify(all_refs)
    add("")
    add("| 依据文件 | 类别 | 性质 | 涉及条款数 |")
    add("|---|---|---|---|")
    for name in sorted(grouped, key=lambda n: (-grouped[n]["count"], n)):
        g = grouped[name]
        add("| %s | %s | %s | %d |" % (name, g["kind"][0], g["kind"][1], g["count"]))
    add("")

    # 3 方法与工具
    add("## 三、审计方法与工具")
    add("")
    add("- 工具审计（SAST）：本 skill 的 `audit_engine.py` 正则/配置初筛 —— **仅为初筛，不构成结论（规范3.2）**。")
    add("- SCA：OSV 漏洞查询（`lookup_vulns.py`）+ 技术栈清单（`scan_stack.py`）。")
    add("- 人工审计：SEMI/MANUAL 规则由人工采集证据并判定；所有工具命中须人工复核。")
    add("")

    # 4 代码分级
    add("## 四、代码分级说明")
    add("")
    by_level = {}
    for m in matrix:
        by_level[m["level"]] = by_level.get(m["level"], 0) + 1
    add("- 核心代码/一般代码由审计组在准备阶段划分（见范围书）；本规则库按 L1/L2/L3 适用：%s。"
        % ", ".join("%s %d 条" % (k, v) for k, v in sorted(by_level.items())))
    add("- 适用上下文：%s" % json.dumps(meta.get("context", {}), ensure_ascii=False))
    add("")

    # 5 逐条判定矩阵
    add("## 五、逐条符合性判定矩阵")
    add("")
    add("| 规则 | 条款 | 要求 | 判定 | 适用级别 | 缺陷级(基础→最终) | 依据 |")
    add("|---|---|---|---|---|---|---|")
    for m in matrix:
        sev = "%s → %s" % (m.get("severity_base") or "-", m.get("severity_final") or "-")
        add("| %s | %s | %s | %s | %s | %s | %s |" % (
            m["rule_id"], m["clause"], m["title"], m["verdict"],
            m["level"], sev, "; ".join(m.get("source_ref", []))))
    add("")

    # 6 发现的问题与分级
    add("## 六、发现的问题与分级")
    add("")
    bad = [m for m in matrix if m["verdict"] == "不符合"]
    if not bad:
        add("无已确认的不符合项（待人工确认项见第五节）。")
    else:
        add("| 规则 | 问题 | 缺陷级 | 是否红线 | 判定理由 |")
        add("|---|---|---|---|---|")
        for m in bad:
            add("| %s | %s | %s | %s | %s |" % (
                m["rule_id"], m["title"], m.get("severity_final") or "-",
                "是" if not m["waivable"] else "否", m.get("reason", "")))
    add("")

    # 7 整改建议
    add("## 七、整改建议")
    add("")
    if bad:
        for m in bad:
            add("- **%s（%s）**：按规范 5.2，%s 缺陷%s。"
                % (m["clause"], m["title"], m.get("severity_final") or "未分级",
                   "须上线前修复" if (m.get("severity_final") == "high" or not m["waivable"])
                   else "须在约定时限内修复并复测"))
    else:
        add("- 暂无已确认不符合项；待人工确认项复核后再出整改建议。")
    add("")

    # 8 残余风险
    add("## 八、残余风险说明")
    add("")
    add("- 红线不符合项（不可豁免，规范 6.2）：%s" % (", ".join(conclusion["redline_failures"]) or "无"))
    add("- 已获书面豁免项：%s" % (", ".join(conclusion.get("waived", [])) or "无"))
    if conclusion.get("invalid_waivers"):
        add("- 豁免无效项（属规范 6.2 不可豁免类别，须否决豁免申请）：%s" % ", ".join(conclusion["invalid_waivers"]))
    add("- 未修复/未确认项须由责任人书面签署残余风险接受说明并签字确认（规范 5.1、5.3）。")
    add("")

    # 9 不适用条款
    add("## 九、不适用条款及理由")
    add("")
    na = [m for m in matrix if m["verdict"] == "不适用"]
    if na:
        for m in na:
            add("- %s %s：%s" % (m["clause"], m["title"], m.get("reason", "未写理由")))
    else:
        add("无不适用条款。")
    add("")

    # 证据要求（规范 5.3）
    add("## 附：审计证据清单（规范 5.3）")
    add("")
    for i, e in enumerate([
        "代码版本与提交记录、审计范围与代码分级表",
        "SAST/SCA/DAST 工具报告及配置、扫描时间与覆盖率",
        "人工审计工作底稿、逐条符合性判定表",
        "不符合项整改记录与复测报告",
        "外包软件源码交付记录、恶检报告、后门与隐蔽信道审查记录",
        "安全测试报告（三级含密码应用安全性测试）、测试验收报告",
        "残余缺陷风险接受说明与责任人签字",
    ], 1):
        add("%d. %s" % (i, e))
    add("")
    add("本报告已附：判定矩阵（第五节）、工具初筛证据（见 findings.json）、SCA 清单（见 scan/vulns JSON）。"
        "其余证据由审计组按实际情况补齐。")
    add("")

    # 11 人员与时间
    add("## 十、审计人员与时间")
    add("")
    add("- 审计人员：%s" % (args.auditor or "（未填写）"))
    add("- 报告生成时间：%s" % utcnow())
    add("")
    add("---")
    add("")
    add("> 本报告的工具初筛部分不构成审计结论；规范符合性结论基于人工复核后的逐条判定。"
        "合规度/风险指数为实现层趋势度量，非规范评分。")

    md_text = "\n".join(lines)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(md_text)
    if args.html:
        title = "代码安全审计报告 - %s" % (args.project or "项目")
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(md_to_html(md_text, title))
    if not args.quiet:
        print("报告已生成：%s" % args.out)
        print("结论：%s ｜ 十一要素：%d 项" % (conclusion["verdict"], len(ELEMENTS)))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
