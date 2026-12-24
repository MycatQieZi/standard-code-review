#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""全流程串联：项目背景调研 → 依赖漏洞 → 规则初筛 → 符合性判定 → 审计报告
              → 攻击面初勘 → 攻击者视角推演 → 最终合并报告。

一次跑完，产出 out/final_report.md 与 final_report.html，并在 pipeline.json 落盘每一步的状态
（done / failed / skipped / not_executed），未执行的步骤不得写成"通过"。

边界：只读；不修改被审项目；工具初筛不构成结论；攻击视角不改变合规判定。
零依赖，Python 3.8+。
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
try:
    from report import classify, md_to_html
except Exception:  # pragma: no cover
    classify = None
    md_to_html = None

STATUS_LABEL = {"covered": "已覆盖", "partial": "部分覆盖（仅规则/人工）",
                "gap": "缺口（无条款/无检测器）", "not_run": "未执行"}

STEPS = [
    ("envcheck", "环境预检", "检查 Python/mvn/git/OSV/网关配置等前置条件"),
    ("background", "项目背景初调", "全技术栈扫描（语言/框架/组件/中间件与版本）"),
    ("vulns", "依赖漏洞查询", "OSV 公开漏洞查询（SCA）"),
    ("screen", "规则初筛", "AUTO 检测（规范 41 条编写要求）"),
    ("judge", "符合性判定", "三态判定 + 红线否决 + 趋势度量"),
    ("report", "审计报告", "规范 5.4 十一要素 + 5.3 证据清单"),
    ("surface", "攻击面初勘", "入口点 / 鉴权放行配置 / 危险汇聚点"),
    ("auth", "鉴权覆盖分析", "鉴权机制×接口覆盖：匿名入口与透传/代理接口（补规则盲区）"),
    ("endpointdisp", "匿名接口处置对账", "匿名接口 × 人工处置意见对账；未处置项计数，不得默认视为可接受"),
    ("sanitization", "脱敏副本识别", "敏感配置项是否为占位符；疑似脱敏副本时声明配置类结论须对真实仓库复核"),
    ("outbound", "外部连接清单", "数据库/中台/缓存/FTP/MQ 等连接目标与出站客户端：信任边界与传输加密盘点"),
    ("secrets", "密钥凭据清单", "密钥/口令/私钥的键名、位置、形态、长度（不含值），供 2.6.2/2.7.1 人工判定取材"),
    ("exposure", "暴露面与开关扫描", "测试挡板开关 / 调试端点 / CORS / 明文 http / 弱默认口令"),
    ("mechanism", "机制体检", "验签/认证/会话/加密机制：有没有、会不会失效（密钥来源/降级/fail-open/频控/锁定/TTL/ECB）"),
    ("identity", "身份参数溯源", "请求身份字段是否被 token/会话重绑或比对（越权候选）"),
    ("sink", "sink 扩展扫描", "SQL/命令/模板表达式/反序列化/XXE/文件路径/SSRF/日志拼接 的 source→sink 候选"),
    ("bugscan", "D13 代码级缺陷检测", "异常吞噬 / 链式空指针 / 资源未关闭 / static SimpleDateFormat / 事务自调用"),
    ("bizlogic", "D07 业务逻辑检查清单", "资金/交易/状态变更/退款/批量/回调/日切/超时 的结构化人工必检项"),
    ("leakscan", "D12 敏感信息泄露检测", "响应对象敏感字段 / 异常堆栈回显 / 全局异常处理器 / 日志打印敏感信息"),
    ("redteam", "攻击者视角推演", "攻击链 + 代码级 Bug，证据逐条回查"),
    ("deps", "传递依赖解析", "mvn dependency:tree 证据（缺失时显式 not_executed）"),
    ("history", "历史提交密钥扫描", "git 历史中已删除/遗留的凭据（脱敏）"),
    ("gateway", "网关/WAF 证据", "网关与 WAF 配置线索；无证据时声明可达性不可判"),
    ("license", "D14 许可证与恶意包检查", "组件许可证合规性 + 已知恶意包匹配（依赖传递依赖解析）"),
    ("coverage", "检测覆盖账本", "缺陷类 × 检测手段 × 命中 → 覆盖与缺口声明"),
    ("final", "最终报告", "全流程合并报告（md + html）"),
    ("summary", "简易版问题汇总", "只列需修复/处理的问题：风险级别高→低 × 问题类型（md + html + json）"),
]


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def jload(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


def run_step(script, args, timeout=900):
    cmd = [sys.executable, os.path.join(HERE, script)] + args
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        dur = round(time.time() - t0, 1)
        tail = (p.stdout or "").strip()[-400:] or (p.stderr or "").strip()[-400:]
        return (p.returncode == 0), dur, tail
    except Exception as exc:
        return False, round(time.time() - t0, 1), "%s" % exc


# --------------------------------------------------------------------------- #
# 最终报告
# --------------------------------------------------------------------------- #
def step_table(steps):
    rows = ["| 步骤 | 内容 | 状态 | 产物 |", "|---|---|---|---|"]
    label = {"done": "已执行", "partial": "部分完成（含待复核项）", "failed": "执行失败", "skipped": "未执行（前置缺失）",
             "not_executed": "未执行", "inherited": "基线继承（本轮未重跑）"}
    for s in steps:
        rows.append("| %s | %s | %s%s | %s |" % (
            s["title"], s["desc"], label.get(s["status"], s["status"]),
            ("：" + s["reason"]) if s.get("reason") else "",
            "、".join("`%s`" % os.path.basename(a) for a in s.get("artifacts", [])) or "—"))
    return rows


def sec_background(out):
    lines = ["## 一、项目背景（背景初调）", ""]
    st = jload(os.path.join(out, "stack.json"))
    vl = jload(os.path.join(out, "vulns.json"))
    if not st:
        lines += ["背景扫描未产出结果（stack.json 缺失），本节无法给出结论。", ""]
        return lines
    sm = st.get("summary", {})
    comps = st.get("findings", []) or []
    lines += [
        "- 扫描文件 %s 个 ｜ 模块 %s 个 ｜ 生态 %s 类 ｜ 组件清单 %s 条（精确版本 %s，范围/未定版本 %s）"
        % (sm.get("files_scanned", "—"), sm.get("modules", "—"), sm.get("ecosystems", "—"),
           sm.get("total_findings", len(comps)), sm.get("pinned_count", "—"), sm.get("unpinned_count", "—")),
        "- 版本冲突：%s 处" % sm.get("version_conflicts", 0), ""]
    # 类别分布
    by_cat = {}
    for c in comps:
        by_cat[c.get("category", "other")] = by_cat.get(c.get("category", "other"), 0) + 1
    lines += ["| 类别 | 数量 |", "|---|---|"]
    for k in sorted(by_cat, key=lambda x: -by_cat[x]):
        lines.append("| %s | %d |" % (k, by_cat[k]))
    lines.append("")
    # 技术栈要点
    rt = [c for c in comps if c.get("category") == "runtime"]
    if rt:
        lines.append("- 运行时：%s" % "、".join("%s %s" % (c.get("name"), c.get("version") or "") for c in rt))
    fw = [c for c in comps if c.get("category") == "framework"]
    if fw:
        pinned = {}
        for c in fw:
            nm = c.get("name")
            if not nm:
                continue
            if nm not in pinned or (not pinned[nm] and c.get("version")):
                pinned[nm] = c.get("version") or ""
        ordered = sorted(pinned.items(), key=lambda kv: (kv[1] == "", kv[0]))
        names = [("%s %s" % (k, v)).strip() for k, v in ordered[:12]]
        lines.append("- 框架/中间件选型（前 %d 项）：%s%s" % (
            len(names), "、".join(names), "（另 %d 项见 stack.json）" % max(0, len(ordered) - len(names))))
    lines.append("")
    # 漏洞
    if vl and vl.get("summary"):
        vs = vl["summary"]
        lines += ["### 依赖漏洞（OSV/SCA）", "",
                  "- 查询组件 %s 个 ｜ 命中漏洞组件 %s 个 ｜ 漏洞 %s 条 ｜ 查询失败 %s ｜ 未解析版本跳过 %s"
                  % (vs.get("components_queried", "—"), vs.get("components_with_vulns", "—"),
                     vs.get("total_vulns", "—"), vs.get("query_failures", "—"), vs.get("skipped_no_purl", "—")),
                  "- 严重度分布：%s" % json.dumps(vs.get("severity_counts", {}), ensure_ascii=False), ""]
        rows = []
        for c in vl.get("components", []):
            for v in c.get("vulns", []) or []:
                rows.append("| %s | %s | %s | %s | %s | %s |" % (
                    c.get("name"), c.get("version"), ", ".join(v.get("cve") or []) or v.get("id", ""),
                    v.get("severity", "—"), ", ".join(v.get("fixed_versions") or []) or "—",
                    (v.get("summary") or "")[:60]))
        if rows:
            lines += ["| 组件 | 版本 | CVE | 严重度 | 修复版本 | 摘要 |", "|---|---|---|---|---|---|"] + rows + [""]
        else:
            lines.append("未发现带精确版本的组件存在公开漏洞（不等于无风险，传递依赖未解析）。")
            lines.append("")
    else:
        lines += ["依赖漏洞查询未产出结果（vulns.json 缺失或查询失败），2.10.1 判定为未执行/待人工确认，不得记为通过。", ""]

    # 供应链与源码外证据（P2）
    dt = jload(os.path.join(out, "deps_tree.json"))
    hs = jload(os.path.join(out, "history_secrets.json"))
    gw = jload(os.path.join(out, "gateway.json"))
    if dt or hs or gw:
        lines += ["### 供应链与源码外证据（补充）", ""]
        if dt:
            dst = dt.get("stats", {})
            if dt.get("status") == "done":
                lines.append("- 传递依赖：已解析 %s 个（直接 %s / 传递 %s），来源 %s" % (
                    dst.get("components", 0), dst.get("direct", 0), dst.get("transitive", 0),
                    dt.get("meta", {}).get("note", "")))
            else:
                lines.append("- 传递依赖：**未解析**（%s）；stack.json 中未解析版本 %s 个，2.10.1 的传递依赖部分须人工补证" % (
                    dt.get("reason") or "无依赖树", dst.get("unresolved_from_stack", 0)))
        if hs:
            hst = hs.get("stats", {})
            if hs.get("status") == "done":
                lines.append("- 历史提交密钥：扫描提交 %s 个，命中 %s 处（已脱敏，详见 `history_secrets.md`）" % (
                    hst.get("commits_scanned", 0), hst.get("hits", 0)))
            else:
                lines.append("- 历史提交密钥：**未扫描**（%s）" % (hs.get("reason") or "无 git 历史"))
        if gw:
            gst = gw.get("stats", {})
            if gst.get("evidences"):
                lines.append("- 网关/WAF 证据：%s 条（网关鉴权 %s / 限流 %s / 路由 %s），详见 `gateway.md`" % (
                    gst.get("evidences", 0), "有" if gst.get("gateway_auth") else "未见",
                    "有" if gst.get("rate_limit") else "未见", gst.get("route_entries", 0)))
            else:
                lines.append("- 网关/WAF 证据：未发现配置证据 —— 匿名入口是否对外可达**不可判**，需部署侧提供网关路由与鉴权配置")
        lines.append("")
    return lines


def sec_audit(out):
    lines = ["## 二、合规审计（规范符合性）", ""]
    jd = jload(os.path.join(out, "judgment.json"))
    if not jd:
        lines += ["判定未产出（judgment.json 缺失），无法给出规范符合性结论。", ""]
        return lines
    c = jd["conclusion"]
    tm = jd["trend_metrics"]
    vc = jd["verdict_counts"]
    matrix = jd["matrix"]
    lines += ["### 2.1 规范符合性结论", "", "**%s**" % c["verdict"], "", "> %s" % c["reason"], "",
              "| 判定 | 数量 |", "|---|---|"]
    for k in ("符合", "不符合", "不适用", "待人工确认", "未执行"):
        lines.append("| %s | %d |" % (k, vc.get(k, 0)))
    lines += ["", "合规度 %.1f%% / 风险指数 %d 为**实现层趋势度量，非规范评分**，不决定结论与门禁。"
              % (tm["compliance_pct"], tm["risk_index"]), ""]

    # 依据归并
    if classify:
        refs = []
        for m in matrix:
            refs.extend(m.get("source_ref", []))
        g = classify(refs)
        lines += ["### 2.2 审计准则与依据文件", "",
                  "- 核心准则：《代码编写与安全审计规范.docx》（V1.0）—— 规则与判定的唯一来源。", "",
                  "| 依据文件 | 类别 | 性质 | 涉及条款数 |", "|---|---|---|---|"]
        for name in sorted(g, key=lambda n: (-g[n]["count"], n)):
            lines.append("| %s | %s | %s | %d |" % (name, g[name]["kind"][0], g[name]["kind"][1], g[name]["count"]))
        lines.append("")

    # 逐条矩阵
    lines += ["### 2.3 逐条符合性判定矩阵", "",
              "| 规则 | 条款 | 要求 | 判定 | 级别 | 缺陷级(基础→最终) | 依据 |",
              "|---|---|---|---|---|---|---|"]
    for m in matrix:
        sev = "%s → %s" % (m.get("severity_base") or "-", m.get("severity_final") or "-")
        lines.append("| %s | %s | %s | %s | %s | %s | %s |" % (
            m["rule_id"], m["clause"], m["title"], m["verdict"], m["level"], sev,
            "; ".join(m.get("source_ref", []))))
    lines.append("")

    bad = [m for m in matrix if m["verdict"] == "不符合"]
    lines += ["### 2.4 不符合项、分级与理由", ""]
    if bad:
        lines += ["| 规则 | 条款 | 问题 | 缺陷级 | 红线(不可豁免) | 判定理由 |", "|---|---|---|---|---|---|"]
        for m in bad:
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                m["rule_id"], m["clause"], m["title"], m.get("severity_final") or "-",
                "是" if not m["waivable"] else "否", m.get("reason", "")))
        lines.append("")
    else:
        lines += ["无已确认不符合项。", ""]

    na = [m for m in matrix if m["verdict"] == "不适用"]
    lines += ["### 2.5 不适用条款及理由", ""]
    if na:
        for m in na:
            lines.append("- %s %s：%s" % (m["clause"], m["title"], m.get("reason", "未写理由")))
    else:
        lines.append("无不适用条款。")
    lines.append("")

    pend = [m for m in matrix if m["verdict"] in ("待人工确认", "未执行")]
    lines += ["### 2.6 待人工确认 / 未执行", "",
              "共 %d 项未形成结论（待人工确认 %d、未执行 %d）。未形成结论的条款**不参与「通过」判定**，须按核对清单补做："
              % (len(pend), vc.get("待人工确认", 0), vc.get("未执行", 0)), "",
              "| 规则 | 条款 | 要求 | 当前 | 自动化 |", "|---|---|---|---|---|"]
    for m in pend:
        lines.append("| %s | %s | %s | %s | %s |" % (
            m["rule_id"], m["clause"], m["title"], m["verdict"], m.get("automation", "-")))
    lines.append("")
    return lines


def rt_current(item):
    return item.get("_status") == "采信" and item.get("freshness") == "current"


def rt_lifecycle_status(out, item, bug=False):
    """历史项遵循台账；当前新证据只有来源 hash 失配时才可越过旧关闭状态。"""
    doc = jload(os.path.join(out, "issues.json")) or {}
    kind = "代码级 Bug" if bug else ("攻击链" if item.get("confidence") == "已证实" else "待验证攻击链")
    source_key = item.get("id", "")
    status = ""
    for issue in doc.get("issues", []) or []:
        identity = issue.get("identity") or {}
        if issue.get("kind") == kind and identity.get("source_key") == source_key:
            status = issue.get("status", "")
            break
    if not status:
        return ""
    if not rt_current(item):
        return status  # stale/inherited 不会因产物元数据漂移而改变生命周期。
    expected = (doc.get("source_artifact_sha256") or {}).get("redteam.json", "")
    redteam_path = os.path.join(out, "redteam.json")
    if not expected or not os.path.isfile(redteam_path):
        return ""
    from audit_snapshot import file_sha256
    return status if file_sha256(redteam_path) == expected else ""


def rt_closed(out, item, bug=False):
    return rt_lifecycle_status(out, item, bug=bug) in ("fixed", "obsolete")


def rt_display_status(out, item, bug=False):
    status = rt_lifecycle_status(out, item, bug=bug)
    if status in ("new", "open"):
        return item.get("freshness", "unbound")
    return status or item.get("freshness", "unbound")


def sec_redteam(out):
    lines = ["## 三、攻击者视角（红队推演）", ""]
    rt = jload(os.path.join(out, "redteam.json"))
    sf = jload(os.path.join(out, "surface.json"))
    if sf:
        st = sf.get("stats", {})
        lines += ["### 3.1 攻击面初勘", "",
                  "- 对外入口点 %s 个 ｜ 鉴权/放行配置命中 %s 处" % (st.get("endpoints", "—"), st.get("auth_config", "—")),
                  "- 危险汇聚点：%s" % "；".join("%s %s" % (k, v) for k, v in (st.get("sinks") or {}).items()), ""]
    au = jload(os.path.join(out, "auth_coverage.json"))
    if au:
        ast = au.get("stats", {})
        anon_fwd = [e for e in au.get("endpoints", []) if e.get("auth", "").startswith("无鉴权") and e.get("forward")]
        lines += ["### 3.2 鉴权覆盖分析（补规则盲区）", "",
                  "- 接口 %s 个 ｜ 未被鉴权机制覆盖 %s 个 ｜ 透传/代理型接口 %s 个 ｜ **匿名且透传 %s 个**" % (
                      ast.get("endpoints", "—"), ast.get("anonymous", "—"), ast.get("forward", "—"),
                      ast.get("anonymous_forward", "—")),
                  "- 识别到的鉴权机制：%s" % ("、".join("@" + a for a in au.get("mechanisms", {}).get("enforced_annotations", [])) or "未识别（需人工核对）"),
                  ""]
        if anon_fwd:
            lines += ["| 方法 | 路径 | 位置 | 转发调用 |", "|---|---|---|---|"]
            for e in anon_fwd:
                lines.append("| %s | `%s` | `%s:%d` | %s |" % (
                    e.get("method", ""), e.get("path", ""), e.get("file", ""), e.get("line", 0),
                    ", ".join(e.get("forward_tokens") or [])))
            lines += ["", "> 匿名接口清单（%s 个）见 `auth_coverage.md`；其中登录/验证码/同步等按设计可能本就匿名，"
                      "须逐个人工确认后取舍。" % ast.get("anonymous", "—"), ""]
    idf = jload(os.path.join(out, "identity.json"))
    if idf:
        ist = idf.get("stats", {})
        lines += ["### 3.3 身份参数溯源（越权候选，L2）", "",
                  "- 方法 %s 个涉及请求身份字段 ｜ **未绑定候选 %s** ｜ 有上下文但字段仍被用 %s ｜ 已与上下文比对 %s" % (
                      ist.get("methods_with_request_identity", 0), ist.get("unbound", 0),
                      ist.get("context_available", 0), ist.get("bound", 0)), ""]
        unb = [x for x in idf.get("findings", []) if x.get("status") == "unbound"]
        if unb:
            lines += ["| 方法 | 字段 | 来源 | 位置 | 代码 |", "|---|---|---|---|---|"]
            for x in unb[:10]:
                lines.append("| %s | %s | %s | `%s:%d` | `%s` |" % (
                    x["method"], x["field"], x["source"], x["file"], x["line"],
                    x["snippet"].replace("|", "/")[:80]))
            if len(unb) > 10:
                lines.append("")
                lines.append("（仅列前 10 条，完整 %d 条见 `identity.md`）" % len(unb))
            lines.append("")
        lines += ["> 未绑定仅表示「未见 token/会话身份绑定或比对」，须人工确认（本人操作带 custNo 属正常业务）。", ""]
    sk = jload(os.path.join(out, "sinks.json"))
    if sk:
        sst = sk.get("stats", {})
        lines += ["### 3.4 sink 扩展候选（source→sink，L2）", "",
                  "- 候选 %s 条（参数直达 %s）：%s" % (
                      sst.get("total", 0), sst.get("param_reachable", 0),
                      "；".join("%s %d" % (k, v) for k, v in (sst.get("by_category") or {}).items()) or "无"), ""]
        reach = [f for f in sk.get("findings", []) if f.get("confidence") == "参数直达"][:12]
        if reach:
            lines += ["| 类别 | 位置 | 来源 | 代码 |", "|---|---|---|---|"]
            for f in reach:
                lines.append("| %s | `%s:%d` | %s | `%s` |" % (
                    f["category"], f["file"], f["line"], f["source"], f["snippet"].replace("|", "/")[:80]))
            lines.append("")
        lines += ["> 参数直达仅表示同方法参数出现在 sink 语句，不等于可利用；完整列表见 `sinks.md`。", ""]

    if not rt:
        lines += ["攻击者视角推演未执行（缺少 attack_paths.json 或 redteam 运行失败）；**不得据此认定「无攻击链」**，"
                  "须补写攻击链后重跑 `redteam.py`。", ""]
        return lines

    all_paths = rt.get("paths", [])
    all_bugs = rt.get("bugs", [])
    paths = [p for p in all_paths if rt_current(p) and not rt_closed(out, p)]
    bugs = [b for b in all_bugs if rt_current(b) and not rt_closed(out, b, bug=True)]
    review_paths = [p for p in all_paths if not rt_current(p) and not rt_closed(out, p)]
    review_bugs = [b for b in all_bugs if not rt_current(b) and not rt_closed(out, b, bug=True)]
    rp = rt.get("rejected_paths", [])
    rb = rt.get("rejected_bugs", [])
    lines += ["### 3.5 攻击链（按修复优先序）", "",
              "- 本轮采信 %d 条（静态已证实 %d / 待验证 %d）；待复核 %d 条；未采信 %d 条。" % (
                  len(paths), sum(1 for p in paths if p.get("confidence") == "已证实"),
                  sum(1 for p in paths if p.get("confidence") == "待验证"), len(review_paths), len(rp)), ""]
    if paths:
        lines += ["| 优先级 | ID | 攻击链 | 影响 | 难度 | 置信度 | 对应条款 | 修复要点 |",
                  "|---|---|---|---|---|---|---|---|"]
        for i, p in enumerate(paths, 1):
            lines.append("| P%d | %s | %s | %s | %s | %s | %s | %s |" % (
                i, p.get("id", ""), p.get("title", ""), p.get("impact_level", "-"), p.get("difficulty", "-"),
                p.get("confidence", ""), ", ".join(p.get("rule_refs") or []) or "-",
                ((p.get("fix") or "")[:110] + ("…" if len(p.get("fix") or "") > 110 else ""))))
        lines += ["", "> 每条链的完整步骤与代码证据见 `redteam.md` 附件（本报告只列摘要）。", ""]
    else:
        lines += ["无采信的攻击链。", ""]

    lines += ["### 3.6 代码级 Bug 清单（实现缺陷，不直接产生三态判定）", ""]
    if bugs:
        lines += ["| ID | 类型 | 位置 | 问题 | 修复建议 | 置信度 |", "|---|---|---|---|---|---|"]
        for b in bugs:
            lines.append("| %s | %s | `%s:%s` | %s | %s | %s |" % (
                b.get("id", ""), b.get("type", ""), b.get("file", ""), b.get("line", ""),
                b.get("title", ""), b.get("fix", ""), b.get("confidence", "")))
        lines.append("")
    else:
        lines += ["无采信的代码级 Bug。", ""]

    if review_paths or review_bugs:
        lines += ["### 3.7 历史继承 / 证据过期 / 冲突待复核项", ""]
        for p in review_paths:
            lines.append("- 攻击链 %s %s（%s）：%s" % (
                p.get("id", ""), p.get("title", ""), rt_display_status(out, p),
                "；".join(p.get("_review_reasons") or [])))
        for b in review_bugs:
            lines.append("- Bug %s %s（%s）：%s" % (
                b.get("id", ""), b.get("title", ""), rt_display_status(out, b, bug=True),
                "；".join(b.get("_review_reasons") or [])))
        lines += ["", "> 待复核项不属于本轮已证实结论；证据变化本身也不等于已修复。", ""]

    if rp or rb:
        lines += ["### 3.8 未采信项（证据不足/条款不存在）", ""]
        for x in rp:
            lines.append("- 攻击链 %s %s：%s" % (x.get("id", ""), x.get("title", ""), "；".join(x.get("_rejected_reasons", []))))
        for x in rb:
            lines.append("- Bug %s %s：%s" % (x.get("id", ""), x.get("title", ""), "；".join(x.get("_rejected_reasons", []))))
        lines.append("")
    return lines


def sec_coverage(out):
    lines = ["## 四、检测能力覆盖与缺口声明", ""]
    cv = jload(os.path.join(out, "coverage.json"))
    if not cv:
        lines += ["覆盖账本未产出（coverage.json 缺失），**无法声明本次检测覆盖面**；"
                  "规则未命中不得解读为不存在。", ""]
        return lines
    st = cv["stats"]
    lines += ["- 缺陷类 %d 类：**已覆盖 %d ｜ 部分覆盖 %d ｜ 缺口 %d ｜ 未执行 %d**（定义见 taxonomy，"
              "对齐 OWASP Top 10 2025 / ASVS 5.0 / 规范条款）"
              % (st["total"], st["covered"], st["partial"], st["gap"], st["not_run"]), ""]
    lines += ["### 4.1 缺陷类覆盖矩阵", "",
              "| 编号 | 缺陷类 | 层级 | 检测器 | 检测器命中 | 规则命中 | 判定不符合 | 状态 |",
              "|---|---|---|---|---|---|---|---|"]
    for c in cv["classes"]:
        lines.append("| %s | %s | %s | %s | %d | %d | %d | %s |" % (
            c["id"], c["name"], c.get("layer") or "—", "、".join(c["detectors"]) or "—",
            c["detector_hits"], c["rule_detected"], c["nonconform"],
            STATUS_LABEL.get(c["status"], c["status"])))
    lines += ["", "### 4.2 结构化检测器执行情况", "",
              "| 检测器 | 说明 | 本次状态 | 命中 | 明细 |", "|---|---|---|---|---|"]
    for d in cv["detectors"]:
        lines.append("| %s | %s | %s | %d | %s |" % (
            d["name"], d["desc"], "已执行" if d["ok"] else "无产物", d["hits"], d["detail"]))
    lines += ["", "### 4.3 覆盖缺口声明", "",
              "以下缺陷类**不能仅凭「规则未命中」认定不存在**，须结合人工审查或红队推演：", ""]
    if cv.get("gaps"):
        lines += ["| 编号 | 缺陷类 | 状态 | 说明 | 补位要求 |", "|---|---|---|---|---|"]
        for g in cv["gaps"]:
            lines.append("| %s | %s | %s | %s | %s |" % (
                g["id"], g["name"], STATUS_LABEL.get(g["status"], g["status"]), g["why"], g["advice"]))
        lines.append("")
    else:
        lines += ["全部缺陷类均有已执行的结构化检测器；已覆盖类的未命中仍须人工复核 SEMI/MANUAL 维度。", ""]
    return lines


def count_sources(root):
    """主源码文件数（跳过测试与构建目录），用于人工复核范围的分母。"""
    n = 0
    for dp, dn, fns in os.walk(root):
        dn[:] = [d for d in dn if d not in (".git", "node_modules", "target", "build", "dist", ".audit", ".idea")
                 and not d.startswith(".")]
        for fn in fns:
            if fn.endswith((".java", ".py", ".js", ".ts", ".go", ".cs", ".kt")) and "/src/test/" not in dp.replace("\\", "/"):
                n += 1
    return n


def sec_review_std(out):
    """人工复核标准化三张表：匿名接口处置、外部连接清单、密钥凭据清单。"""
    lines = ["## 五、人工复核支撑清单", "",
             "以下三张清单是人工判定 2.5.1 / 2.7.1 / 2.6.2 的取材依据；清单本身不构成判定。", ""]
    ep = jload(os.path.join(out, "endpoint_disposition.json"))
    lines += ["### 5.1 匿名接口处置表", ""]
    if ep:
        st = ep["stats"]
        lines += ["匿名接口 **%d** 个（透传型 %d）：已关闭 %d ｜ 未关闭 %d（未处置 %d）。完整逐条表见 `endpoint_disposition.md`。" % (
            st["anonymous"], st["forward"], st["closed"], st["open"], st["undisposed"]), "",
            "| 方法 | 路径 | 处置 | 透传 | 位置 |", "|---|---|---|---|---|"]
        for r in ep["rows"]:
            if r["state"] == "open":
                lines.append("| %s | `%s` | %s | %s | `%s:%s` |" % (
                    r["method"], r["path"], r["disposition_label"], "**是**" if r["forward"] else "—", r["file"], r["line"]))
        lines.append("")
    else:
        lines += ["匿名接口处置对账未执行（缺 auth_coverage.json）；匿名入口须人工逐条核对。", ""]

    ob = jload(os.path.join(out, "outbound.json"))
    lines += ["### 5.2 外部连接清单（信任边界）", ""]
    if ob and ob.get("connections"):
        s = ob["stats"]
        lines += ["连接目标 **%d** 个：%s；主机类别：%s；明文 http 目标 %d；连接串内嵌凭据 %d。" % (
            s["connections"], "、".join("%s %d" % kv for kv in sorted(s["by_type"].items())) or "无",
            "、".join("%s %d" % kv for kv in sorted(s["by_host_class"].items())) or "无",
            s["plaintext"], s["cred_in_conn"]), "",
            "| 类型 | 主机 | 端口 | 主机类别 | TLS | 出现位置 |", "|---|---|---|---|---|---|"]
        for c in ob["connections"][:40]:
            lines.append("| %s | %s | %s | %s | %s | `%s:%d` |" % (
                c["type"], c["host"], c["port"] or "—", c["host_class"], "是" if c["tls"] else "**否**",
                c["occurrences"][0]["file"], c["occurrences"][0]["line"]))
        if len(ob["connections"]) > 40:
            lines.append("| … | 其余 %d 个见 outbound.md | | | | |" % (len(ob["connections"]) - 40))
        lines.append("")
    else:
        lines += ["外部连接清单为空或未执行；信任边界（2.7.1）须结合部署环境人工确认。", ""]

    sk = jload(os.path.join(out, "secrets.json"))
    lines += ["### 5.3 密钥与凭据清单（不含值）", ""]
    if sk and sk.get("items"):
        st = sk["stats"]
        lines += ["共 %d 项：代码内字面量 **%d** ｜ 弱值 %d ｜ 私钥块 %d。逐项表见 `secrets.md`（只含键名/位置/形态/长度）。" % (
            st["total"], st["literal_in_code"], st["weak_literals"], st["private_key_blocks"]), "",
            "| 种类 | 位置 | 名称 | 形态 | 长度 | 弱值 |", "|---|---|---|---|---|---|"]
        hot = [x for x in sk["items"] if x["form"] == "literal" and x["kind"] != "配置项"]
        for x in (hot[:30] or sk["items"][:20]):
            lines.append("| %s | `%s:%d` | `%s` | %s | %s | %s |" % (
                x["kind"], x["file"], x["line"], x["name"], x["form"], x["length"] or "—", "是" if x["weak"] else "—"))
        lines.append("")
    else:
        lines += ["未发现密钥/凭据类配置项或常量（可能由配置中心注入，须核对部署环境）。", ""]
    return lines


def sec_actions(out):
    lines = ["## 六、整改建议与优先序", ""]
    jd = jload(os.path.join(out, "judgment.json"))
    rt = jload(os.path.join(out, "redteam.json"))
    if not jd:
        return lines + ["判定缺失，无法形成整改优先序。", ""]
    matrix = jd["matrix"]
    bad = [m for m in matrix if m["verdict"] == "不符合"]
    red = [m for m in bad if not m["waivable"]]
    other = [m for m in bad if m["waivable"]]
    all_paths = (rt or {}).get("paths", [])
    paths = [p for p in all_paths if rt_current(p) and not rt_closed(out, p)]
    review_paths = [p for p in all_paths if not rt_current(p) and not rt_closed(out, p)]
    bugs = [b for b in (rt or {}).get("bugs", []) if rt_current(b) and not rt_closed(out, b, bug=True)]
    review_bugs = [b for b in (rt or {}).get("bugs", []) if not rt_current(b) and not rt_closed(out, b, bug=True)]

    lines += ["### P0 上线前必须修复（红线不符合 + 高危已证实攻击链）", ""]
    if red:
        for m in red:
            lines.append("- **%s %s**（%s）：%s" % (m["clause"], m["title"], m.get("severity_final") or "未分级",
                                                "不可豁免（规范 6.2）"))
    else:
        lines.append("- 无红线不符合项。")
    for p in paths:
        if p.get("confidence") == "已证实" and p.get("impact_level") == "高":
            lines.append("- **攻击链 %s**（%s）：%s" % (p.get("id", ""), p.get("title", ""), p.get("fix", "")))
    au = jload(os.path.join(out, "auth_coverage.json"))
    if au:
        for e in au.get("endpoints", []):
            if e.get("auth", "").startswith("无鉴权") and e.get("forward"):
                lines.append("- **匿名且透传接口** `%s %s`（`%s:%s`，转发 %s）：补鉴权 + 功能号/参数白名单" % (
                    e.get("method", ""), e.get("path", ""), e.get("file", ""), e.get("line", 0),
                    ", ".join(e.get("forward_tokens") or [])))
    lines.append("")

    lines += ["### P1 限期整改（其他不符合项）", ""]
    if other:
        for m in other:
            lines.append("- **%s %s**（%s）：见 2.4 判定理由与整改要求" % (
                m["clause"], m["title"], m.get("severity_final") or "未分级"))
    else:
        lines.append("- 无。")
    lines.append("")

    lines += ["### P2 待验证项与代码级 Bug", ""]
    pend = [p for p in paths if p.get("confidence") == "待验证"]
    if pend:
        for p in pend:
            lines.append("- 攻击链 %s %s（待验证）：%s" % (p.get("id", ""), p.get("title", ""),
                                                     "；".join(p.get("prerequisites") or []) or "须先验证前置条件"))
    for b in bugs:
        lines.append("- 代码级 Bug %s（%s，%s:%s）：%s" % (
            b.get("id", ""), b.get("type", ""), b.get("file", ""), b.get("line", ""), b.get("fix", "")))
    for p in review_paths:
        lines.append("- 攻击链 %s %s（%s，待复核）：%s" % (
            p.get("id", ""), p.get("title", ""), p.get("freshness", "unbound"),
            "；".join(p.get("_review_reasons") or [])))
    for b in review_bugs:
        lines.append("- 代码级 Bug %s（%s，待复核）：%s" % (
            b.get("id", ""), rt_display_status(out, b, bug=True),
            "；".join(b.get("_review_reasons") or [])))
    if not pend and not bugs and not review_paths and not review_bugs:
        lines.append("- 无。")
    lines.append("")

    n_pend = jd["verdict_counts"].get("待人工确认", 0) + jd["verdict_counts"].get("未执行", 0)
    lines += ["### P3 待人工确认项", "",
              "- 仍有 %d 条规则待人工确认/未执行，须补采证据后重跑 judge；在此之前不得对外宣称通过。" % n_pend, ""]
    return lines


def build_final(out, args, steps, started):
    jd = jload(os.path.join(out, "judgment.json"))
    rt = jload(os.path.join(out, "redteam.json"))
    vl = jload(os.path.join(out, "vulns.json"))
    lines = ["# 代码安全审计最终报告", "",
             "- 项目：%s" % args.project,
             "- 被审目录：%s" % os.path.abspath(args.root),
             "- 报告时间：%s ｜ 开始时间：%s" % (utcnow(), started),
             "- 适用级别：%s ｜ 规则库：%s" % (args.level, (jd or {}).get("meta", {}).get("rules_version", "—")),
              "- 流水线：项目背景初调 → 依赖漏洞查询 → 规则初筛 → 符合性判定 → 审计报告 → 攻击面初勘 → 鉴权覆盖 → 匿名接口处置对账 → 暴露面扫描 → 机制体检 → 身份参数溯源 → sink 扩展 → 代码级缺陷 → 业务逻辑清单 → 敏感信息泄露 → 脱敏副本识别 → 外部连接清单 → 密钥凭据清单 → 攻击者视角推演 → 传递依赖 → 历史密钥 → 网关证据 → 许可证检查 → 覆盖账本 → 最终报告 → 简易版问题汇总",
              ""]
    if getattr(args, "audit_mode", "full") == "incremental":
        changes = getattr(args, "changes_doc", {}) or {}
        plan = getattr(args, "review_plan", {}) or {}
        lines += [
            "- **审计模式：增量复核（非全量复验）**",
            "- 基线 commit：`%s` ｜ 目标 commit：`%s`" % (
                changes.get("base_commit", "—"), changes.get("target_commit", "—")),
            "- 本轮局部重扫 %d 个文件 ｜ 基线继承 %d 个文件 ｜ 未审查项 %d 个" % (
                len(plan.get("scan_files", [])), len(plan.get("inherited_files", [])),
                len(plan.get("not_reviewed", []))),
            "", "> 本报告由历史基线与本轮局部复核合并生成。标记为“基线继承”的检测器本轮未重新执行；"
            "当前快照结论不得表述为重新完成了一次全量审计。详见 delta_report.md / review_plan.json。", "",
        ]
    else:
        lines += ["- 审计模式：全量审计", ""]

    # 0. 摘要
    lines += ["## 执行摘要", ""]
    if jd:
        c = jd["conclusion"]
        vc = jd["verdict_counts"]
        lines += ["- **规范符合性结论：%s** —— %s" % (c["verdict"], c["reason"]),
                  "- 三态分布：符合 %d ｜ 不符合 %d ｜ 不适用 %d ｜ 待人工确认 %d ｜ 未执行 %d"
                  % (vc.get("符合", 0), vc.get("不符合", 0), vc.get("不适用", 0),
                     vc.get("待人工确认", 0), vc.get("未执行", 0))]
    else:
        lines += ["- 规范符合性结论：未能形成（判定步骤未产出）"]
    if rt:
        all_ps = rt.get("paths", [])
        ps = [p for p in all_ps if rt_current(p) and not rt_closed(out, p)]
        bs = [b for b in rt.get("bugs", []) if rt_current(b) and not rt_closed(out, b, bug=True)]
        review_count = (sum(1 for p in all_ps if not rt_current(p) and not rt_closed(out, p)) +
                        sum(1 for b in rt.get("bugs", []) if not rt_current(b) and not rt_closed(out, b, bug=True)))
        lines += ["- 攻击者视角：本轮采信攻击链 %d 条（静态已证实 %d 条），代码级 Bug %d 个；待复核 %d 条；最优先：%s"
                  % (len(ps), sum(1 for p in ps if p.get("confidence") == "已证实"), len(bs), review_count,
                     ("%s %s" % (ps[0].get("id", ""), ps[0].get("title", ""))) if ps else "—")]
    else:
        lines += ["- 攻击者视角：未执行（缺 attack_paths.json），不得据此认定无攻击风险"]
    if vl and vl.get("summary"):
        vs = vl["summary"]
        lines += ["- 依赖漏洞：%s 条（严重度 %s）" % (vs.get("total_vulns", 0),
                                               json.dumps(vs.get("severity_counts", {}), ensure_ascii=False))]
    cv0 = jload(os.path.join(out, "coverage.json"))
    if cv0:
        cs = cv0["stats"]
        lines += ["- 检测覆盖：缺陷类 %d 类中已覆盖 %d、部分覆盖 %d、缺口 %d（缺口类须人工/红队补位，见第四章）"
                  % (cs["total"], cs["covered"], cs["partial"], cs["gap"])]
    else:
        lines += ["- 检测覆盖：覆盖账本未产出，无法声明覆盖面"]
    # 复核范围声明（人工复核深度可度量）：取自 overrides.json 的 _review
    rv = (jd or {}).get("meta", {}).get("review_scope") or {}
    src_total = count_sources(args.root)
    reviewed = rv.get("reviewed_files") or []
    if rv:
        lines += ["- 人工复核范围：已复核 %d / %d 个主源码文件（%.1f%%）%s" % (
            len(reviewed), src_total, (100.0 * len(reviewed) / src_total) if src_total else 0,
            ("；未覆盖模块：%s" % "、".join(rv.get("not_reviewed") or [])) if rv.get("not_reviewed") else "")]
        if rv.get("notes"):
            lines += ["  - 复核说明：%s" % rv.get("notes")]
    else:
        lines += ["- 人工复核范围：**未声明**（overrides.json 缺 `_review`）；人工复核深度不可度量，本报告不得声称已完成全面人工审查"]
    san = jload(os.path.join(out, "sanitization.json"))
    if san and san.get("status") == "sanitized_suspected":
        lines += ["- **被审目录疑似脱敏副本**：%s（见 sanitization.md）" % san.get("reason", "")]
    lines += ["", "> 需要直接拿去整改的读者请看 **summary_report.md / summary_report.html**（简易版：只列需修复和处理的问题，"
              "风险级别高→低 × 问题类型）；本报告为完整证据版。", ""]
    lines += ["", "**流程执行状态：**", ""] + step_table(steps) + [""]

    lines += (sec_background(out) + sec_audit(out) + sec_redteam(out) + sec_coverage(out)
              + sec_review_std(out) + sec_actions(out))

    lines += ["## 七、边界、限制与签署", "",
              "1. **工具初筛不构成结论**：AUTO 命中仅为初筛，须人工复核（规范 3.2）。",
              "2. **攻击者视角不改变判定**：结论以判定矩阵为准；已证实攻击链须回写 overrides 重新 judge。",
              "3. **评分非规范**：合规度/风险指数是实现层趋势度量，不决定结论与门禁，不得对外称合规评分/认证。",
              "4. **只读**：全流程不改被审项目、不生成可执行载荷、不对目标系统发起请求。",
              "5. **证据脱敏**：凭据/证件/卡号在报告中以 [REDACTED] 等占位符呈现。",
              "6. **人工判定准入**：「符合」必须附 evidence 证据位置，「不适用」必须写实质理由，豁免必须附 waiver_ref；"
              "未通过准入校验的判定按「待人工确认」处理（judge.py 默认严格模式）。",
              "7. **脱敏副本**：被审目录若为脱敏副本（sanitization.status=sanitized_suspected），"
              "硬编码密钥、口令强度、传输加密等配置类结论对真实仓库不成立，须复核。",
              ""]
    if args.scope:
        lines += ["**审计范围说明**：%s" % args.scope, ""]
    lines += ["**证据清单（规范 5.3）**：本报告随附 技术栈清单 stack.json、依赖漏洞 vulns.json、初筛 findings.json、"
              "判定 judgment.json、审计报告 report.md、攻击面 surface.json、鉴权覆盖 auth_coverage.json、"
              "暴露面扫描 exposure.json、机制体检 mechanism.json、身份参数溯源 identity.json、sink 候选 sinks.json、"
              "红队推演 redteam.md、依赖树 deps_tree.json、历史密钥 history_secrets.json、网关证据 gateway.json、覆盖账本 coverage.json、"
              "匿名接口处置 endpoint_disposition.md、外部连接 outbound.md、密钥清单 secrets.md、脱敏副本识别 sanitization.md。"
              "其余证据（代码版本与提交记录、人工工作底稿、外包交付与恶检记录、安全测试/验收报告、残余风险签字页）"
              "由审计组按实际情况补齐。", "",
              "- 审计人员：%s" % (args.auditor or "（待补）"),
              "- 报告签发：审计负责人签字待补 ｜ 日期：%s" % utcnow(), ""]

    lines += ["## 附录：产物清单", "", "| 文件 | 说明 |", "|---|---|",
              "| stack.json / stack.md | 项目背景初调：技术栈与组件清单 |",
              "| vulns.json / vulns.md | OSV 依赖漏洞查询结果 |",
              "| findings.json / findings.md | 规则初筛命中（工具层） |",
              "| judgment.json / judgment.md | 三态判定矩阵与结论 |",
              "| report.md / report.html | 规范 5.4 十一要素的审计报告正本 |",
              "| surface.json / surface.md | 攻击面初勘清单 |",
              "| auth_coverage.json / auth_coverage.md | 鉴权覆盖分析（匿名入口 / 透传接口，规则盲区补位） |",
              "| exposure.json / exposure.md | 暴露面与开关扫描（测试开关 / 调试端点 / CORS / 弱口令） |",
              "| mechanism.json / mechanism.md | 机制体检（验签 / 认证 / 会话 / 加密 机制 risk/ok/unknown） |",
              "| identity.json / identity.md | 身份参数溯源（越权候选，未绑定/有上下文/已比对） |",
              "| sinks.json / sinks.md | sink 扩展（source→sink 候选） |",
              "| deps_tree.json / deps_tree.md | 传递依赖解析（mvn dependency:tree；缺失记 not_executed） |",
              "| history_secrets.json / history_secrets.md | 历史提交密钥扫描（git 历史，已脱敏） |",
              "| gateway.json / gateway.md | 网关/WAF 配置证据 |",
              "| attack_paths.json | 攻击链与代码级 Bug（人工撰写，红队输入） |",
              "| redteam.md / redteam.html / redteam.json | 攻击者视角推演报告（含完整证据路径） |",
              "| coverage.json / coverage.md | 检测能力覆盖账本（缺陷类命中与缺口声明） |",
              "| sanitization.json / sanitization.md | 脱敏副本识别（敏感配置项形态；不含值） |",
              "| outbound.json / outbound.md | 外部连接清单 / 信任边界盘点 |",
              "| secrets.json / secrets.md | 密钥与凭据清单（不含值） |",
              "| endpoint_disposition.json / endpoint_disposition.md | 匿名接口处置对账表 |",
              "| pipeline.json | 全流程各步骤执行状态 |",
              "| final_report.md / final_report.html | 本最终合并报告 |",
              "| summary_report.md / summary_report.html / summary_report.json | **简易版问题汇总**（风险级别高→低 × 问题类型） |", ""]
    md = "\n".join(lines)
    with open(os.path.join(out, "final_report.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    if md_to_html:
        html = md_to_html(md, "代码安全审计最终报告 - %s" % args.project)
        with open(os.path.join(out, "final_report.html"), "w", encoding="utf-8") as fh:
            fh.write(html)
    return md


def main():
    ap = argparse.ArgumentParser(description="代码审计全流程串联（背景→审计→攻击模拟→最终报告）")
    ap.add_argument("root", help="被审项目根目录")
    ap.add_argument("--out", help="产物输出目录（默认 <root>/.audit）")
    ap.add_argument("--project", default="", help="项目名称")
    ap.add_argument("--auditor", default="", help="审计人员")
    ap.add_argument("--scope", default="", help="审计范围说明")
    ap.add_argument("--level", default="L1", choices=["L1", "L2", "L3"], help="适用级别（累积语义）")
    ap.add_argument("--context", default="", help="5.2 上调上下文 JSON，如 {\"sensitive_personal\":true}")
    ap.add_argument("--overrides", help="人工判定覆盖 overrides.json（默认取 <out>/overrides.json，若存在）")
    ap.add_argument("--attack-paths", help="攻击链输入 attack_paths.json（默认取 <out>/attack_paths.json，若存在）")
    ap.add_argument("--mode", default="auto", choices=["auto", "full", "incremental"],
                    help="auto=首次全量、后续兼容时增量（默认）；full=强制全量；incremental=只允许增量")
    ap.add_argument("--target", default="HEAD", help="目标 commit，默认 HEAD；当前实现要求等于工作区 HEAD")
    ap.add_argument("--baseline", help="历史快照目录/latest.json；旧版产物需配合 --base-commit")
    ap.add_argument("--base-commit", help="旧版报告实际对应的 commit，仅用于显式旧基线导入")
    ap.add_argument("--issue-reviews", help="问题关闭/豁免复核 JSON（fixed 等状态须附 evidence 和 reviewer）")
    ap.add_argument("--skip-vulns", action="store_true", help="跳过 OSV 查询（离线环境）")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    if args.mode != "full":
        from incremental_pipeline import run_auto
        incremental_result = run_auto(args)
        if incremental_result is not None:
            return incremental_result

    from audit_snapshot import create_run_dir, load_baseline
    from git_changes import (GitChangeError, materialize_commit_snapshot, resolve_commit,
                             tracked_worktree_clean, untracked_files)
    target_commit = ""
    try:
        target_commit = resolve_commit(root, args.target)
        if target_commit != resolve_commit(root, "HEAD"):
            raise RuntimeError("--target 必须等于当前工作区 HEAD，避免报告 commit 与实际扫描内容不一致")
    except GitChangeError:
        pass  # 非 Git 项目仍可全量审计，但不能作为后续增量基线
    args.audit_mode = "full"
    args.changes_doc = None
    args.review_plan = None
    out_root = os.path.abspath(args.out or os.path.join(root, ".audit"))
    os.makedirs(out_root, exist_ok=True)
    baseline = load_baseline(out_root, args.baseline)
    scan_root = root
    scan_untracked = []
    scan_snapshot = False
    scan_snapshot_error = ""
    if target_commit:
        excludes = []
        rel = os.path.relpath(out_root, root).replace(os.sep, "/")
        if rel != "." and not rel.startswith("../"):
            excludes.append(rel)
        scan_untracked = untracked_files(root, excludes)
        if tracked_worktree_clean(root) and not scan_untracked:
            try:
                scan_root = materialize_commit_snapshot(root, target_commit)
                scan_snapshot = True
            except GitChangeError as exc:
                scan_snapshot_error = str(exc)
        else:
            scan_snapshot_error = "工作区存在 tracked 修改或未跟踪/ignored 文件，按工作区审计但不绑定 commit"
    args.scan_root = scan_root
    args.scan_untracked = scan_untracked
    args.scan_snapshot = scan_snapshot
    args.scan_snapshot_error = scan_snapshot_error
    root = scan_root  # 所有源码检测器统一读取同一 commit 快照；args.root 保留用户项目路径用于报告。
    run_id, out = create_run_dir(out_root, target_commit)
    os.makedirs(out, exist_ok=True)
    P = lambda name: os.path.join(out, name)
    started = utcnow()
    steps = []
    steps_lock = __import__('threading').Lock()

    def add(key, ok, dur, msg, artifacts, reason="", fatal=False, status=None):
        title, desc = next((t, d) for k, t, d in STEPS if k == key)
        st = {"step": key, "title": title, "desc": desc, "status": status or ("done" if ok else "failed"),
              "duration_s": dur, "message": msg, "reason": reason, "artifacts": artifacts}
        steps.append(st)
        if not args.quiet:
            print("[%s] %s：%s%s" % ("OK" if st["status"] == "done" else st["status"], title,
                                     st["status"], ("（%s）" % reason) if reason else ""))
        if fatal and not ok:
            raise RuntimeError("%s 失败：%s" % (title, msg))

    # 0) 环境预检（不致命，只记录状态）
    env_args = [root, "--json", P("env_check.json"), "--md", P("env_check.md"), "--quiet"]
    if args.skip_vulns:
        env_args.append("--skip-osv")
    ok, dur, msg = run_step("env_check.py", env_args)
    add("envcheck", ok, dur, msg, [P("env_check.json"), P("env_check.md")],
        reason="" if ok else "环境预检失败（不阻塞后续步骤）")

    # 1) 背景：全技术栈扫描
    ok, dur, msg = run_step("scan_stack.py", [root, "--json", P("stack.json"), "--md", P("stack.md"), "--quiet"])
    add("background", ok, dur, msg, [P("stack.json"), P("stack.md")], fatal=True)

    # 2) 依赖漏洞（可离线跳过/失败不致命）
    vulns_json = P("vulns.json")
    if args.skip_vulns:
        add("vulns", False, 0, "skipped by --skip-vulns", [], reason="按 --skip-vulns 跳过", status="not_executed")
    else:
        ok, dur, msg = run_step("lookup_vulns.py", [P("stack.json"), "--json", vulns_json, "--md", P("vulns.md"), "--quiet"])
        add("vulns", ok, dur, msg, [P("vulns.json"), P("vulns.md")],
            reason="" if ok else "OSV 查询失败/离线，2.10.1 将记为未执行或待人工确认")

    # 3) 规则初筛
    ok, dur, msg = run_step("audit_engine.py", [
        root, "--level", args.level, "--scan-json", P("stack.json"),
        "--vulns-json", vulns_json, "--json", P("findings.json"), "--md", P("findings.md"), "--quiet"])
    if not ok and os.path.exists(vulns_json) is False:
        # vulns.json 不存在时引擎可能仍可跑（视实现），失败则带空 vulns 重试
        ok, dur, msg = run_step("audit_engine.py", [
            root, "--level", args.level, "--scan-json", P("stack.json"),
            "--json", P("findings.json"), "--md", P("findings.md"), "--quiet"])
    add("screen", ok, dur, msg, [P("findings.json"), P("findings.md")], fatal=True)

    # 4) 符合性判定
    default_ov = P("overrides.json") if os.path.exists(P("overrides.json")) else os.path.join(out_root, "overrides.json")
    ov = args.overrides or (default_ov if os.path.exists(default_ov) else None)
    if ov and os.path.abspath(ov) != os.path.abspath(P("overrides.json")):
        shutil.copy2(ov, P("overrides.json"))
        ov = P("overrides.json")
    jargs = [P("findings.json"), "--json", P("judgment.json"), "--md", P("judgment.md"), "--quiet"]
    if ov:
        jargs += ["--overrides", ov]
    if args.context:
        jargs += ["--context", args.context]
    ok, dur, msg = run_step("judge.py", jargs)
    add("judge", ok, dur, msg, [P("judgment.json"), P("judgment.md")],
        reason="" if (ok and ov) else ("未提供 overrides.json：全部条款按待人工确认处理" if ok else ""), fatal=True)

    # 5) 审计报告（规范 5.4）
    rargs = ["--judgment", P("judgment.json"), "--findings", P("findings.json"),
             "--scan", P("stack.json"), "--project", args.project, "--auditor", args.auditor,
             "--scope", args.scope, "--out", P("report.md"), "--html", P("report.html"), "--quiet"]
    if os.path.exists(vulns_json):
        rargs += ["--vulns", vulns_json]
    ok, dur, msg = run_step("report.py", rargs)
    add("report", ok, dur, msg, [P("report.md"), P("report.html")])

    # 6) 阶段 2：9 个独立检测器并行执行（互不依赖，各写独立产物文件）
    def run_and_add(spec):
        key, script, args, arts, fail_reason = spec
        ok, dur, msg = run_step(script, args)
        with steps_lock:
            add(key, ok, dur, msg, arts, reason="" if ok else fail_reason)

    phase2 = [
        ("surface", "attack_surface.py",
         [root, "--json", P("surface.json"), "--md", P("surface.md"), "--quiet"],
         [P("surface.json"), P("surface.md")],
         "攻击面初勘失败"),
        ("auth", "auth_coverage.py",
         [root, "--json", P("auth_coverage.json"), "--md", P("auth_coverage.md"), "--quiet"],
         [P("auth_coverage.json"), P("auth_coverage.md")],
         "鉴权覆盖分析失败（不影响其余步骤，但匿名入口需人工核对）"),
        ("exposure", "exposure_scan.py",
         [root, "--json", P("exposure.json"), "--md", P("exposure.md"), "--quiet"],
         [P("exposure.json"), P("exposure.md")],
         "暴露面扫描失败（不影响其余步骤，但开关/调试端点需人工核对）"),
        ("mechanism", "mechanism_checks.py",
         [root, "--json", P("mechanism.json"), "--md", P("mechanism.md"), "--quiet"],
         [P("mechanism.json"), P("mechanism.md")],
         "机制体检失败（不影响其余步骤，但机制有效性需人工确认）"),
        ("identity", "identity_flow.py",
         [root, "--json", P("identity.json"), "--md", P("identity.md"), "--quiet"],
         [P("identity.json"), P("identity.md")],
         "身份参数溯源失败（不影响其余步骤，但越权候选需人工核对）"),
        ("sink", "sink_scan.py",
         [root, "--json", P("sinks.json"), "--md", P("sinks.md"), "--quiet"],
         [P("sinks.json"), P("sinks.md")],
         "sink 扫描失败（不影响其余步骤，但注入/文件/SSRF 候选需人工核对）"),
        ("bugscan", "bug_scan.py",
         [root, "--json", P("bug_scan.json"), "--md", P("bug_scan.md"), "--quiet"],
         [P("bug_scan.json"), P("bug_scan.md")],
         "D13 代码级缺陷检测失败（不影响其余步骤）"),
        ("bizlogic", "biz_logic_checklist.py",
         [root, "--json", P("biz_logic.json"), "--md", P("biz_logic.md"), "--quiet"],
         [P("biz_logic.json"), P("biz_logic.md")],
         "D07 业务逻辑检查清单生成失败（不影响其余步骤）"),
        ("leakscan", "response_leak_scan.py",
         [root, "--json", P("response_leak.json"), "--md", P("response_leak.md"), "--quiet"],
         [P("response_leak.json"), P("response_leak.md")],
         "D12 敏感信息泄露检测失败（不影响其余步骤）"),
        ("sanitization", "sanitization_check.py",
         [root, "--json", P("sanitization.json"), "--md", P("sanitization.md"), "--quiet"],
         [P("sanitization.json"), P("sanitization.md")],
         "脱敏副本识别失败（配置类结论的有效性无法声明）"),
        ("outbound", "outbound_scan.py",
         [root, "--json", P("outbound.json"), "--md", P("outbound.md"), "--quiet"],
         [P("outbound.json"), P("outbound.md")],
         "外部连接清单失败（2.7.1/2.6.5 人工判定缺少范围依据）"),
        ("secrets", "secret_inventory.py",
         [root, "--json", P("secrets.json"), "--md", P("secrets.md"), "--quiet"],
         [P("secrets.json"), P("secrets.md")],
         "密钥凭据清单失败（2.6.2 人工判定缺少取材清单）"),
    ]
    if not args.quiet:
        print("[parallel] 阶段 2：12 个独立检测器并行执行...")
    with ThreadPoolExecutor(max_workers=12) as pool:
        list(pool.map(run_and_add, phase2))

    # 6.5) 匿名接口处置对账（依赖 auth_coverage.json 与 overrides 的 _endpoints）
    if os.path.exists(P("auth_coverage.json")):
        ea = [P("auth_coverage.json"), "--json", P("endpoint_disposition.json"),
              "--md", P("endpoint_disposition.md"), "--quiet"]
        if ov:
            ea += ["--overrides", ov]
        ok, dur, msg = run_step("endpoint_disposition.py", ea)
        ed = jload(P("endpoint_disposition.json")) or {}
        add("endpointdisp", ok, dur, msg, [P("endpoint_disposition.json")],
            reason="" if ok else "匿名接口处置对账失败（匿名入口需人工逐条核对）")
        if not args.quiet and ed.get("stats", {}).get("undisposed"):
            print("[warn] %d 个匿名接口未处置（在 overrides.json 的 _endpoints 中补处置意见）" % ed["stats"]["undisposed"])
    else:
        add("endpointdisp", False, 0, "auth_coverage.json 不存在", [], status="not_executed",
            reason="鉴权覆盖分析未产出，匿名接口处置无法对账")

        list(pool.map(run_and_add, phase2))

    # 7) 攻击者视角推演（依赖人工撰写的 attack_paths.json）
    default_ap = P("attack_paths.json") if os.path.exists(P("attack_paths.json")) else os.path.join(out_root, "attack_paths.json")
    ap_path = args.attack_paths or (default_ap if os.path.exists(default_ap) else None)
    auto_discovered = not bool(args.attack_paths)
    if ap_path and os.path.exists(ap_path) and os.path.abspath(ap_path) != os.path.abspath(P("attack_paths.json")):
        shutil.copy2(ap_path, P("attack_paths.json"))
        ap_path = P("attack_paths.json")
    if ap_path and os.path.exists(ap_path):
        rt_args = [
            "--root", root, "--paths", ap_path, "--judgment", P("judgment.json"),
            "--out", P("redteam.md"), "--json", P("redteam.json"), "--html", P("redteam.html"), "--quiet"]
        # 只有实际读取 commit 快照时才允许用 HEAD 绑定红队结论；脏工作区/未跟踪文件
        # 或无法建立快照时必须改用当前源码树指纹，防止“HEAD 相同、内容不同”。
        if target_commit and scan_snapshot:
            rt_args += ["--target-commit", target_commit]
        findings_doc = jload(P("findings.json")) or {}
        file_hashes = (findings_doc.get("meta") or {}).get("file_hashes")
        if isinstance(file_hashes, dict):
            from audit_snapshot import stable_hash
            rt_args += ["--source-tree-hash", stable_hash(file_hashes)]
        if auto_discovered:
            rt_args.append("--auto-discovered")
        if os.path.exists(P("auth_coverage.json")):
            rt_args += ["--auth-coverage", P("auth_coverage.json")]
        if os.path.exists(P("identity.json")):
            rt_args += ["--identity", P("identity.json")]
        ok, dur, msg = run_step("redteam.py", rt_args)
        rt_doc = jload(P("redteam.json")) or {}
        rt_meta = rt_doc.get("meta") or {}
        review_count = rt_meta.get("review_required_paths", 0) + rt_meta.get("review_required_bugs", 0)
        add("redteam", ok, dur, msg, [P("redteam.md"), P("redteam.html"), P("redteam.json")],
            reason=("含 %d 条历史/过期/冲突项，未计入本轮已证实" % review_count) if ok and review_count else (
                "" if ok else "redteam.py 运行失败"),
            status="partial" if ok and review_count else None)
    else:
        add("redteam", False, 0, "attack_paths.json 不存在", [], status="not_executed",
            reason="缺少 attack_paths.json，攻击链需人工/Agent 结合 surface.json 与代码撰写")

    # 阶段 4：3 个独立检测器并行执行
    def run_and_add_special(spec):
        key, script, args, arts, fail_reason, post_fn = spec
        ok, dur, msg = run_step(script, args)
        status, reason = post_fn(ok)
        with steps_lock:
            add(key, status == "done", dur, msg, arts, reason=reason, status=status)

    def deps_post(ok):
        dj = jload(P("deps_tree.json")) or {}
        dst = "done" if (ok and dj.get("status") == "done") else ("not_executed" if ok else "failed")
        return dst, "" if dst == "done" else (dj.get("reason") or "传递依赖未解析")

    def history_post(ok):
        hj = jload(P("history_secrets.json")) or {}
        hst = "done" if (ok and hj.get("status") == "done") else ("not_executed" if ok else "failed")
        return hst, "" if hst == "done" else (hj.get("reason") or "历史密钥未扫描")

    def gateway_post(ok):
        return "done" if ok else "failed", "" if ok else "网关/WAF 证据扫描失败（匿名入口对外可达性不可判）"

    phase4 = [
        ("deps", "deps_resolve.py",
         [root, "--stack", P("stack.json"), "--json", P("deps_tree.json"),
          "--md", P("deps_tree.md"), "--quiet"],
         [P("deps_tree.json"), P("deps_tree.md")],
         "传递依赖解析失败", deps_post),
        ("history", "history_secrets.py",
         [args.root, "--json", P("history_secrets.json"), "--md", P("history_secrets.md"), "--quiet"],
         [P("history_secrets.json"), P("history_secrets.md")],
         "历史密钥扫描失败", history_post),
        ("gateway", "gateway_evidence.py",
         [root, "--json", P("gateway.json"), "--md", P("gateway.md"), "--quiet"],
         [P("gateway.json"), P("gateway.md")],
         "网关/WAF 证据扫描失败", gateway_post),
    ]
    if not args.quiet:
        print("[parallel] 阶段 4：3 个独立检测器并行执行...")
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(run_and_add_special, phase4))

    # 7.6) D14 许可证与恶意包检查（依赖 deps_tree.json）
    if os.path.exists(P("deps_tree.json")):
        ok, dur, msg = run_step("license_check.py", [
            P("deps_tree.json"),
            "--json", P("license_check.json"),
            "--md", P("license_check.md"),
            "--quiet"])
        lj = jload(P("license_check.json")) or {}
        lst = lj.get("status") or ("done" if ok else "failed")
        add("license", lst == "done", dur, msg, [P("license_check.json"), P("license_check.md")],
            reason="" if lst == "done" else (lj.get("reason") or "D14 许可证与恶意包检查未完整执行"),
            status=("done" if lst == "done" else ("not_executed" if lst == "not_executed" else lst)))
    else:
        add("license", False, 0, "deps_tree.json 不存在", [], status="not_executed",
            reason="传递依赖解析未完成，无法进行许可证检查")

    # 7.5) 检测覆盖账本（读 taxonomy + 各产物，生成覆盖与缺口声明）
    ok, dur, msg = run_step("coverage_matrix.py", [out, "--json", P("coverage.json"),
                                                   "--md", P("coverage.md"), "--quiet"])
    add("coverage", ok, dur, msg, [P("coverage.json"), P("coverage.md")],
        reason="" if ok else "覆盖账本生成失败（最终报告将声明无法声明覆盖面）")

    # 8) 最终合并报告
    t0 = time.time()
    build_final(out, args, steps, started)
    add("final", True, round(time.time() - t0, 1), "final_report.md/html 已生成",
        [P("final_report.md"), P("final_report.html")])

    doc = {
        "meta": {"project": args.project, "root": root, "out": out, "level": args.level,
                 "started_at": started, "finished_at": utcnow(), "boundary": "只读；工具初筛不构成结论；攻击视角不改变判定"},
        "steps": steps,
    }
    with open(P("pipeline.json"), "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    # 9) 简易版问题汇总（风险级别高→低 × 问题类型）
    t0 = time.time()
    ok, dur, msg = run_step("summary_report.py", [out, "--project", args.project, "--json", P("summary_report.json"),
                                                  "--md", P("summary_report.md"), "--html", P("summary_report.html"), "--quiet"])
    add("summary", ok, dur, msg, [P("summary_report.md"), P("summary_report.html"), P("summary_report.json")],
        reason="" if ok else "简易版汇总生成失败（不影响完整报告）")

    doc["meta"]["finished_at"] = utcnow()
    doc["meta"]["audit_mode"] = "full"
    with open(P("pipeline.json"), "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    from incremental_pipeline import finalize_full_snapshot
    finalize_full_snapshot(args, run_id, out, out_root, baseline, steps)

    if not args.quiet:
        print("产物目录：%s" % out)
        print("最终报告：%s" % P("final_report.md"))
        print("简易汇总：%s" % P("summary_report.md"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as exc:
        print("流水线中断：%s" % exc, file=sys.stderr)
        sys.exit(1)
