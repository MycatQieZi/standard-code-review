#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""攻击者视角审视（攻击者视角第 2 步）：校验证据 → 生成红队推演报告。

输入：人工/Agent 撰写的 attack_paths.json（攻击链 + 代码级 Bug），格式见
      references/redteam-guide.md；可选 surface.json、judgment.json。

本环节的硬约束：
1. 不产生新的合规判定。结论仍以 audit_engine → judge 的判定矩阵为准。
2. 每条攻击链/缺陷必须带「代码位置」，由本脚本逐条回查文件与行号；查不到就不采信。
3. 引用的规范条款必须存在于规则库，否则标「条款不存在」并移出正式清单。
4. 只读：不改代码、不生成可执行攻击载荷、不请求目标系统。
5. 已证实的攻击链要回写 overrides.json 重新 judge，才能改判定结论（回写映射表给出口）。

零依赖，Python 3.8+。
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

CONF = {"已证实", "待验证"}
DIFF = {"低": 1, "中": 2, "高": 3}
IMPACT = {"高": 3, "中": 2, "低": 1}
DIFF_ALIAS = {"low": "低", "medium": "中", "high": "高", "高": "高", "中": "中", "低": "低"}
CONF_ALIAS = {"confirmed": "已证实", "verified": "已证实", "pending": "待验证",
              "已证实": "已证实", "待验证": "待验证"}
BUG_TYPES = ["认证/权限逻辑", "加密/凭据", "输入校验", "空指针/越界", "并发/线程安全",
             "资源泄漏", "异常吞噬", "业务逻辑", "配置/默认值", "其他"]


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def load(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def file_lines(root, relpath):
    """返回文件行数；不存在或越界返回 None。限制在 root 内。"""
    if not relpath:
        return None
    full = os.path.abspath(os.path.join(root, relpath))
    root_abs = os.path.abspath(root)
    if not (full == root_abs or full.startswith(root_abs + os.sep)):
        return None
    if not os.path.isfile(full):
        return None
    try:
        with open(full, "r", encoding="utf-8", errors="ignore") as fh:
            return len(fh.read().splitlines())
    except OSError:
        return None


def check_ev(root, ev):
    """校验一个证据锚点；返回问题列表（空 = 通过）。"""
    problems = []
    if not isinstance(ev, dict):
        return ["证据格式非法"]
    f, ln = ev.get("file"), ev.get("line")
    if not f:
        problems.append("缺 file")
    if ln is None:
        problems.append("缺 line")
    if problems:
        return problems
    try:
        ln = int(ln)
    except (TypeError, ValueError):
        return ["line 非整数"]
    n = file_lines(root, f)
    if n is None:
        return ["文件不存在"]
    if ln < 1 or ln > n:
        return ["行号越界（该文件共 %d 行）" % n]
    return []


def collect_evidence(item):
    evs = []
    if isinstance(item.get("evidence"), list):
        evs.extend(item["evidence"])
    for st in item.get("steps", []) or []:
        if isinstance(st, dict):
            e = st.get("evidence")
            if isinstance(e, list):
                evs.extend(e)
            elif isinstance(e, dict):
                evs.append(e)
    return evs


def validate_paths(root, paths, clause_set):
    ok, rejected = [], []
    for p in paths:
        reasons = []
        conf = CONF_ALIAS.get(str(p.get("confidence", "")).strip(), None)
        if conf is None:
            reasons.append("confidence 非法：%s（应为 已证实/待验证）" % p.get("confidence"))
        diff = DIFF_ALIAS.get(str(p.get("difficulty", "")).strip())
        if diff is None:
            reasons.append("difficulty 非法：%s（应为 低/中/高）" % p.get("difficulty"))
        imp_raw = str(p.get("impact_level", "")).strip()
        imp = IMPACT.get(imp_raw)
        if imp is None:
            reasons.append("impact_level 非法：%s（应为 高/中/低）" % p.get("impact_level"))
        evs = collect_evidence(p)
        if not evs:
            reasons.append("缺代码证据")
        for e in evs:
            for prob in check_ev(root, e):
                if isinstance(e, dict):
                    reasons.append("证据无效：%s:%s —— %s" % (e.get("file"), e.get("line"), prob))
                else:
                    reasons.append("证据无效：%s" % prob)
        clean = []
        for r in reasons:
            if r not in clean:
                clean.append(r)
        bad_clauses = [c for c in (p.get("rule_refs") or []) if c not in clause_set]
        if bad_clauses:
            clean.append("条款号不在规则库：%s" % ", ".join(bad_clauses))
        if clean:
            p = dict(p)
            p["_status"] = "未采信"
            p["_rejected_reasons"] = clean
            rejected.append(p)
        else:
            p = dict(p)
            p["_status"] = "采信"
            p["confidence"] = conf
            p["difficulty"] = diff
            p["impact_level"] = imp_raw
            ok.append(p)
    return ok, rejected


def validate_bugs(root, bugs, clause_set):
    ok, rejected = [], []
    for b in bugs or []:
        reasons = []
        f, ln = b.get("file"), b.get("line")
        for prob in check_ev(root, {"file": f, "line": ln}):
            reasons.append("证据无效：%s" % prob)
        if not b.get("title"):
            reasons.append("缺 title")
        if not b.get("why"):
            reasons.append("缺 why（为何是 bug）")
        if not b.get("fix"):
            reasons.append("缺 fix")
        bad = [c for c in (b.get("rule_refs") or []) if c not in clause_set]
        if bad:
            reasons.append("条款号不在规则库：%s" % ", ".join(bad))
        if reasons:
            b = dict(b)
            b["_status"] = "未采信"
            b["_rejected_reasons"] = reasons
            rejected.append(b)
        else:
            b = dict(b)
            b["_status"] = "采信"
            ok.append(b)
    return ok, rejected


def ranking(paths):
    return sorted(paths, key=lambda p: (
        0 if p["confidence"] == "已证实" else 1,
        -IMPACT.get(p.get("impact_level", "中"), 2),
        DIFF.get(p.get("difficulty"), 2),
        p.get("id", ""),
    ))


def clause_state(judgment, clause):
    """从 judgment.json 取该条款当前判定。"""
    if not judgment:
        return None
    for m in judgment.get("matrix", []):
        if m.get("clause") == clause:
            return m.get("verdict")
    return None


def write_md(path, doc):
    lines = []
    add = lines.append
    add("# 攻击者视角审视报告（红队推演）")
    add("")
    add("- 项目：%s" % doc["meta"].get("project", "（未填写）"))
    add("- 被审目录：%s" % doc["meta"].get("root", "—"))
    add("- 生成时间：%s" % doc["meta"]["generated_at"])
    add("")
    add("> **边界声明**：本环节站在攻击者视角推演「可被怎么打」，不产生新的合规判定。"
        "规范符合性结论仍以判定矩阵（audit_engine → judge）为准；")
    add("> 每条攻击链/缺陷都必须锚定到已回查的代码位置。已证实的攻击链须回写 overrides.json 重新 judge 后才改判定。")
    add("> 全过程只读：不生成可执行载荷、不对目标系统发起请求。")
    add("")

    confirmed = [p for p in doc["paths"] if p["confidence"] == "已证实"]
    pending = [p for p in doc["paths"] if p["confidence"] == "待验证"]
    add("## 一、结论速读")
    add("")
    add("- 采信的攻击链：**%d** 条（已证实 %d / 待验证 %d）；未采信 %d 条。"
        % (len(doc["paths"]), len(confirmed), len(pending), len(doc["rejected_paths"])))
    add("- 采信的代码级 Bug：**%d** 个；未采信 %d 个。" % (len(doc["bugs"]), len(doc["rejected_bugs"])))
    if doc["paths"]:
        top = doc["paths"][0]
        add("- 最优先处置：**%s %s**（影响 %s / 难度 %s / %s）"
            % (top.get("id", ""), top.get("title", ""), top.get("impact_level", "-"),
               top.get("difficulty", "-"), top.get("confidence", "")))
    add("")

    def render_chain(p):
        add("### %s %s（影响：%s ｜ 利用难度：%s ｜ 置信度：%s ｜ 对应条款：%s）" % (
            p.get("id", "ATK"), p.get("title", ""), p.get("impact_level", "-"),
            p.get("difficulty", "-"), p.get("confidence", ""),
            ", ".join(p.get("rule_refs") or []) or "无（仅攻击面推演）"))
        add("")
        if p.get("goal"):
            add("- **攻击者目标**：%s" % p["goal"])
        if p.get("prerequisites"):
            add("- **前置条件**：%s" % "；".join(p["prerequisites"]))
        add("- **攻击路径**：")
        for i, st in enumerate(p.get("steps", []) or [], 1):
            ev = st.get("evidence") if isinstance(st, dict) else None
            locs = []
            if isinstance(ev, dict):
                ev = [ev]
            for e in ev or []:
                if isinstance(e, dict) and e.get("file"):
                    locs.append("%s:%s" % (e.get("file"), e.get("line", "?")))
            suffix = ("（证据：%s）" % "，".join(locs)) if locs else ""
            add("  %d. %s%s" % (i, (st.get("action") if isinstance(st, dict) else str(st)), suffix))
        if p.get("impact"):
            add("- **影响**：%s" % p["impact"])
        if p.get("fix"):
            add("- **修复建议**：%s" % p["fix"])
        if p.get("verify"):
            add("- **只读验证方式**：%s" % p["verify"])
        add("")

    add("## 二、可直接利用的攻击链（已证实）")
    add("")
    if confirmed:
        for p in confirmed:
            render_chain(p)
    else:
        add("无。")
        add("")

    add("## 三、需特定条件/待进一步验证的攻击链")
    add("")
    if pending:
        for p in pending:
            render_chain(p)
    else:
        add("无。")
        add("")

    add("## 四、代码级 Bug 清单（非合规判定，属实现缺陷）")
    add("")
    if doc["bugs"]:
        add("| ID | 类型 | 位置 | 问题 | 触发条件 | 修复建议 | 置信度 |")
        add("|---|---|---|---|---|---|---|")
        for b in doc["bugs"]:
            add("| %s | %s | `%s:%s` | %s | %s | %s | %s |" % (
                b.get("id", ""), b.get("type", ""), b.get("file", ""), b.get("line", ""),
                b.get("title", "") + ("——" + b.get("why", "") if b.get("why") else ""),
                b.get("trigger", "—"), b.get("fix", ""), b.get("confidence", "待验证")))
        add("")
    else:
        add("无。")
        add("")

    add("## 五、未采信项（证据不足/条款不存在，不得作为结论使用）")
    add("")
    if doc["rejected_paths"] or doc["rejected_bugs"]:
        for x in doc["rejected_paths"]:
            add("- 攻击链 %s %s：%s" % (x.get("id", "ATK"), x.get("title", ""),
                                     "；".join(x.get("_rejected_reasons", []))))
        for x in doc["rejected_bugs"]:
            add("- Bug %s %s：%s" % (x.get("id", "BUG"), x.get("title", ""),
                                   "；".join(x.get("_rejected_reasons", []))))
        add("")
    else:
        add("无。")
        add("")

    add("## 六、修复优先序（影响 × 可利用难度 × 红线）")
    add("")
    if doc["paths"]:
        add("| 优先级 | 攻击链 | 影响 | 难度 | 置信度 | 对应条款 | 当前判定 |")
        add("|---|---|---|---|---|---|---|")
        for i, p in enumerate(doc["paths"], 1):
            states = []
            for c in (p.get("rule_refs") or []):
                st = clause_state(doc.get("_judgment"), c)
                states.append("%s=%s" % (c, st) if st else c)
            add("| P%d | %s %s | %s | %s | %s | %s | %s |" % (
                i, p.get("id", ""), p.get("title", ""), p.get("impact_level", "-"),
                p.get("difficulty", "-"), p.get("confidence", ""),
                ", ".join(p.get("rule_refs") or []) or "-",
                "; ".join(states) or "-"))
        add("")
    add("## 七、与合规判定的回写关系")
    add("")
    add("| 攻击链 | 条款 | 当前判定 | 处理 |")
    add("|---|---|---|---|")
    for p in doc["paths"]:
        for c in (p.get("rule_refs") or []):
            st = clause_state(doc.get("_judgment"), c)
            if st == "不符合":
                handle = "判定已覆盖；攻击链作为「利用路径」补充进整改说明"
            elif st is None:
                handle = "未提供判定矩阵；须在 overrides.json 补判"
            else:
                handle = "判定为「%s」→ 需按本攻击链证据回写 overrides.json 后重新 judge" % st
            add("| %s | %s | %s | %s |" % (p.get("id", ""), c, st or "-", handle))
    add("")

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="攻击者视角审视（证据回查 + 红队报告）")
    ap.add_argument("--root", required=True, help="被审项目根目录（用于回查证据文件/行号）")
    ap.add_argument("--paths", required=True, help="attack_paths.json（攻击链与代码级 Bug）")
    ap.add_argument("--judgment", help="judgment.json（标注条款是否已被判定覆盖）")
    ap.add_argument("--rules", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                    "..", "rules", "rules.json"),
                    help="规则库 rules.json（校验条款号是否存在）")
    ap.add_argument("--out", required=True, help="输出 redteam.md")
    ap.add_argument("--json", dest="json_out", help="输出 redteam.json")
    ap.add_argument("--html", dest="html_out", help="可选：同时输出 HTML 版红队报告")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    rules = load(args.rules)
    clause_set = {r["clause"] for r in rules.get("rules", [])}
    src = load(args.paths)
    judgment = load(args.judgment) if args.judgment else None

    ok_paths, rej_paths = validate_paths(args.root, src.get("paths", []) or [], clause_set)
    ok_bugs, rej_bugs = validate_bugs(args.root, src.get("bugs", []), clause_set)
    ok_paths = ranking(ok_paths)

    doc = {
        "meta": {
            "project": (src.get("meta") or {}).get("project", ""),
            "assessor": (src.get("meta") or {}).get("assessor", ""),
            "root": os.path.abspath(args.root),
            "generated_at": utcnow(),
            "boundary": "攻击者视角推演不改变合规判定；结论以 audit_engine → judge 为准",
        },
        "paths": ok_paths,
        "bugs": ok_bugs,
        "rejected_paths": rej_paths,
        "rejected_bugs": rej_bugs,
        "_judgment": judgment,
    }
    if args.json_out:
        out = dict(doc)
        out.pop("_judgment", None)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(out, fh, ensure_ascii=False, indent=2)
    write_md(args.out, doc)
    if args.html_out:
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            from report import md_to_html
            with open(args.out, "r", encoding="utf-8") as fh:
                md_text = fh.read()
            with open(args.html_out, "w", encoding="utf-8") as fh:
                fh.write(md_to_html(md_text, "攻击者视角审视报告 - %s" % (doc["meta"].get("project") or "项目")))
        except Exception as exc:  # 渲染失败不影响 md/json 产出
            print("HTML 渲染跳过：%s" % exc)

    if not args.quiet:
        print("攻击链：采信 %d（已证实 %d）/ 未采信 %d；代码级 Bug：采信 %d / 未采信 %d"
              % (len(ok_paths), sum(1 for p in ok_paths if p["confidence"] == "已证实"),
                 len(rej_paths), len(ok_bugs), len(rej_bugs)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
