#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""回归靶场自检：把历史漏报的真实场景固化为夹具（tests/fixtures/legacy_demo），
断言检测器稳定命中，防止后续改动造成能力回退。

覆盖的检测器（P0 + P1/P2）：
- exposure_scan    配置开关/弱口令/直通常量/CORS
- mechanism_checks 验签密钥自签/降级/fail-open/缺防重放/非常量比较、频控/锁定、弱随机/TTL、ECB/静态 IV
- auth_coverage    匿名接口、匿名透传、@ControllerToken 生效
- identity_flow    请求身份字段未见上下文绑定 → 越权候选
- sink_scan        SQL 拼接（参数直达）、XXE（未关外部实体）
- gateway_evidence nginx auth_request/limit_req/proxy_pass 证据
- deps_resolve     --tree-file 可解析（done）；无 mvn/无 tree → not_executed
- history_secrets  临时 git 仓库中已删除的凭据可被历史扫描命中；非仓库 → not_executed
- coverage_matrix  缺陷类账本统计一致
- response_leak_scan 占位符/序列化打印敏感信息（已脱敏不计）
- exposure_scan    业务特殊值不误报直通常量
- sanitization_check / outbound_scan / secret_inventory / endpoint_disposition
- judge            人工判定准入（「符合」须附 evidence）
- summary_report   简易版汇总（风险级别高→低 × 问题类型）

用法：python3 tests/selftest.py [--quiet]
退出码 0 = 全部预期命中；1 = 存在回退。
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
SCRIPTS = os.path.join(SKILL, "scripts")
FIXTURE = os.path.join(HERE, "fixtures", "legacy_demo")


def run(script, args, out_json=None, check=True):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + args
    if out_json:
        cmd += ["--json", out_json]
    cmd += ["--quiet"]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError("%s 运行失败：%s" % (script, (p.stderr or p.stdout).strip()[-300:]))
    if out_json and os.path.exists(out_json):
        with open(out_json, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return None


def main():
    ap = argparse.ArgumentParser(description="检测器回归靶场自检")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="code-audit-selftest-")
    fails, checks = [], []

    def check(name, cond, detail=""):
        checks.append({"name": name, "ok": bool(cond), "detail": detail})
        if not cond:
            fails.append("%s %s" % (name, detail))

    try:
        # ---- P0 检测器 ----
        exp = run("exposure_scan.py", [FIXTURE], os.path.join(tmp, "exposure.json"))
        mech = run("mechanism_checks.py", [FIXTURE], os.path.join(tmp, "mechanism.json"))
        auth = run("auth_coverage.py", [FIXTURE], os.path.join(tmp, "auth_coverage.json"))
        for cat in ("测试开关", "弱口令/测试口令", "CORS 通配", "直通/后门常量"):
            check("exposure 命中「%s」" % cat, exp.get("stats", {}).get(cat, 0) > 0)
        sw_descs = [it.get("desc", "") for it in exp.get("items", []) if it.get("category") == "测试开关"]
        check("exposure 识别开关已开启", any("开启" in d for d in sw_descs))

        mech_map = {c["id"]: c["status"] for c in mech.get("checks", [])}
        for cid in ("SIG-KEY", "SIG-DOWNGRADE", "SIG-FAILOPEN", "SIG-REPLAY",
                    "AUTH-SMS", "AUTH-LOCK", "SESS-RANDOM", "SESS-TTL"):
            check("mechanism %s = risk" % cid, mech_map.get(cid) == "risk", "实际=%s" % mech_map.get(cid))
        check("mechanism SIG-COMPARE = low", mech_map.get("SIG-COMPARE") == "low",
              "实际=%s" % mech_map.get("SIG-COMPARE"))
        for cid in ("CRY-ECB", "CRY-IV"):
            check("mechanism %s = risk" % cid, mech_map.get(cid) == "risk", "实际=%s" % mech_map.get(cid))

        ast = auth.get("stats", {})
        check("auth 发现匿名接口", ast.get("anonymous", 0) >= 1)
        check("auth 发现匿名且透传", ast.get("anonymous_forward", 0) >= 1)
        eps = {e.get("path"): e for e in auth.get("endpoints", [])}
        check("auth /api/forward 判为匿名", str(eps.get("/api/forward", {}).get("auth", "")).startswith("无鉴权"))
        check("auth /api/secure 判为已标注鉴权", eps.get("/api/secure", {}).get("auth") == "已标注鉴权")
        check("auth 识别到 @ControllerToken 生效",
              "ControllerToken" in auth.get("mechanisms", {}).get("enforced_annotations", []))

        # ---- P1 检测器 ----
        idf = run("identity_flow.py", [FIXTURE], os.path.join(tmp, "identity.json"))
        unst = [x for x in idf.get("findings", []) if x.get("status") == "unbound"]
        check("identity 命中未绑定 custNo 候选", any(x["field"] == "custNo" and x["method"] == "profile" for x in unst),
              "实际 findings=%s" % [(x["method"], x["field"], x["status"]) for x in idf.get("findings", [])])

        sk = run("sink_scan.py", [FIXTURE], os.path.join(tmp, "sinks.json"))
        cats = (sk.get("stats") or {}).get("by_category") or {}
        check("sink 命中 SQL 拼接", cats.get("SQL 拼接", 0) >= 1)
        check("sink 命中 XXE", cats.get("XXE", 0) >= 1)
        check("sink 标注参数直达", sk.get("stats", {}).get("param_reachable", 0) >= 1)

        # ---- P2 检测器 ----
        gw = run("gateway_evidence.py", [FIXTURE], os.path.join(tmp, "gateway.json"))
        gst = gw.get("stats", {})
        check("gateway 命中 nginx 证据", gst.get("evidences", 0) >= 1, "实际=%s" % gst)
        check("gateway 识别 auth_request/limit_req", gst.get("gateway_auth") and gst.get("rate_limit"))

        # ---- 新增检测器：D13 代码级缺陷 ----
        bug = run("bug_scan.py", [FIXTURE], os.path.join(tmp, "bug_scan.json"))
        bug_types = {b["type"] for b in bug.get("findings", [])}
        check("bug_scan 命中异常吞噬返回原值", "异常吞噬返回原值" in bug_types, "实际类型=%s" % bug_types)
        check("bug_scan 命中链式 getX().equals", "链式 getX().equals" in bug_types, "实际类型=%s" % bug_types)
        check("bug_scan 命中资源未关闭", "资源未关闭" in bug_types, "实际类型=%s" % bug_types)
        check("bug_scan 命中 static SimpleDateFormat", "static SimpleDateFormat" in bug_types, "实际类型=%s" % bug_types)

        # ---- 新增检测器：D12 敏感信息泄露 ----
        leak = run("response_leak_scan.py", [FIXTURE], os.path.join(tmp, "response_leak.json"))
        leak_types = {l["type"] for l in leak.get("findings", [])}
        check("response_leak 命中响应对象包含敏感字段", "响应对象包含敏感字段" in leak_types, "实际类型=%s" % leak_types)
        check("response_leak 命中异常堆栈直接返回", "异常堆栈直接返回" in leak_types, "实际类型=%s" % leak_types)
        check("response_leak 命中日志打印完整敏感信息", "日志打印完整敏感信息" in leak_types, "实际类型=%s" % leak_types)

        # ---- 本轮补强：敏感日志漏报 / 后门常量误报 / 脱敏副本 / 外部连接 / 密钥清单 / 处置对账 / 简易汇总 ----
        leak_ids = {l["id"] for l in leak.get("findings", [])}
        leak_lines = {(l["type"], l["line"]) for l in leak.get("findings", [])}
        check("response_leak 命中占位符打印 token（D12-04b）",
              any(t == "日志打印敏感变量（占位符/拼接）" for t, _ in leak_lines), "实际=%s" % leak_lines)
        check("response_leak 命中整体序列化入参（D12-06）",
              any(t == "日志序列化打印完整报文对象" for t, _ in leak_lines))
        masked_src = open(os.path.join(FIXTURE, "src/main/java/demo/ResponseLeak.java"), encoding="utf-8").read()
        masked_ln = [i + 1 for i, ln in enumerate(masked_src.splitlines()) if "maskJsonString" in ln or 'mask("abc")' in ln]
        check("response_leak 已脱敏语句不计", not any(l["line"] in masked_ln for l in leak.get("findings", [])),
              "实际=%s" % [(l["type"], l["line"]) for l in leak.get("findings", []) if l["line"] in masked_ln])

        exp_cats = {it["category"]: it for it in exp.get("items", [])}
        bypass = [it for it in exp.get("items", []) if it["category"] == "直通/后门常量"]
        check("exposure 直通常量命中 smsCode/verifyCode", any("smsCode" in it["snippet"] for it in bypass), "实际=%s" % bypass)
        check("exposure 业务特殊值不误报直通常量",
              not any("fundCode" in it["snippet"] for it in bypass) and "固定常量比较" in exp_cats,
              "实际=%s" % [(it["category"], it["snippet"]) for it in exp.get("items", []) if "000000" in it["snippet"]])

        san = run("sanitization_check.py", [FIXTURE], os.path.join(tmp, "sanitization.json"))
        check("sanitization 识别脱敏副本", san.get("status") == "sanitized_suspected" and san["stats"]["placeholder_items"] >= 2,
              "实际=%s" % san.get("stats"))
        check("sanitization 不输出配置值", "MyRealPwd" not in json.dumps(san, ensure_ascii=False))
        ob = run("outbound_scan.py", [FIXTURE], os.path.join(tmp, "outbound.json"))
        ob_hosts = {c["host"] for c in ob.get("connections", [])}
        check("outbound 识别 jdbc/http/sftp 目标", {"192.168.1.10", "10.1.2.3", "198.19.52.63"} <= ob_hosts, "实际=%s" % ob_hosts)
        check("outbound 标记明文 http", ob.get("stats", {}).get("plaintext", 0) >= 2 and any(c["type"] == "HTTP/HTTPS" and not c["tls"] for c in ob.get("connections", [])))
        check("outbound 识别出站客户端", any(c["name"] == "RestTemplate" for c in ob.get("clients", [])))
        sk = run("secret_inventory.py", [FIXTURE], os.path.join(tmp, "secrets.json"))
        check("secret_inventory 命中代码密钥常量", any(x["kind"] == "代码常量" and x["form"] == "literal" for x in sk.get("items", [])),
              "实际=%s" % sk.get("stats"))
        check("secret_inventory 命中弱口令配置", any(x["weak"] for x in sk.get("items", [])))
        check("secret_inventory 不输出值", "abcdefghijklmnop" not in json.dumps(sk, ensure_ascii=False) and "MyRealPwd" not in json.dumps(sk, ensure_ascii=False))

        ov_path = os.path.join(tmp, "ov.json")
        with open(ov_path, "w", encoding="utf-8") as fh:
            json.dump({"_endpoints": {"/api/forward": {"disposition": "gateway_blocked", "evidence": "nginx.conf:12"},
                                      "/api/open": {"disposition": "open_by_design"}}}, fh)
        ep = run("endpoint_disposition.py", [os.path.join(tmp, "auth_coverage.json"), "--overrides", ov_path],
                 os.path.join(tmp, "ep.json"))
        ep_rows = {r["path"]: r for r in ep.get("rows", [])}
        check("endpoint_disposition 有证据的关闭类处置生效", ep_rows.get("/api/forward", {}).get("state") == "closed")
        check("endpoint_disposition 缺证据的关闭类处置降为待确认",
              ep_rows.get("/api/open", {}).get("disposition") == "pending" if "/api/open" in ep_rows else True,
              "实际=%s" % ep_rows.get("/api/open"))
        check("endpoint_disposition 未写处置记未处置", ep.get("stats", {}).get("undisposed", 0) >= 1, "实际=%s" % ep.get("stats"))

        # judge 准入：「符合」缺 evidence 不采信；--lenient 下保留并告警
        fd = json.load(open(os.path.join(tmp, "findings.json"), encoding="utf-8")) if os.path.exists(os.path.join(tmp, "findings.json")) else None
        if fd is None:
            fd = {"meta": {"rules_version": "t"}, "findings": [
                {"rule_id": "R-SEC-2.1.1", "clause": "2.1.1", "title": "t", "level": "L1", "automation": "AUTO",
                 "waivable": True, "source_ref": ["x"], "severity_base": "high", "status": "not_found", "finding_id": "F1"}]}
            with open(os.path.join(tmp, "findings.json"), "w", encoding="utf-8") as fh:
                json.dump(fd, fh)
        ovs = {"R-SEC-2.1.1": {"verdict": "符合", "reason": "看过"}}
        with open(ov_path, "w", encoding="utf-8") as fh:
            json.dump(ovs, fh)
        j1 = run("judge.py", [os.path.join(tmp, "findings.json"), "--overrides", ov_path],
                 os.path.join(tmp, "j1.json"))
        m1 = {m["rule_id"]: m for m in j1.get("matrix", [])}
        check("judge 严格模式：「符合」缺 evidence → 待人工确认", m1.get("R-SEC-2.1.1", {}).get("verdict") == "待人工确认",
              "实际=%s" % m1.get("R-SEC-2.1.1", {}).get("verdict"))
        ovs["R-SEC-2.1.1"]["evidence"] = "DemoController.java:20"
        ovs["R-SEC-2.1.1"]["_review"] = {}
        with open(ov_path, "w", encoding="utf-8") as fh:
            json.dump(ovs, fh)
        j2 = run("judge.py", [os.path.join(tmp, "findings.json"), "--overrides", ov_path],
                 os.path.join(tmp, "j2.json"))
        m2 = {m["rule_id"]: m for m in j2.get("matrix", [])}
        check("judge 带 evidence 的「符合」被采信", m2.get("R-SEC-2.1.1", {}).get("verdict") == "符合")

        rt_in = os.path.join(tmp, "rt_in.json")
        with open(rt_in, "w", encoding="utf-8") as fh:
            json.dump({"schema": "code-audit/attack-paths/v2",
                       "meta": {"target_commit": "selftest-commit", "reviewer": "tester",
                                "reviewed_at": "2026-12-24T00:00:00+08:00"},
                       "paths": [{"id": "ATK-01", "title": "t", "goal": "g", "prerequisites": [], "steps": [
                {"action": "a", "evidence": {"file": "src/main/java/demo/AuthService.java", "line": 5,
                                             "snippet": '        if ("88888888".equals(mobile)) {'}}],
                "impact": "i", "difficulty": "低", "impact_level": "高", "confidence": "已证实",
                "rule_refs": ["2.5.1"], "fix": "f", "verify": "v"}],
                "bugs": [{"id": "BUG-01", "type": "异常吞噬", "title": "b", "file": "src/main/java/demo/AuthService.java",
                          "line": 6, "snippet": '            return "ok";', "why": "w", "trigger": "t", "fix": "f", "rule_refs": ["2.8.3"],
                          "confidence": "已证实", "severity": "high"}]}, fh)
        rp_ = subprocess.run([sys.executable, os.path.join(SCRIPTS, "redteam.py"), "--root", FIXTURE, "--paths", rt_in,
                             "--target-commit", "selftest-commit",
                             "--judgment", os.path.join(tmp, "j2.json"), "--out", os.path.join(tmp, "redteam.md"),
                             "--json", os.path.join(tmp, "redteam.json"), "--quiet"],
                            capture_output=True, text=True)
        if os.environ.get("CODE_AUDIT_DEBUG"):
            print("DEBUG redteam rc=%s err=%s out=%s" % (rp_.returncode, rp_.stderr[-400:], rp_.stdout[-200:]))
        sroot = os.path.join(tmp, "sumdir")
        os.makedirs(sroot, exist_ok=True)
        for name in ("j2.json", "redteam.json", "ep.json"):
            src = os.path.join(tmp, name)
            if os.path.exists(src):
                shutil.copy(src, os.path.join(sroot, {"j2.json": "judgment.json", "ep.json": "endpoint_disposition.json"}.get(name, name)))
        if os.environ.get("CODE_AUDIT_DEBUG"):
            print("DEBUG sroot:", sorted(os.listdir(sroot)), "rt_out:", os.path.exists(os.path.join(tmp, "redteam.json")),
                  "rt_in:", os.path.exists(rt_in), "j2:", os.path.exists(os.path.join(tmp, "j2.json")))
        sm = run("summary_report.py", [sroot], os.path.join(tmp, "sum.json"))
        sev = sm.get("severity_counts", {})
        check("summary 按级别汇总攻击链/Bug/未处置接口", sev.get("high", 0) >= 2 and sev.get("pending", 0) >= 1 and sm.get("items"),
              "实际=%s" % sev)
        check("summary 问题类型取条款问题域", any(x["type"] == "授权与访问控制" and x["kind"] == "攻击链" for x in sm.get("items", [])),
              "实际=%s" % [(x["kind"], x["type"], x["severity"]) for x in sm.get("items", [])])
        ordered = [x["severity"] for x in sm.get("items", [])]
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unrated": 4, "pending": 5}
        check("summary 风险级别从高到低排序", ordered == sorted(ordered, key=lambda s_: rank[s_]))

        tree = os.path.join(tmp, "tree.txt")
        with open(tree, "w", encoding="utf-8") as fh:
            fh.write("[INFO] +- org.springframework.boot:spring-boot-starter-web:jar:3.2.1:compile\n"
                     "[INFO] |  +- org.springframework:spring-core:jar:6.1.4:compile\n"
                     "[INFO] \\- com.alibaba:fastjson:jar:1.2.83:compile\n")
        dt = run("deps_resolve.py", [FIXTURE, "--tree-file", tree], os.path.join(tmp, "deps_tree.json"))
        check("deps tree-file 解析为 done", dt.get("status") == "done")
        check("deps 识别传递依赖", dt.get("stats", {}).get("transitive") == 1, "实际=%s" % dt.get("stats"))
        dt2 = run("deps_resolve.py", [FIXTURE], os.path.join(tmp, "deps_tree_notree.json"))
        check("deps 无 tree/mvn 时显式 not_executed", dt2.get("status") == "not_executed" and bool(dt2.get("reason")))

        nonrepo = os.path.join(tmp, "nonrepo")
        os.makedirs(nonrepo)
        hs0 = run("history_secrets.py", [nonrepo], os.path.join(tmp, "history_secrets.json"))
        check("history 非 git 仓库显式 not_executed", hs0.get("status") == "not_executed")

        if shutil.which("git"):
            repo = os.path.join(tmp, "repo")
            os.makedirs(repo)
            git = lambda *a: subprocess.run(["git", "-C", repo] + list(a), capture_output=True, text=True)
            git("init", "-q")
            git("config", "user.email", "t@t")
            git("config", "user.name", "t")
            with open(os.path.join(repo, "a.properties"), "w", encoding="utf-8") as fh:
                fh.write("sm2.req.private.key=abcdefabcdefabcdefabcdefabcdef12\npassword=SuperSecret123\n")
            git("add", ".")
            git("commit", "-qm", "init")
            with open(os.path.join(repo, "a.properties"), "w", encoding="utf-8") as fh:
                fh.write("# cleaned\n")
            git("commit", "-qam", "clean")
            hs1 = run("history_secrets.py", [repo], os.path.join(tmp, "history_secrets_repo.json"))
            check("history 命中已删除的历史凭据", hs1.get("status") == "done" and hs1.get("stats", {}).get("hits", 0) >= 2,
                  "实际=%s" % hs1.get("stats"))
            snips = " ".join(h.get("snippet", "") for h in hs1.get("hits", []))
            check("history 命中片段已脱敏", "SuperSecret123" not in snips and "[REDACTED]" in snips)

        # ---- 覆盖账本 ----
        cov = run("coverage_matrix.py", [tmp], os.path.join(tmp, "coverage.json"))
        cs = cov.get("stats", {})
        check("coverage 总数 15 类", cs.get("total") == 15, "实际=%s" % cs)
        by_id = {c["id"]: c for c in cov.get("classes", [])}
        check("coverage D13 已覆盖", by_id.get("D13", {}).get("status") == "covered")
        check("coverage D02 已覆盖", by_id.get("D02", {}).get("status") == "covered",
              "实际=%s" % by_id.get("D02", {}).get("status"))
        check("coverage D09 已覆盖", by_id.get("D09", {}).get("status") == "covered",
              "实际=%s" % by_id.get("D09", {}).get("status"))
        check("coverage D14 未全执行时不冒充已覆盖",
              by_id.get("D14", {}).get("status") in ("partial", "not_run"),
              "实际=%s" % by_id.get("D14", {}).get("status"))
    except Exception as exc:
        if os.environ.get("CODE_AUDIT_DEBUG"):
            import traceback
            traceback.print_exc()
        checks.append({"name": "运行异常", "ok": False, "detail": repr(exc)})
        fails.append("运行异常：%r" % (exc,))

    if not args.quiet:
        for c in checks:
            print("[%s] %s%s" % ("PASS" if c["ok"] else "FAIL", c["name"],
                                 ("（%s）" % c["detail"]) if c["detail"] and not c["ok"] else ""))
        print("回归靶场：%d 项检查，%d 通过，%d 失败" % (len(checks), len(checks) - len(fails), len(fails)))
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if not fails and checks else 1


if __name__ == "__main__":
    sys.exit(main())
