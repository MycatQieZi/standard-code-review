#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""网关 / WAF 配置证据接入（P2 · 源码外证据）。

鉴权覆盖分析只能看源码；「匿名接口是否真的对公网开放」「网关侧有没有统一鉴权/限流/WAF」需要部署证据。
本脚本在项目目录中查找网关/WAF 配置线索并抽取特征：
- nginx：location / proxy_pass / auth_request / limit_req / allow·deny
- Spring Cloud Gateway / Zuul：routes / predicates / filters（如 StripPrefix、TokenFilter）
- APISIX / Kong：yaml 中的 jwt-auth、key-auth、rate-limiting、plugins
- WAF：ModSecurity SecRule、自定义 WAF 规则文件

找不到任何配置时输出 `evidence=0` 并明确声明「匿名入口对外可达性不可判，需部署侧提供证据」。
输出：gateway.json / gateway.md；只读、零依赖，Python 3.8+。
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", "vendor", ".rebel", ".audit",
             ".idea", "out", "bin", "obj", "__pycache__", ".venv", "venv"}
CONF_EXT = (".conf", ".yml", ".yaml", ".properties", ".json", ".cfg", ".ini")

NGINX_RULES = [
    ("nginx.location", re.compile(r"^\s*location\s+([^\s{]+)", re.M)),
    ("nginx.proxy_pass", re.compile(r"^\s*proxy_pass\s+([^;]+);", re.M)),
    ("nginx.auth_request", re.compile(r"^\s*auth_request\s+([^;]+);", re.M)),
    ("nginx.limit_req", re.compile(r"^\s*limit_req(_zone)?\s+([^;]+);", re.M)),
    ("nginx.allow_deny", re.compile(r"^\s*(?:allow|deny)\s+([^;]+);", re.M)),
]
GATEWAY_RULES = [
    ("gateway.route", re.compile(r"(?i)^\s*-?\s*(?:uri|predicates|routes)\s*:")),
    ("gateway.strip_prefix", re.compile(r"(?i)StripPrefix|RewritePath")),
    ("gateway.auth_filter", re.compile(r"(?i)TokenFilter|AuthFilter|Jwt|Authentication|Authorize|VerifyToken|SignatureFilter")),
    ("gateway.rate_limit", re.compile(r"(?i)RequestRateLimiter|RateLimiter|limit_req|rate-limiting")),
    ("gateway.cors", re.compile(r"(?i)allowedOrigins|corsConfigurations|addAllowedOriginPattern")),
]
WAF_RULES = [
    ("waf.secrule", re.compile(r"(?m)^\s*SecRule\b")),
    ("waf.rule_block", re.compile(r"(?i)sql_injection|xss|command_injection|waf_rule|SecRuleEngine")),
]


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def iter_conf(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            low = fn.lower()
            if low.endswith(CONF_EXT) or "nginx" in low or "waf" in low or "gateway" in low or "apisix" in low or "kong" in low:
                p = os.path.join(dirpath, fn)
                try:
                    if os.path.getsize(p) > 1_500_000:
                        continue
                except OSError:
                    continue
                yield p


def scan(root):
    evidences, by_kind = [], {}
    files_scanned = 0
    for p in iter_conf(root):
        try:
            t = open(p, "r", encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        files_scanned += 1
        rp = os.path.relpath(p, root).replace("\\", "/")
        low = os.path.basename(p).lower()
        text_low = t.lower()

        # 判定文件类型
        kinds = []
        if low.endswith(".conf") or "nginx" in low or "proxy_pass" in t:
            if re.search(r"(?m)^\s*(?:location|proxy_pass|auth_request|limit_req|server\s*\{)\b", t) or "nginx" in low:
                kinds.append("nginx")
        if "spring" in text_low and ("gateway" in text_low or "zuul" in text_low) and low.endswith((".yml", ".yaml", ".properties")):
            kinds.append("spring-cloud-gateway")
        if low.endswith((".yml", ".yaml")) and ("apisix" in text_low or "kong" in text_low or "plugins:" in text_low and "route" in text_low):
            kinds.append("apisix/kong")
        if "secrule" in text_low or "modsecurity" in text_low or "waf" in low:
            kinds.append("waf")

        for kind in kinds:
            rules = NGINX_RULES if kind == "nginx" else (WAF_RULES if kind == "waf" else GATEWAY_RULES)
            for tag, rx in rules:
                for m in rx.finditer(t):
                    ln = t.count("\n", 0, m.start()) + 1
                    snip = t.splitlines()[ln - 1].strip()[:160]
                    evidences.append({"kind": kind, "feature": tag, "file": rp, "line": ln, "snippet": snip})
                    by_kind[kind] = by_kind.get(kind, 0) + 1

    features = {}
    for e in evidences:
        features[e["feature"]] = features.get(e["feature"], 0) + 1
    auth_gateway = any(k in features for k in ("nginx.auth_request", "gateway.auth_filter", "waf.secrule"))
    rate_limit = any(k in features for k in ("nginx.limit_req", "gateway.rate_limit"))
    routes = [e for e in evidences if e["feature"] in ("nginx.location", "gateway.route")]
    return {
        "meta": {"root": os.path.abspath(root), "generated_at": utcnow(),
                 "note": "网关/WAF 证据来自项目内配置文件；未找到时不得推断「无鉴权即可公网访问」，需部署侧补充"},
        "stats": {"files_scanned": files_scanned, "evidences": len(evidences), "by_kind": by_kind,
                  "gateway_auth": auth_gateway, "rate_limit": rate_limit, "route_entries": len(routes)},
        "features": features,
        "evidences": evidences[:300],
    }


def main():
    ap = argparse.ArgumentParser(description="网关/WAF 配置证据扫描（只读）")
    ap.add_argument("root")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--md", dest="md_out")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    doc = scan(args.root)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        st = doc["stats"]
        lines = ["# 网关 / WAF 配置证据", "",
                 "- 目录：%s" % doc["meta"]["root"], "- 生成时间：%s" % doc["meta"]["generated_at"],
                 "- 扫描配置文件 %d ｜ 证据 %d 条 ｜ 网关侧鉴权：%s ｜ 限流：%s ｜ 路由条目：%d" % (
                     st["files_scanned"], st["evidences"], "有" if st["gateway_auth"] else "未见",
                     "有" if st["rate_limit"] else "未见", st["route_entries"]), ""]
        if not doc["evidences"]:
            lines += ["> 未发现网关/WAF 配置证据：匿名入口是否对外可达**不可判**，需部署侧提供网关路由与鉴权配置；不得据此认定「可公网访问」或「已受网关保护」。", ""]
        else:
            lines += ["| 类型 | 特征 | 位置 | 配置片段 |", "|---|---|---|---|"]
            for e in doc["evidences"][:120]:
                lines.append("| %s | %s | `%s:%d` | `%s` |" % (
                    e["kind"], e["feature"], e["file"], e["line"], e["snippet"].replace("|", "/")))
            lines.append("")
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
    if not args.quiet:
        st = doc["stats"]
        print("网关/WAF 证据：配置文件 %d ｜ 证据 %d 条 ｜ 网关鉴权 %s ｜ 限流 %s%s" % (
            st["files_scanned"], st["evidences"], "有" if st["gateway_auth"] else "未见",
            "有" if st["rate_limit"] else "未见",
            "（未发现配置，匿名入口对外可达性不可判）" if not doc["evidences"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
