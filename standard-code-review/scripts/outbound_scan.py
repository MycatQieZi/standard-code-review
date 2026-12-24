#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""外部连接清单 / 信任边界盘点（补规则盲区）。

规范 2.7.1 要求明确「敏感数据的范围与信任边界」。静态审计最常漏的就是：
这个应用到底连了哪些外部系统（数据库/缓存/中台/FTP/MQ/第三方接口），走的是不是加密通道，凭据是否随连接串下发。

本脚本只读盘点：
1. 配置与代码中的连接目标：jdbc / http(s) / redis / ftp|sftp / mq / smtp / ldap / mongo / zookeeper
2. 出站客户端使用点：RestTemplate / HttpClient / OkHttp / WebClient / Feign / HttpUtils / URLConnection / Socket / Dubbo / Hessian
3. 对每个目标分类：占位符 / 回环 / 内网地址 / 公网地址 / localhost；是否 TLS；连接串是否内嵌凭据

输出：outbound.json / outbound.md
边界：只产清单，不产判定；连接串里的凭据一律脱敏为 [REDACTED]；零依赖 Python 3.8+。
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from collections import OrderedDict

SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", "vendor", ".rebel", ".audit",
             ".idea", "out", "bin", "obj", "__pycache__", ".venv", "venv"}
CONF_EXT = (".properties", ".yml", ".yaml", ".env", ".ini", ".conf", ".cfg")
CODE_EXT = (".java", ".py", ".js", ".ts", ".go", ".cs", ".kt", ".xml", ".properties", ".yml", ".yaml")

CONN_RULES = [
    ("数据库", re.compile(r"\bjdbc:([a-z0-9]+)(?::[a-z0-9]+)?://([^\s/:?\"']+)(?::(\d+))?([^\s\"']*)", re.I)),
    ("HTTP/HTTPS", re.compile(r"\b(https?)://([A-Za-z0-9.\-_]+)(?::(\d+))?([^\s\"'<>]*)")),
    ("Redis", re.compile(r"(?im)^\s*[\w.\-]*(?:redis[\w.\-]*\.(?:host|url|nodes|address)|spring\.data\.redis\.(?:host|url))\s*[=:]\s*\"?([^\s\"#]+)", re.I)),
    ("FTP/SFTP", re.compile(r"(?im)^\s*[\w.\-]*(?:ftp|sftp)[\w.\-]*\.(?:host|url|address|server)\s*[=:]\s*\"?([^\s\"#]+)", re.I)),
    ("消息队列", re.compile(r"(?im)^\s*[\w.\-]*(?:bootstrap-?servers|namesrv|nameserver|broker-?url|rabbitmq[\w.\-]*\.(?:host|url)|"
                            r"kafka[\w.\-]*\.(?:host|url|servers)|rocketmq[\w.\-]*\.(?:name-?server|namesrv))\s*[=:]\s*\"?([^\s\"#]+)", re.I)),
    ("SMTP/LDAP/Mongo", re.compile(r"(?im)^\s*[\w.\-]*(?:smtp|mail|ldap|mongo(db)?)[\w.\-]*\.(?:host|url|address|servers)\s*[=:]\s*\"?([^\s\"#]+)", re.I)),
]
CLIENT_RE = re.compile(r"\b(RestTemplate|HttpClient|CloseableHttpClient|OkHttpClient|WebClient|FeignClient|Feign|"
                       r"HttpsURLConnection|HttpURLConnection|URLConnection|HttpUtils?|HttpUtil|Unirest|Jsoup|"
                       r"Socket|SSLSocketFactory|HessianProxyFactory|ReferenceConfig|ZkClient|CuratorFramework|JedisPool|LettuceConnectionFactory)\b")
PRIVATE_RE = re.compile(r"^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|localhost$)", re.I)
# RFC 2544 基准测试段 198.18.0.0/15、文档段 192.0.2.0/24 与 203.0.113.0/24、共享地址段 100.64.0.0/10：
# 不是公网可路由地址，常被用作内部/测试环境地址
RESERVED_RE = re.compile(r"^(?:198\.1[89]\.|192\.0\.2\.|203\.0\.113\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)", re.I)
CRED_IN_URL_RE = re.compile(r"://[^/\s:@]+:[^/\s@]+@")


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def classify_host(host):
    if not host:
        return "未知"
    h = host.strip().strip("\"'")
    if "${" in h or "{{" in h or "xxx" in h.lower():
        return "占位符"
    if PRIVATE_RE.match(h):
        return "回环/内网地址"
    if RESERVED_RE.match(h):
        return "保留/测试地址段"
    return "公网地址"


def host_of(raw):
    """从连接目标里抠出主机名（不含凭据）。"""
    raw = (raw or "").strip().strip("\"'").rstrip(",;")
    m = re.match(r"^(?:[a-z]+:(?://)?)(?:[^/@]*@)?([^/:?]+)", raw, re.I)
    return m.group(1) if m else raw.split("/")[0].split(":")[0]


def scan(root):
    conns = OrderedDict()
    clients = {}
    files = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            low = fn.lower()
            if not low.endswith(CONF_EXT + CODE_EXT):
                continue
            p = os.path.join(dirpath, fn)
            if os.path.getsize(p) > 1_500_000:
                continue
            try:
                text = open(p, "r", encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            files += 1
            rp = os.path.relpath(p, root).replace("\\", "/")
            is_conf = low.endswith(CONF_EXT)
            for kind, rx in CONN_RULES:
                if kind == "HTTP/HTTPS" and not (is_conf or low.endswith((".java", ".py", ".js", ".ts", ".go", ".cs", ".kt", ".xml"))):
                    continue
                for m in rx.finditer(text):
                    if kind == "HTTP/HTTPS":
                        scheme, host, port, rest = m.group(1).lower(), m.group(2), m.group(3) or "", m.group(4) or ""
                    elif kind == "数据库":
                        scheme, host, port, rest = "jdbc-" + m.group(1).lower(), m.group(2), m.group(3) or "", m.group(4) or ""
                    else:
                        scheme, host, port, rest = kind.lower(), host_of(m.group(1)), "", m.group(0)
                    # 示例/注释/命名空间不计
                    if any(x in host.lower() for x in ("example", "w3.org", "schemas", "xmlns", "apache.org", "springframework", "mybatis.org", "xmlns")):
                        continue
                    if host.lower() in ("localhost", "127.0.0.1") and not is_conf:
                        continue
                    key = (scheme, host.lower(), port)
                    c = conns.setdefault(key, {"type": kind, "scheme": scheme, "host": host, "port": port,
                                               "host_class": classify_host(host), "occurrences": [],
                                               "tls": scheme in ("https", "ldaps", "sftp", "jdbc") or port == "443",
                                               "cred_in_conn": False})
                    if len(c["occurrences"]) < 6:
                        c["occurrences"].append({"file": rp, "line": text.count("\n", 0, m.start()) + 1})
                    if CRED_IN_URL_RE.search(m.group(0)):
                        c["cred_in_conn"] = True
                    c["tls"] = c["tls"] or scheme in ("https", "ldaps", "sftp") or port == "443"
                    if kind == "数据库":
                        # jdbc 是否带 ssl/sslmode 要求
                        c["tls"] = bool(re.search(r"(?i)ssl|encrypt", rest)) or c["tls"]
            if low.endswith((".java", ".py", ".js", ".ts", ".go", ".cs", ".kt")):
                for m in CLIENT_RE.finditer(text):
                    name = m.group(1)
                    d = clients.setdefault(name, {"count": 0, "files": []})
                    d["count"] += 1
                    if rp not in d["files"] and len(d["files"]) < 5:
                        d["files"].append(rp)
    conns_list = sorted(conns.values(), key=lambda c: (c["type"], c["host"]))
    stats = {
        "files_scanned": files,
        "connections": len(conns_list),
        "by_type": {}, "by_host_class": {},
        "plaintext": sum(1 for c in conns_list if not c["tls"] and c["scheme"].startswith("http")),
        "cred_in_conn": sum(1 for c in conns_list if c["cred_in_conn"]),
        "client_types": len(clients),
    }
    for c in conns_list:
        stats["by_type"][c["type"]] = stats["by_type"].get(c["type"], 0) + 1
        stats["by_host_class"][c["host_class"]] = stats["by_host_class"].get(c["host_class"], 0) + 1
    return {
        "schema": "code-audit/outbound/v1",
        "generated_at": utcnow(),
        "root": os.path.abspath(root),
        "stats": stats,
        "connections": conns_list,
        "clients": [{"name": k, "count": v["count"], "files": v["files"]} for k, v in sorted(clients.items())],
        "boundary": "只读静态盘点；主机分类基于字面量，占位符/环境注入的真实地址以部署环境为准；不产生三态判定",
    }


def to_markdown(doc):
    lines = ["# 外部连接清单 / 信任边界", "",
             "- 目录：`%s`" % doc["root"],
             "- 生成时间：%s" % doc["generated_at"],
             "- 连接目标 %d 个（按类型：%s）" % (doc["stats"]["connections"],
                                             "、".join("%s %d" % kv for kv in sorted(doc["stats"]["by_type"].items())) or "无"),
             "- 主机类别：%s" % ("、".join("%s %d" % kv for kv in sorted(doc["stats"]["by_host_class"].items())) or "无"),
             "- 明文 http 目标：%d ｜ 连接串内嵌凭据：%d" % (doc["stats"]["plaintext"], doc["stats"]["cred_in_conn"]),
             "", "> 本清单用于人工判定 2.7.1（信任边界）、2.6.5（传输加密）、2.6.2（连接串凭据）时提供范围依据；"
             "**不构成判定**。公网地址与明文通道须逐个确认承载数据是否含个人信息/凭据。", ""]
    if doc["connections"]:
        lines += ["| 类型 | 协议 | 主机 | 端口 | 主机类别 | TLS | 内嵌凭据 | 出现位置 |", "|---|---|---|---|---|---|---|---|"]
        for c in doc["connections"]:
            occ = "；".join("`%s:%d`" % (o["file"], o["line"]) for o in c["occurrences"][:3])
            lines.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
                c["type"], c["scheme"], c["host"], c["port"] or "—", c["host_class"],
                "是" if c["tls"] else "**否**", "**是**" if c["cred_in_conn"] else "否", occ))
        lines.append("")
    else:
        lines += ["未发现连接目标（占位符或全部由配置中心注入时会出现此情况，须结合部署环境核对）。", ""]
    if doc["clients"]:
        lines += ["## 出站客户端使用点", "", "| 客户端 | 出现次数 | 文件 |", "|---|---|---|"]
        for cl in doc["clients"]:
            lines.append("| %s | %d | %s |" % (cl["name"], cl["count"], "、".join("`%s`" % f for f in cl["files"][:3])))
        lines.append("")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="外部连接清单 / 信任边界盘点（只读）")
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
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(doc))
    if not args.quiet:
        print("外部连接：%d 个目标（公网 %d，明文 http %d）" % (
            doc["stats"]["connections"], doc["stats"]["by_host_class"].get("公网地址", 0), doc["stats"]["plaintext"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
