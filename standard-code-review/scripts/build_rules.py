#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成代码审计规则库 rules/rules.json。

规则唯一来源：代码编写与安全审计规范.docx（V1.0，2026-12-16）。
本脚本只做「规范条文 -> 结构化数据」的固化，不引入规范外的合规要求。
修改规则后重跑本脚本即可；运行时 audit_engine.py / judge.py 只读 JSON，不 import 本文件。
Python 3.8+ 标准库即可运行。
"""
import json
import os
import sys

SPEC = "代码编写与安全审计规范.docx V1.0"
# 规范 5.2 末段原文：分级应结合数据敏感度与系统等级调整，处理敏感个人信息、重要数据或三级系统的缺陷上调一级。
ESCALATION = "按规范5.2：处理敏感个人信息、重要数据或三级系统的缺陷上调一级"

GB_CLASSES = ["安全功能缺陷", "资源使用安全缺陷", "代码实现安全缺陷", "环境安全缺陷"]


def regex(*patterns):
    return {"strategy": "regex", "patterns": list(patterns)}


def pat(regexp, label, langs=None, globs=None, exclude=None, flags=None):
    d = {"re": regexp, "label": label}
    if langs:
        d["langs"] = langs
    if globs:
        d["globs"] = globs
    if exclude:
        d["exclude"] = exclude
    if flags:
        d["flags"] = flags
    return d


def config(*checks):
    return {"strategy": "config", "checks": list(checks)}


def dependency(note=""):
    return {"strategy": "dependency", "note": note or "复用 lookup_vulns.py / scan_stack.py 产物"}


def manual(note):
    return {"strategy": "manual", "note": note}


RULES = [
    # ---------------- 2.1 输入验证与输出编码 ----------------
    dict(id="R-SEC-2.1.1", clause="2.1.1", title="信任边界外输入白名单校验、服务端执行",
         req="对所有来自信任边界之外的输入进行校验，采用白名单方式，在服务端执行，不得仅依赖客户端校验。",
         refs=["GB/T 38674 输出净化要求", "OWASP ASVS V1、V2", "OWASP Top 10 2025 A05 注入"],
         level="L1", auto="SEMI", domain="输入验证与输出编码", gb="安全功能缺陷",
         top10=["A05"], asvs=["V1", "V2"], sev="high",
         det=manual("核对服务端是否有白名单校验；客户端校验不作为通过依据"),
         ev=["输入点清单", "服务端校验代码位置", "白名单规则"],
         na="该输入源完全位于信任边界内（须写理由）"),
    dict(id="R-SEC-2.1.2", clause="2.1.2", title="校验前只解码/转义一次",
         req="输入在校验前只解码或转义为规范形式一次，且在进一步处理之前完成；不得在校验或净化之后再次解码。",
         refs=["OWASP ASVS V1.1.1"], level="L2", auto="SEMI", domain="输入验证与输出编码",
         gb="安全功能缺陷", top10=["A05"], asvs=["V1"], sev="medium",
         det=manual("核对解码/转义与校验的先后顺序，核查二次解码"),
         ev=["校验函数代码位置", "解码调用顺序"], na="无跨信任边界解码逻辑"),
    dict(id="R-SEC-2.1.3", clause="2.1.3", title="输出编码按上下文、最后一步执行",
         req="输出编码在交给目标解释器之前的最后一步执行，或由解释器自身完成；按 HTML 元素、HTML 属性、HTML 注释、CSS、HTTP 头字段等上下文采用对应编码。",
         refs=["OWASP ASVS V1.1.2、V1.2.1"], level="L1", auto="SEMI", domain="输入验证与输出编码",
         gb="安全功能缺陷", top10=["A05"], asvs=["V1"], sev="high",
         det=manual("核对各输出上下文是否使用对应编码器（模板引擎自动转义视为解释器完成）"),
         ev=["模板/渲染代码位置", "编码器配置"], na="无用户可控数据输出到解释器"),
    dict(id="R-SEC-2.1.4", clause="2.1.4", title="SQL/XML/LDAP/命令参数化，禁止拼接",
         req="对 SQL、XML、LDAP 查询语句及操作系统命令中的危险字符进行语义净化，优先使用参数化查询，禁止拼接构造；避免命令执行，无法避免时对用户输入严格过滤。",
         refs=["GB/T 38674", "OWASP Top 10 2025 A05"], level="L1", auto="AUTO", domain="输入验证与输出编码",
         gb="安全功能缺陷", top10=["A05"], asvs=["V1", "V2"], sev="high",
         det=regex(
             pat(r"(?i)(execute|executemany|raw|query|find)\s*\(\s*(f[\"']|[\"'][^\"']*[\"']\s*\+|[\"']\s*%|['\"].*\{)",
                 "SQL/查询字符串拼接执行", langs=["python"], globs=["*.py"]),
             pat(r"(sql|query|stmt)\s*=\s*(f?[\"']).*\2\s*\+|f[\"'][^\"']*\{[^\}]*\}",
                 "SQL 查询字符串由拼接/f-string 构造（需人工确认是否参数化）",
                 langs=["python", "javascript", "typescript", "java", "csharp"]),
             pat(r"(?i)(Statement|createStatement)\b|\.execute\s*\(\s*[\"'][^\"']*[\"']\s*\+",
                 "Java Statement 拼接查询", langs=["java"], globs=["*.java"]),
             pat(r"(?i)(Runtime\.getRuntime\(\)\.exec|ProcessBuilder)",
                 "命令执行调用（需人工确认输入是否可控）", langs=["java"], globs=["*.java"]),
             pat(r"(?i)(os\.system|subprocess\.(call|run|Popen)|child_process\.(exec|spawn))",
                 "系统命令执行（需人工确认输入是否可控）", langs=["python", "javascript", "typescript"]),
         ),
         ev=["命中文件:行号", "拼接片段", "对应参数化改写建议"],
         na="无外部输入进入查询/命令构造"),
    dict(id="R-SEC-2.1.5", clause="2.1.5", title="禁止重定向到用户可控不可信站点",
         req="禁止将 URL 重定向到用户可控的不可信站点。",
         refs=["GB/T 38674"], level="L2", auto="SEMI", domain="输入验证与输出编码",
         gb="安全功能缺陷", top10=["A01"], asvs=["V1"], sev="medium",
         det=manual("核对重定向目标是否白名单校验，禁止直接取请求参数"),
         ev=["重定向代码位置", "目标白名单"], na="无重定向逻辑"),

    # ---------------- 2.2 业务逻辑与数据校验 ----------------
    dict(id="R-SEC-2.2.1", clause="2.2.1", title="关键业务参数服务端完整性校验",
         req="关键业务参数（价格、数量、账户、订单状态、权限标识）在服务端进行完整性校验，防止关键参数篡改。",
         refs=["GB/T 34944-2017 关键参数篡改", "OWASP ASVS V2"], level="L2", auto="MANUAL",
         domain="业务逻辑与数据校验", gb="安全功能缺陷", top10=["A06"], asvs=["V2"], sev="high",
         det=manual("核对价格/数量/账户/订单状态/权限标识是否服务端重算或校验，不信任客户端传值"),
         ev=["关键参数清单", "服务端校验代码位置"], na="无涉及资金/权限的关键参数"),
    dict(id="R-SEC-2.2.2", clause="2.2.2", title="反序列化防护、敏感数据不入序列化对象",
         req="对序列化数据进行完整性保护或避免反序列化不可信数据；敏感数据不得直接进入可序列化对象。",
         refs=["GB/T 34944-2017 可序列化的类、包含敏感数据", "OWASP Top 10 2025 A08"],
         level="L2", auto="SEMI", domain="业务逻辑与数据校验", gb="代码实现安全缺陷",
         top10=["A08"], asvs=["V2"], sev="high",
         det=regex(
             pat(r"(?i)(pickle\.loads?|yaml\.load\s*\(|ObjectInputStream|readObject|unserialize|JSON\.parse)",
                 "反序列化调用（需人工确认数据源是否可信）"),
             pat(r"(?i)(implements\s+Serializable|@JsonProperty|public\s+\w*(password|secret|token|ssn|idcard)\w*)",
                 "可序列化对象疑似包含敏感字段"),
         ),
         ev=["反序列化位置", "数据源说明", "序列化类字段"], na="无可信边界外的反序列化"),
    dict(id="R-SEC-2.2.3", clause="2.2.3", title="防竞态/越权/重复提交、幂等与并发控制",
         req="业务逻辑须防范竞态条件、越权、重复提交等设计缺陷，重要操作具备幂等性与并发控制。",
         refs=["OWASP Top 10 2025 A06 不安全设计", "OWASP ASVS V2"], level="L2", auto="MANUAL",
         domain="业务逻辑与数据校验", gb="安全功能缺陷", top10=["A06"], asvs=["V2"], sev="high",
         det=manual("核对重要操作是否有幂等键/锁/事务与越权归属校验"),
         ev=["重要操作清单", "幂等/并发控制实现"], na="无状态变更类重要操作"),

    # ---------------- 2.3 Web 前端与 API 安全 ----------------
    dict(id="R-SEC-2.3.1", clause="2.3.1", title="安全响应头与 CORS 策略",
         req="统一设置安全响应头（Content-Security-Policy、X-Content-Type-Options、X-Frame-Options、Referrer-Policy、HSTS 等），按部署场景配置跨域策略，禁止无条件放行任意来源。",
         refs=["OWASP ASVS V3、V13", "OWASP Top 10 2025 A02 安全配置错误"],
         level="L2", auto="AUTO", domain="Web 前端与 API 安全", gb="环境安全缺陷",
         top10=["A02"], asvs=["V3", "V13"], sev="medium",
         det=config(
             {"key": "has_header", "value": "Content-Security-Policy", "label": "缺少 CSP 响应头"},
             {"key": "has_header", "value": "X-Content-Type-Options", "label": "缺少 X-Content-Type-Options"},
             {"key": "has_header", "value": "X-Frame-Options", "label": "缺少 X-Frame-Options"},
             {"key": "forbid_pattern", "value": r"(Access-Control-Allow-Origin\s*[,:]\s*\*|allowOrigins?\(\s*\"?\*|setAllowedOriginPatterns\(\s*List\.of\(\s*\"\*)",
              "label": "CORS 无条件放行任意来源"},
         ),
         ev=["响应头配置位置", "CORS 配置位置"], na="纯后端非 HTTP 服务（须写理由）"),
    dict(id="R-SEC-2.3.2", clause="2.3.2", title="API 服务端授权、防 IDOR/批量拉取",
         req="API 接口实施服务端授权校验，不得依赖前端隐藏字段或接口路径保密；对接口调用频率、批量拉取、越权访问（IDOR/Broken Object Level Authorization）进行防护。",
         refs=["OWASP ASVS V4", "OWASP Top 10 2025 A01"], level="L1", auto="SEMI",
         domain="Web 前端与 API 安全", gb="安全功能缺陷", top10=["A01"], asvs=["V4"], sev="high",
         det=manual("核对每个对象级接口是否校验归属，是否有频率与批量限制"),
         ev=["接口清单", "对象归属校验代码", "限流配置"], na="无对象级资源接口"),
    dict(id="R-SEC-2.3.3", clause="2.3.3", title="文件上传白名单/路径穿越防护",
         req="文件上传采用白名单限制类型、校验文件内容、限制上传目录权限，禁止上传目录具有执行权限；文件下载与路径访问须校验路径穿越。",
         refs=["GB/T 38674", "OWASP ASVS V5"], level="L1", auto="SEMI",
         domain="Web 前端与 API 安全", gb="安全功能缺陷", top10=["A01"], asvs=["V5"], sev="high",
         det=regex(
             pat(r"(?i)(Paths?\.get\([^)]*(param|request|user)|new\s+File\s*\([^)]*(param|request|user)|\.\.\/|\.\.\\\\)",
                 "路径穿越风险点（需人工确认是否规范化校验）"),
         ),
         ev=["上传/下载代码位置", "白名单配置", "目录权限"], na="无文件 up/download 功能"),

    # ---------------- 2.4 认证与会话管理 ----------------
    dict(id="R-SEC-2.4.1", clause="2.4.1", title="口令不明文存储、传输加密、禁 GET 传敏感参数",
         req="口令不得明文存储，采用单向散列并加盐，使用抗碰撞算法；认证信息在传输中加密，禁止使用 GET 方法传递敏感参数。",
         refs=["GB/T 38674", "安全编码通用要求"], level="L1", auto="AUTO",
         domain="认证与会话管理", gb="安全功能缺陷", top10=["A07"], asvs=["V6"], sev="high",
         det=regex(
             pat(r"(?i)(password\s*=\s*[\"'][^\"']+[\"']|passwd\s*=\s*[\"']|plaintext|明文密码)",
                 "疑似明文口令赋值"),
             pat(r"(?i)(MD5\s*\(|sha1\s*\(|hashlib\.md5|MessageDigest\.getInstance\(\s*[\"']MD5)",
                 "口令使用弱散列（需人工确认是否用于口令）", langs=["python", "java", "javascript", "typescript", "csharp"]),
         ),
         ev=["命中位置", "口令存储实现"], na="系统无口令认证"),
    dict(id="R-SEC-2.4.2", clause="2.4.2", title="特权账号 MFA、失败锁定告警",
         req="实施多因素认证（MFA）于特权账号与敏感操作；登录失败具备锁定与告警机制，错误信息不泄露账号是否存在。",
         refs=["OWASP ASVS V6", "PCI DSS Req.8"], level="L2", auto="SEMI",
         domain="认证与会话管理", gb="安全功能缺陷", top10=["A07"], asvs=["V6"], sev="high",
         det=manual("核对特权账号/敏感操作是否启用 MFA，失败锁定与错误信息"),
         ev=["MFA 配置", "锁定策略", "错误提示文案"], na="无特权账号与敏感操作"),
    dict(id="R-SEC-2.4.3", clause="2.4.3", title="会话标识安全随机、轮换、Cookie 三属性",
         req="会话标识使用密码学安全随机数生成，登录后轮换；设置合理的会话超时与注销失效；Cookie 设置 Secure、HttpOnly、SameSite 属性；会话不得永不过期。",
         refs=["GB/T 34944-2017 会话永不过期", "OWASP ASVS V7"], level="L1", auto="AUTO",
         domain="认证与会话管理", gb="安全功能缺陷", top10=["A07"], asvs=["V7"], sev="high",
         det=config(
             {"key": "require_all_headers", "value": ["Secure", "HttpOnly", "SameSite"], "label": "Cookie 缺少 Secure/HttpOnly/SameSite 属性"},
         ),
         ev=["会话生成代码", "Cookie 配置", "超时配置"], na="无基于会话的认证"),
    dict(id="R-SEC-2.4.4", clause="2.4.4", title="JWT 签名/有效期/签发者校验、禁 none",
         req="令牌（JWT 等）校验签名、有效期、签发者与受众，禁止接受 none 算法，禁止将敏感信息明文放入令牌载荷。",
         refs=["OWASP ASVS V9"], level="L2", auto="SEMI", domain="认证与会话管理",
         gb="安全功能缺陷", top10=["A07"], asvs=["V9"], sev="high",
         det=manual("核对 JWT 校验签名/exp/iss/aud，禁用 none，载荷不含敏感明文"),
         ev=["JWT 校验代码", "载荷字段"], na="不使用自包含令牌"),

    # ---------------- 2.5 授权与访问控制 ----------------
    dict(id="R-SEC-2.5.1", clause="2.5.1", title="默认拒绝、最小权限、服务端判定",
         req="默认拒绝，按最小权限原则授权；所有受限资源在服务端做访问判定，不得仅在界面层控制。",
         refs=["GB/T 38674 最小权限", "OWASP ASVS V8", "OWASP Top 10 2025 A01"],
         level="L1", auto="SEMI", domain="授权与访问控制", gb="安全功能缺陷",
         top10=["A01"], asvs=["V8"], sev="high",
         det=manual("核对受限资源是否有服务端授权判定，默认策略是否拒绝"),
         ev=["权限模型", "服务端判定代码位置"], na="无受限资源"),
    dict(id="R-SEC-2.5.2", clause="2.5.2", title="垂直/水平越权防护、对象归属校验",
         req="垂直越权与水平越权均须防护；用户只能访问其权限范围内的对象与数据，直接引用对象标识符时校验归属。",
         refs=["OWASP ASVS V8", "OWASP Top 10 2025 A01"], level="L1", auto="SEMI",
         domain="授权与访问控制", gb="安全功能缺陷", top10=["A01"], asvs=["V8"], sev="high",
         det=manual("核对按 ID 访问的对象是否校验归属，低权限是否可访问高权限功能"),
         ev=["对象访问接口", "归属校验代码"], na="无对象标识符访问"),

    # ---------------- 2.6 密码学应用 ----------------
    dict(id="R-SEC-2.6.1", clause="2.6.1", title="敏感数据加密、禁弱算法",
         req="敏感数据存储与传输加密；采用标准、现行的算法、协议与密钥长度，禁止使用已被破解或弱算法（如 MD5、SHA-1、DES、RC4 用于安全场景）。",
         refs=["GB/T 38674", "密码法第二十七条", "OWASP Top 10 2025 A04"],
         level="L1", auto="AUTO", domain="密码学应用", gb="安全功能缺陷",
         top10=["A04"], asvs=["V11"], sev="high",
         det=regex(
             pat(r"(?i)\b(MD5|SHA-?1|DES|RC4|3DES)\b", "使用弱算法（需人工确认是否用于安全场景）"),
         ),
         ev=["命中位置", "算法用途说明"], na="无密码学使用"),
    dict(id="R-SEC-2.6.2", clause="2.6.2", title="禁止硬编码密钥/口令/私钥",
         req="禁止硬编码密钥、口令、证书私钥于源代码或配置文件；密钥须有生成、分发、存储、轮换、销毁的生命周期管理。",
         refs=["GB/T 38674 禁止硬编码密钥", "商业银行 API 安全管理规范"],
         level="L1", auto="AUTO", domain="密码学应用", gb="环境安全缺陷",
         top10=["A02"], asvs=["V11", "V12"], sev="high",
         det=regex(
             pat(r"(?i)(private[_-]?key|secret[_-]?key|api[_-]?key|access[_-]?token|password|passwd|appsecret)\s*[:=]\s*[\"'][A-Za-z0-9+/=_\-]{12,}[\"']",
                 "疑似硬编码凭据（高熵长串）"),
             # properties/yaml/env：键名可含点号（如 sm2.req.private.key），值可不加引号
             pat(r"(?i)((?:private|secret|api|app)[._-]?key|access[._-]?token|password|passwd|appsecret)\s*[:=]\s*[\"']?[A-Za-z0-9+/=_\-]{16,}",
                 "配置文件疑似硬编码凭据（高熵/长串，需人工确认）",
                 globs=["*.properties", "*.yml", "*.yaml", "*.env", "*.ini", "*.cfg", "*.conf", "*.xml", "*.json"]),
             pat(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "硬编码私钥"),
         ),
         ev=["命中文件:行号（凭据脱敏）", "密钥管理方案"],
         na="值为占位符/测试夹具且已脱敏（须写理由）"),
    dict(id="R-SEC-2.6.3", clause="2.6.3", title="密码学安全随机数、禁可预测种子",
         req="使用密码学安全随机数生成器；避免可预测种子（进程 ID、系统时间当前值）；避免将弱伪随机数用于加密场景。",
         refs=["GB/T 38674"], level="L2", auto="AUTO", domain="密码学应用",
         gb="安全功能缺陷", top10=["A04"], asvs=["V11"], sev="medium",
         det=regex(
             pat(r"(?i)(Random\s*\(|random\.Random\s*\(|Math\.random\s*\(|rand\s*\(|srand\s*\()",
                 "弱伪随机数（需人工确认是否用于安全场景）"),
             pat(r"(?i)(setSeed\s*\([^)]*(currentTimeMillis|pid|getpid|Date)|random\.seed\s*\(\s*time)",
                 "使用可预测种子"),
         ),
         ev=["命中位置", "随机源用途"], na="无安全场景随机数"),
    dict(id="R-SEC-2.6.4", clause="2.6.4", title="商密算法 SM2/3/4 与密评条件",
         req="涉及商用密码且属于关基或金融场景的，使用符合国家要求的商用密码算法（如 SM2/SM3/SM4），并具备通过商用密码应用安全性评估（密评）的条件；安全测试报告应包含密码应用安全性测试相关内容。",
         refs=["密码法第二十七条", "JR/T 0071 §8.1.9.7 b)", "密评要求"],
         level="L2", auto="SEMI", domain="密码学应用", gb="安全功能缺陷",
         top10=["A04"], asvs=["V11"], sev="high",
         det=manual("仅关基/金融场景适用：核对是否使用 SM2/SM3/SM4、是否具备密评条件"),
         ev=["商用密码算法清单", "密评相关材料"], na="非关基/金融场景且不涉及商用密码"),
    dict(id="R-SEC-2.6.5", clause="2.6.5", title="TLS 1.2+ 与证书校验",
         req="传输层强制 TLS 1.2 及以上，校验证书与信任链，禁用不安全协议与套件。",
         refs=["OWASP ASVS V12", "PCI DSS Req.4"], level="L1", auto="AUTO",
         domain="密码学应用", gb="环境安全缺陷", top10=["A02"], asvs=["V12"], sev="high",
         det=regex(
             pat(r"(?i)(SSLv2|SSLv3|TLSv1(?:\.0|\.1)?\b|TLS_VERSION\s*=\s*1|ssl_protocols\s+[^;]*SSLv3|minVersion\s*[:=]\s*['\"]?TLSv1['\"]?)",
                 "启用不安全 TLS/SSL 版本"),
             pat(r"(?i)(InsecureSkipVerify|verify\s*=\s*false|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllX509TrustManager)",
                 "禁用证书校验"),
         ),
         ev=["命中位置", "TLS 配置"], na="无对外传输层配置"),

    # ---------------- 2.7 数据保护与个人信息 ----------------
    dict(id="R-SEC-2.7.1", clause="2.7.1", title="敏感数据范围与信任边界",
         req="明确应用中的敏感数据、隐私数据范围及有权访问的用户范围，划定信任边界，禁止敏感数据跨越信任边界。",
         refs=["GB/T 38674", "个人信息保护法第二十八条"], level="L1", auto="MANUAL",
         domain="数据保护与个人信息", gb="安全功能缺陷", top10=["A02"], asvs=["V14"], sev="high",
         det=manual("核对敏感数据清单、授权范围与信任边界划分"),
         ev=["敏感数据分类清单", "信任边界说明"], na="不处理敏感/隐私数据"),
    dict(id="R-SEC-2.7.2", clause="2.7.2", title="个人信息分类、加密/去标识化",
         req="对个人信息实行分类管理，采取加密、去标识化等技术措施；敏感个人信息（生物识别、医疗健康、金融账户、行踪轨迹、不满14周岁未成年人信息等）在严格保护措施下处理。",
         refs=["个人信息保护法第五十一条、第二十八条"], level="L2", auto="MANUAL",
         domain="数据保护与个人信息", gb="安全功能缺陷", top10=["A02"], asvs=["V14"], sev="high",
         det=manual("核对个人信息分类、加密/去标识化措施，敏感个人信息加强保护"),
         ev=["分类分级表", "加密/去标识化实现"], na="不处理个人信息"),
    dict(id="R-SEC-2.7.3", clause="2.7.3", title="日志不记录明文口令/完整卡号/身份证号",
         req="合理确定个人信息处理的操作权限，减少对敏感数据的非必要访问；日志中不得记录明文口令、完整卡号、身份证号等敏感信息，必要的支付账号以部分屏蔽方式记录。",
         refs=["个人信息保护法第五十一条", "商业银行 API 安全管理规范日志要求"],
         level="L1", auto="AUTO", domain="数据保护与个人信息", gb="安全功能缺陷",
         top10=["A09"], asvs=["V16"], sev="high",
         det=regex(
             pat(r"(?i)(log(ger)?\.[a-z]+\([^)]*(password|passwd|pwd|token|secret)|print(ln)?\([^)]*(password|passwd|pwd))",
                 "日志打印疑似敏感字段"),
             pat(r"(?i)\\d{17}[0-9Xx]|\b\d{16,19}\b", "日志中出现疑似身份证号/完整卡号"),
         ),
         ev=["命中文件:行号（值脱敏）", "日志脱敏规则"], na="无日志输出"),
    dict(id="R-SEC-2.7.4", clause="2.7.4", title="高风险场景事前 PIA、代码落实措施",
         req="处理敏感个人信息、自动化决策等高风险场景，事前完成个人信息保护影响评估（PIA），代码层面落实评估结果中的技术措施。",
         refs=["个人信息保护法第五十五条"], level="L2", auto="MANUAL",
         domain="数据保护与个人信息", gb="安全功能缺陷", top10=["A06"], asvs=["V14"], sev="high",
         det=manual("核对是否存在 PIA 报告及代码中落实的技术措施"),
         ev=["PIA 报告", "技术措施对应代码"], na="无高风险个人信息处理场景"),
    dict(id="R-SEC-2.7.5", clause="2.7.5", title="开发/测试/生产分离与脱敏",
         req="开发环境、测试环境与生产环境分离，敏感数据经脱敏后方可在开发或测试中使用。",
         refs=["JR/T 0071 §7.1.9.4 a)、§8.1.9.4 a)"], level="L1", auto="SEMI",
         domain="数据保护与个人信息", gb="环境安全缺陷", top10=["A02"], asvs=["V14"], sev="high",
         det=manual("核对环境隔离配置与测试数据脱敏；检查仓库内是否有生产敏感数据样本"),
         ev=["环境配置", "测试数据脱敏证据"], na="非多环境部署项目（须写理由）"),

    # ---------------- 2.8 安全编码与架构 ----------------
    dict(id="R-SEC-2.8.1", clause="2.8.1", title="制定并遵循代码编写安全规范",
         req="制定并遵循组织的《代码编写安全规范》（即本规范），开发人员照规编写；代码编写规范应覆盖输入验证、输出编码、认证、会话、授权、密码学、错误处理、数据保护等主题。",
         refs=["JR/T 0071 §8.1.9.4 d)", "GB/T 22239"], level="L1", auto="MANUAL",
         domain="安全编码与架构", gb="环境安全缺陷", top10=["A02"], asvs=["V15"], sev="medium",
         det=manual("核对项目是否有遵循的编码安全规范（本规范即可作为依据）"),
         ev=["项目编码规范文件", "培训/评审记录"], na="—"),
    dict(id="R-SEC-2.8.2", clause="2.8.2", title="资源使用安全、C/C++ 禁不安全函数",
         req="对内存、数据库、文件、网络等资源的使用进行安全管理，防止缓冲区溢出、资源泄漏、数据库连接未释放、文件句柄未关闭等问题；C/C++ 避免使用已知不安全的字符串与内存函数。",
         refs=["GB/T 39412 资源使用安全缺陷", "GB/T 34943-2017"], level="L2", auto="AUTO",
         domain="安全编码与架构", gb="资源使用安全缺陷", top10=["A06"], asvs=["V15"], sev="high",
         det=regex(
             pat(r"(?i)\b(strcpy|strcat|sprintf|gets|scanf\s*\([^)]*%s|memcpy\s*\([^,]+,[^,]+,\s*sizeof)",
                 "C/C++ 不安全字符串/内存函数", langs=["c", "cpp"], globs=["*.c", "*.cpp", "*.cc", "*.h", "*.hpp"]),
         ),
         ev=["命中文件:行号", "资源释放检查"], na="非 C/C++ 项目或未使用相关函数"),
    dict(id="R-SEC-2.8.3", clause="2.8.3", title="并发同步、异常不暴露堆栈",
         req="并发与共享数据访问具备同步控制，避免竞态、死锁；异常处理不暴露堆栈跟踪与系统内部信息。",
         refs=["GB/T 39412 代码实现安全缺陷", "OWASP Top 10 2025 A10"],
         level="L2", auto="SEMI", domain="安全编码与架构", gb="代码实现安全缺陷",
         top10=["A10"], asvs=["V15", "V16"], sev="medium",
         det=regex(
             pat(r"(?i)(printStackTrace\s*\(|ex\.printStackTrace|Error\.render|traceback\.print_exc)",
                 "异常堆栈可能输出到响应（需人工确认）"),
         ),
         ev=["异常处理代码", "并发控制实现"], na="无并发与异常外泄路径"),
    dict(id="R-SEC-2.8.4", clause="2.8.4", title="无调试代码/后门/逻辑炸弹/外链",
         req="代码中不得残留调试代码、后门、逻辑炸弹、恶意程序或无关外链；程序资源库的修改、更新、发布须授权批准并严格版本控制。",
         refs=["JR/T 0071 §7.1.9.4 c)、§8.1.9.4 g)", "移动互联网应用程序生命周期安全管理指南 6.2.4"],
         level="L1", auto="AUTO", domain="安全编码与架构", gb="环境安全缺陷",
         top10=["A03"], asvs=["V15"], sev="high",
         det=regex(
             pat(r"(?i)(TODO|FIXME|HACK|XXX).{0,40}(debug|后门|test\s*account|hardcoded)",
                 "疑似调试残留标记"),
             pat(r"(?i)(eval\s*\(|exec\s*\(|atob\s*\(|new\s+Function\s*\().{0,60}(request|param|input|user)",
                 "动态执行外部输入（需人工确认）"),
             pat(r"(?i)(backdoor|logic\s*bomb|恶意)", "可疑关键字"),
         ),
         ev=["命中文件:行号", "人工研判结论"], na="无命中且经人工确认"),

    # ---------------- 2.9 安全日志与错误处理 ----------------
    dict(id="R-SEC-2.9.1", clause="2.9.1", title="安全事件日志可追溯、留存≥6个月",
         req="记录必要的认证、授权、关键业务与安全事件日志，日志内容具备可追溯性；留存期限满足网络安全法不少于六个月的要求。",
         refs=["网络安全法第二十三条", "OWASP ASVS V16"], level="L1", auto="SEMI",
         domain="安全日志与错误处理", gb="安全功能缺陷", top10=["A09"], asvs=["V16"], sev="high",
         det=manual("核对认证/授权/关键业务日志及留存策略（≥6个月）"),
         ev=["日志点位清单", "留存策略配置"], na="—"),
    dict(id="R-SEC-2.9.2", clause="2.9.2", title="日志集中防篡改、异常监测告警",
         req="日志集中管理、防篡改，不记录敏感信息；对登录失败、权限提升、越权访问等异常行为具备监测与告警能力。",
         refs=["OWASP Top 10 2025 A09", "PCI DSS Req.10"], level="L2", auto="MANUAL",
         domain="安全日志与错误处理", gb="安全功能缺陷", top10=["A09"], asvs=["V16"], sev="medium",
         det=manual("核对日志集中管理/防篡改与异常告警能力（多为运维配置，需人工）"),
         ev=["日志平台配置", "告警规则"], na="—"),
    dict(id="R-SEC-2.9.3", clause="2.9.3", title="错误信息不泄露堆栈/DB 结构/版本",
         req="错误信息对用户友好、对内部可诊断，但不向客户端泄露堆栈、数据库结构、版本号等敏感细节。",
         refs=["OWASP Top 10 2025 A10"], level="L1", auto="AUTO",
         domain="安全日志与错误处理", gb="代码实现安全缺陷", top10=["A10"], asvs=["V16"], sev="medium",
         det=regex(
             pat(r"(?i)(response\.(getWriter|write)\s*\([^)]*(e\.getMessage|ex\.getMessage|stackTrace)|sendError\s*\([^)]*(e|ex|err)\b|res\.send\([^)]*err)",
                 "异常信息直接写入响应"),
         ),
         ev=["命中文件:行号", "错误处理配置"], na="无对外错误响应"),

    # ---------------- 2.10 第三方组件与供应链 ----------------
    dict(id="R-SEC-2.10.1", clause="2.10.1", title="SBOM、漏洞组件不引入、及时升级",
         req="建立第三方组件与开源软件清单（SBOM），对其安全性进行评估，不引入存在已知漏洞或不可接受风险的组件，及时升级存在漏洞的版本。",
         refs=["GB/T 43698-2024", "GB/T 38674 第三方组件评估", "OWASP Top 10 2025 A03"],
         level="L1", auto="AUTO", domain="第三方组件与供应链", gb="环境安全缺陷",
         top10=["A03"], asvs=["V15"], sev="high",
         det=dependency("输入 scan_stack.py 清单 + lookup_vulns.py 结果；有 CRITICAL/HIGH 漏洞且无修复说明即不符合"),
         ev=["SBOM 清单", "OSV 漏洞报告", "升级记录"], na="无第三方组件"),
    dict(id="R-SEC-2.10.2", clause="2.10.2", title="第三方代码权限管理、不热更新、交付前恶检",
         req="对第三方与开源代码实施权限管理，不热更新代码；软件交付前检测其中可能存在的恶意代码。",
         refs=["移动互联网应用程序生命周期安全管理指南 6.2.4", "JR/T 0071 §7.1.9.5 a)、§8.1.9.5 a)"],
         level="L1", auto="SEMI", domain="第三方组件与供应链", gb="环境安全缺陷",
         top10=["A03"], asvs=["V15"], sev="high",
         det=manual("核对是否存在热更新机制、第三方代码权限与交付前恶检记录"),
         ev=["热更新检查", "恶检报告"], na="无第三方代码引入"),
    dict(id="R-SEC-2.10.3", clause="2.10.3", title="自动化漏洞比对与静态分析、外包源码后门审查",
         req="使用自动化工具对依赖进行已知漏洞库比对与静态分析；外包软件交付时要求提供源代码并审查后门与隐蔽信道。",
         refs=["GB/T 43698-2024", "JR/T 0071 §8.1.9.5 c)"], level="L2", auto="MANUAL",
         domain="第三方组件与供应链", gb="环境安全缺陷", top10=["A03"], asvs=["V15"], sev="medium",
         det=manual("核对 SAST/SCA 工具覆盖与外包源码后门/隐蔽信道审查记录"),
         ev=["SAST/SCA 报告", "外包源码审查记录"], na="无外包软件"),

    # ---------------- 2.11 语言与领域专项 ----------------
    dict(id="R-SEC-2.11.1", clause="2.11.1", title="C/C++ 缓冲区溢出等排查",
         req="C/C++ 项目参照 GB/T 34943-2017 排查缓冲区溢出、内存越界、格式化字符串等漏洞。",
         refs=["GB/T 34943-2017"], level="L2", auto="AUTO",
         domain="语言与领域专项", gb="资源使用安全缺陷", top10=["A06"], asvs=["V15"], sev="high",
         det=regex(
             pat(r"(?i)\b(gets|strcpy|strcat|sprintf|vsprintf|scanf\s*\([^)]*%s)\b|printf\s*\([^,)]*(input|argv|param)",
                 "C/C++ 缓冲区/格式化字符串风险", langs=["c", "cpp"], globs=["*.c", "*.cpp", "*.cc", "*.h", "*.hpp"]),
         ),
         ev=["命中文件:行号"], na="非 C/C++ 项目"),
    dict(id="R-SEC-2.11.2", clause="2.11.2", title="Java 九大类漏洞排查（GB/T 34944）",
         req="Java 项目参照 GB/T 34944-2017 排查九大类 44 类漏洞，重点包括可序列化类、包含敏感数据、会话永不过期、关键参数篡改。",
         refs=["GB/T 34944-2017"], level="L2", auto="SEMI",
         domain="语言与领域专项", gb="代码实现安全缺陷", top10=["A08"], asvs=["V15"], sev="medium",
         det=manual("Java 项目逐项核对 GB/T 34944 重点类；本工具覆盖的自动项由 2.2.2/2.4.3/2.2.1 提供初筛"),
         ev=["Java 专项检查表"], na="非 Java 项目"),
    dict(id="R-SEC-2.11.3", clause="2.11.3", title="C# 源码漏洞测试（GB/T 34946）",
         req="C# 项目参照 GB/T 34946-2017 执行源代码漏洞测试。",
         refs=["GB/T 34946-2017"], level="L2", auto="SEMI",
         domain="语言与领域专项", gb="代码实现安全缺陷", top10=["A06"], asvs=["V15"], sev="medium",
         det=manual("C# 项目按 GB/T 34946 走查；本工具自动项由通用规则提供初筛"),
         ev=["C# 专项检查表"], na="非 C# 项目"),
    dict(id="R-SEC-2.11.4", clause="2.11.4", title="网银/移动金融客户端源码审计与 SDK 防护",
         req="网上银行、移动金融类客户端程序须进行源代码审计，排除基础漏洞后方可上线；客户端 SDK 具备静态逆向分析与动态调试防护能力；私钥、AppSecret 不以明文写入代码或本地配置文件。",
         refs=["JR/T 0068-2020", "商业银行应用程序接口安全管理规范"],
         level="L2", auto="SEMI", domain="语言与领域专项", gb="环境安全缺陷",
         top10=["A02"], asvs=["V11"], sev="high",
         det=manual("仅网银/移动金融客户端适用：核对源码审计、SDK 防护、私钥/AppSecret 明文"),
         ev=["源码审计报告", "SDK 防护说明", "密钥检查"], na="非网银/移动金融客户端"),
]


# 规范 6.2 原文：强制性法律法规与等级保护要求不得豁免；涉及个人信息、重要数据、密钥与密码应用的控制项不得豁免。
# 不可豁免（红线）只按 6.2 列举的类别取，不按「看起来严重」自造红线。
NON_WAIVABLE_CLAUSES = {
    "2.4.1",                                    # 口令/凭据存储（密钥与密码应用）
    "2.6.1", "2.6.2", "2.6.3", "2.6.4", "2.6.5",  # 密钥与密码应用
    "2.7.1", "2.7.2", "2.7.3", "2.7.4", "2.7.5",  # 个人信息、重要数据
    "2.8.1", "2.8.4",                           # JR/T 0071、GB/T 22239 等保强制项
    "2.9.1",                                    # 网络安全法第二十三条（日志留存）
    "2.10.2",                                   # JR/T 0071 §7.1.9.5 a) 强制（不热更新、交付前恶检）
    "2.11.4",                                   # JR/T 0068 强制（客户端私钥/AppSecret 不得明文）
}


def fill(r):
    r = dict(r)
    r.setdefault("source_ref", r.pop("refs", []))
    r["source_clause"] = r["clause"]
    r["spec"] = SPEC
    r["escalation"] = ESCALATION
    r["waivable"] = r["clause"] not in NON_WAIVABLE_CLAUSES
    r.setdefault("ev", [])
    r.setdefault("na", "—")
    r.setdefault("det", manual("人工判定"))
    # 证据与结论分离：只记位置+事实；判定条件见 judgment/pa
    r["judgment"] = {
        "pass": "未发现符合 fail 条件的事实，且证据完整",
        "fail": "命中检测项且人工确认为真实缺陷",
        "na": r.pop("na"),
    }
    r["evidence_required"] = r.pop("ev")
    r.pop("refs", None)
    return r


def main():
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules")
    os.makedirs(out_dir, exist_ok=True)
    rules = [fill(r) for r in RULES]

    # 自检：条款号唯一、21+20=41、依据非空、AUTO 必须有可执行策略
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids)), "rule id 重复"
    assert len(rules) == 41, "规范要求 41 条编写要求，当前 %d" % len(rules)
    for r in rules:
        assert r["source_ref"], "%s 缺依据" % r["id"]
        assert r["gb"] in GB_CLASSES, "%s gb 分类非法" % r["id"]
        if r["auto"] == "AUTO":
            assert r["det"]["strategy"] in ("regex", "config", "dependency"), "%s AUTO 无可Exec策略" % r["id"]

    lvl = {}
    auto = {}
    for r in rules:
        lvl[r["level"]] = lvl.get(r["level"], 0) + 1
        auto[r["auto"]] = auto.get(r["auto"], 0) + 1

    doc = {
        "meta": {
            "name": "代码安全审计规则库",
            "version": "1.0.0",
            "spec_source": SPEC,
            "note": "规则唯一来源为规范 DOCX；AUTO 命中仅为初筛，不构成审计结论（规范3.2）。",
            "level_policy": "L1=所有应用；L2=敏感数据/资金/身份/核心流程；L3=关基/高价值/强对抗（规范附录二）",
            "counts": {"total": len(rules), "by_level": lvl, "by_automation": auto},
        },
        "rules": rules,
    }
    out = os.path.join(out_dir, "rules.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    print("written:", out)
    print("rules:", len(rules), "by_level:", lvl, "by_automation:", auto)


if __name__ == "__main__":
    main()
