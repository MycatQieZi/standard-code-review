#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""机制体检（L3 · 补规则盲区）。

规则库只能匹配「危险写法」，看不到「机制虽然有、但可被绕过/降级/失效」。
本脚本对鉴权与认证/令牌机制做轻量体检，输出 risk / ok / unknown 三态的检查项：

- 验签：密钥来源（是否由请求参数/公开常量充当）、算法可降级、异常分支 fail-open、
        签名比较非常量时间、缺时间戳/nonce 防重放
- 认证：短信/验证码发送缺频控、登录缺失败计数与锁定
- 会话：令牌/验证码随机源是否安全、令牌是否设过期
- 加密实现：分组密码 ECB、静态/全零 IV、口令快速哈希（MD5/SHA1）

边界：只读启发式静态检查，**不产生审计结论**；risk 项须人工复核（可能由上游/网关承接），
ok 项只代表本脚本发现了对应写法，不代表机制整体无缺陷。零依赖，Python 3.8+。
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
BLOCK_KEYWORDS = re.compile(r"\b(return|throw|sendError|setStatus|setStatusCode)\b|\.status\(\s*4\d\d")
SECURE_RANDOM = re.compile(r"SecureRandom|UUID\.randomUUID|ThreadLocalRandom")
SAFE_COMPARE = re.compile(r"MessageDigest\.isEqual|constantTimeEquals|constantTimeCompare")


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


def load_sources(root):
    """使用 ProjectFiles 缓存加载 Java 源文件。"""
    pf = ProjectFiles(root, SKIP_DIRS, code_ext={".java"})
    texts = {}
    for rel_path in pf.java_files():
        # 跳过测试文件
        if "/src/test/" in rel_path.lower():
            continue
        text = pf.get_text(rel_path)
        if text:
            texts[rel_path] = text
    return texts


def strip_comments(s):
    """去掉注释但保留换行与偏移，便于回算行号。"""
    s = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def snippet(text, line, limit=160):
    lines = text.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:limit]
    return ""


def ev(texts, f, line):
    return {"file": f, "line": line, "snippet": snippet(texts[f], line)}


def brace_body(text, open_pos):
    """open_pos 指向 '{'，返回成对花括号内的文本（找不到返回 None）。"""
    if open_pos < 0 or open_pos >= len(text) or text[open_pos] != "{":
        return None
    depth, i, n = 0, open_pos, len(text)
    while i < n:
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i]
        i += 1
    return None


METHOD_RE = re.compile(
    r"(?:(?:public|private|protected|static|final|synchronized|abstract|native)\s+)+"
    r"[\w<>\[\],.?\s]+\s+(\w+)\s*\(([^)]{0,400})\)\s*(?:throws\s+[\w.,\s]+)?\{")


def iter_methods(c_text, name_re):
    """遍历名称匹配 name_re 的方法，产出 (name, params, 声明位置, body)。"""
    for m in METHOD_RE.finditer(c_text):
        name = m.group(1)
        if not name_re.search(name):
            continue
        body = brace_body(c_text, m.end() - 1)
        if body is None:
            continue
        yield name, m.group(2), m.start(), body


def result(cid, name, category, clauses, status, evidence, why, advice):
    return {"id": cid, "name": name, "category": category, "clauses": clauses, "status": status,
            "evidence": evidence, "why": why, "advice": advice}


# ---------------------------------------------------------------- 验签类
def check_sig_key(texts):
    ev_list, callers = [], 0
    for f, t in texts.items():
        c = strip_comments(t)
        callers += len(re.findall(r"\b(get\w*(?:Secret|SignKey|ApiKey|SecretKey)|getSecret)\s*\(", c))
        for name, params, pos, body in iter_methods(c, re.compile(r"^get\w*(?:Secret|SignKey|ApiKey|SecretKey)$|^getSecret$")):
            pnames = [p.strip().split()[-1] for p in params.split(",") if p.strip()]
            rm = re.search(r"return\s+([A-Za-z_][\w.]*)\s*;", body)
            if not rm:
                continue
            expr = rm.group(1)
            body_line = line_of(c, pos)
            ret_line = line_of(c, pos + body.find("return " + expr))
            if expr in pnames or re.fullmatch(r'"[^"]*"', expr):
                ev_list.append(ev(texts, f, body_line))
                if ret_line != body_line:
                    ev_list.append(ev(texts, f, ret_line))
                why = "验签密钥直接取自参数 `%s`（%s 返回 %s）：调用方可用任意值自签，等同无验签" % (
                    expr if expr in pnames else "常量", name, expr)
                return result("SIG-KEY", "验签密钥来源", "验签机制", ["2.2.1", "2.6.2"], "risk", ev_list, why,
                              "密钥应从服务端配置/密钥库读取，按渠道分配高熵密钥；不得由请求参数或公开常量派生")
            ev_list.append(ev(texts, f, body_line))
    if ev_list:
        return result("SIG-KEY", "验签密钥来源", "验签机制", ["2.2.1", "2.6.2"], "ok", ev_list,
                      "密钥来源未发现由参数直接充当（调用点 %d 处，需人工确认来源为配置/密钥库）" % callers,
                      "保持密钥在服务端配置或密钥库中，定期轮换")
    if callers:
        return result("SIG-KEY", "验签密钥来源", "验签机制", ["2.2.1", "2.6.2"], "unknown", [],
                      "发现验签调用但未定位到密钥加载方法，需人工确认密钥来源", "人工核对密钥加载与轮换方式")
    return result("SIG-KEY", "验签密钥来源", "验签机制", ["2.2.1", "2.6.2"], "unknown", [],
                  "未发现验签密钥加载方法（项目可能无验签或由框架承接），需人工确认",
                  "确认是否存在 API 验签；若有，核对其密钥来源")


def check_sig_downgrade(texts):
    ver_ev, alg_ev = [], []
    ver_re = re.compile(r'(?:getHeader|getParameter|getAttribute)\s*\(\s*"(sigVersion|signType|signVersion|algorithm|sigAlg)"\s*\)')
    alg_sel_re = re.compile(r'(?:\.equals\s*\(\s*(?:sigVersion|signType|signVersion|version)\s*\)[^\n]{0,120}?(?:HmacSHA1|"SHA-?1"|SHA1|MD5))'
                            r'|(?:(?:HmacSHA1|"SHA-?1"|SHA1|MD5)[^\n]{0,120}?\.equals\s*\(\s*(?:sigVersion|signType|version)\s*\))'
                            r'|(?:HMAC_SHA1_ALGORITHM|HmacSHA1|MessageDigest\.getInstance\(\s*"MD5")')
    for f, t in texts.items():
        c = strip_comments(t)
        for m in ver_re.finditer(c):
            ver_ev.append((f, line_of(c, m.start())))
        if re.search(r"(?i)sig\w*|sign\w*", c):
            for m in alg_sel_re.finditer(c):
                alg_ev.append((f, line_of(c, m.start())))
    if ver_ev and alg_ev:
        evidence = [ev(texts, f, ln) for f, ln in ver_ev[:2] + alg_ev[:3]]
        return result("SIG-DOWNGRADE", "验签算法可降级", "验签机制", ["2.2.1", "6.1"], "risk", evidence,
                      "签名算法版本由请求参数决定，且弱算法（HmacSHA1/MD5）仍在可选路径中，可被降级攻击",
                      "服务端固定安全算法并拒绝弱算法；版本切换应作为配置项而非请求参数")
    if ver_ev:
        return result("SIG-DOWNGRADE", "验签算法可降级", "验签机制", ["2.2.1", "6.1"], "unknown",
                      [ev(texts, f, ln) for f, ln in ver_ev[:3]],
                      "签名版本/算法取自请求参数，但未发现弱算法分支，需人工确认算法选择逻辑",
                      "确认算法白名单，仅接受 SHA-256 及以上")
    return result("SIG-DOWNGRADE", "验签算法可降级", "验签机制", ["2.2.1", "6.1"], "unknown", [],
                  "未发现由请求参数选择签名算法的逻辑", "人工确认签名算法固定且不弱于 SHA-256/HmacSHA256")


def _files_with_signature(texts):
    out = []
    for f, t in texts.items():
        c = strip_comments(t)
        if re.search(r"\b(clientSig|serverSig|signature|sign)\b", c, re.I) and re.search(r"getHeader\s*\(", c):
            out.append((f, c))
    return out


def check_sig_failopen(texts):
    evidence, risky = [], False
    for f, c in _files_with_signature(texts):
        for m in re.finditer(r"catch\s*\([^)]*\)\s*\{", c):
            body = brace_body(c, m.end() - 1)
            if body is None:
                continue
            if not BLOCK_KEYWORDS.search(body) and re.search(r"\blog\.(error|warn|info|debug)|printStackTrace", body):
                compare = re.search(r"!\s*\w*sig\w*\s*\.equals\s*\(|!\s*\w+\.equals\s*\(\s*\w*[Ss]ig", c)
                if compare:
                    risky = True
                    evidence.append(ev(texts, f, line_of(c, m.start())))
                    evidence.append(ev(texts, f, line_of(c, compare.start())))
    if risky:
        return result("SIG-FAILOPEN", "验签异常分支未阻断（fail-open）", "验签机制", ["2.1.1", "2.2.1"], "risk",
                      evidence[:4],
                      "验签计算抛异常时仅记录日志、未 return/未拒绝请求，后续以空签名比较，可被异常路径绕过",
                      "验签异常必须直接拒绝（401/403）并终止链路；比较前确保签名非空")
    if _files_with_signature(texts):
        return result("SIG-FAILOPEN", "验签异常分支未阻断（fail-open）", "验签机制", ["2.1.1", "2.2.1"], "ok", [],
                      "已检查验签异常分支，未发现仅打日志不阻断的写法", "保持异常路径默认拒绝")
    return result("SIG-FAILOPEN", "验签异常分支未阻断（fail-open）", "验签机制", ["2.1.1", "2.2.1"], "unknown", [],
                  "未发现验签过滤器/比较逻辑", "人工确认验签异常时的处理")


def check_sig_replay(texts):
    ev_list, checked = [], 0
    replay_re = re.compile(r"(?i)timestamp|timeStamp|nonce|signTime|reqTime|expire|replay|防重放|有效期")
    for f, c in _files_with_signature(texts):
        if not re.search(r"\.equals\s*\(|[Ss]ignature", c):
            continue
        checked += 1
        if not replay_re.search(c):
            m = re.search(r"getHeader\s*\(", c)
            ev_list.append(ev(texts, f, line_of(c, m.start()) if m else 1))
    if checked and ev_list:
        return result("SIG-REPLAY", "签名缺时间戳/nonce 防重放", "验签机制", ["2.2.1"], "risk", ev_list[:4],
                      "验签逻辑未校验 timestamp/nonce/有效期，截获的合法签名可被重复使用",
                      "签名内容纳入时间戳与随机串并校验有效期（如 ±5 分钟）与一次性 nonce")
    if checked:
        return result("SIG-REPLAY", "签名缺时间戳/nonce 防重放", "验签机制", ["2.2.1"], "ok", [],
                      "验签逻辑中出现时间戳/有效期/重放相关校验", "人工确认校验严格（服务端时间、窗口、nonce 存储）")
    return result("SIG-REPLAY", "签名缺时间戳/nonce 防重放", "验签机制", ["2.2.1"], "unknown", [],
                  "未发现验签逻辑", "人工确认接口重放防护")


def check_sig_compare(texts):
    ev_list = []
    for f, c in _files_with_signature(texts):
        if SAFE_COMPARE.search(c):
            continue
        for m in re.finditer(r"(?:!\s*)?\w*sig\w*\.equals(?:IgnoreCase)?\s*\([^)]*\)|!\s*\w+\.equals\s*\(\s*clientSig\s*\)", c):
            ev_list.append(ev(texts, f, line_of(c, m.start())))
    if ev_list:
        return result("SIG-COMPARE", "签名比较非常量时间", "验签机制", ["2.2.1"], "low", ev_list[:4],
                      "签名使用 String.equals 比较，存在提前返回的时序差异",
                      "改用 MessageDigest.isEqual 做常量时间比较")
    return result("SIG-COMPARE", "签名比较非常量时间", "验签机制", ["2.2.1"], "ok", [],
                  "未发现以 equals 直接比较签名的写法（或已使用常量时间比较）", "保持常量时间比较")


# ---------------------------------------------------------------- 认证类
DELEGATE_RE = re.compile(r"^\s*(?:return\s+)?\w*(?:Service|ServiceImpl|Api|Client)\s*\.\s*\w+\s*\([^;]*\)\s*;\s*$")
UTIL_FILE_RE = re.compile(r"(?:Utils?|Helper|Client)\.java$")


def _method_hits(texts, name_re, needed_re, advice, cid, name, clauses, why_risk, why_ok, why_unknown):
    ev_list, oks = [], []
    for f, t in texts.items():
        if UTIL_FILE_RE.search(f):
            continue
        c = strip_comments(t)
        for mname, params, pos, body in iter_methods(c, name_re):
            ln = line_of(c, pos)
            if DELEGATE_RE.match(body.strip()):
                continue  # 纯转调（Controller 转发 Service），由被调方体检
            if needed_re.search(body):
                oks.append((f, ln))
            else:
                ev_list.append((f, ln))
    if ev_list:
        return result(cid, name, "认证机制", clauses, "risk", [ev(texts, f, ln) for f, ln in ev_list[:4]],
                      why_risk, advice), oks
    if oks:
        return result(cid, name, "认证机制", clauses, "ok", [ev(texts, f, ln) for f, ln in oks[:3]],
                      why_ok, advice), oks
    return result(cid, name, "认证机制", clauses, "unknown", [], why_unknown,
                  "人工确认对应接口的防护机制（可能在上游中台/网关实现，需提供证据）"), oks


def check_auth_sms(texts):
    name_re = re.compile(r"^(yzmfs|sendSms|sendYzm|sendCode|sendVerifyCode|sendMessageCode|sendCaptcha|smsSend)$|(?:^send.*(?:Sms|Yzm|Code|Captcha))", re.I)
    rate_re = re.compile(r"(?i)rateLimit|limit|incr|interval|frequen|perMinute|maxSend|60\s*\*|频繁|限流|次数|间隔|throttle|sentCount|sendCount")
    res, _ = _method_hits(texts, name_re, rate_re,
                          "按手机号/IP 做发送频率限制（如 60 秒间隔、单日上限）并加图形/行为校验",
                          "AUTH-SMS", "短信/验证码发送缺频控", ["2.4.1", "2.4.2"],
                          "验证码发送方法体内未见频控/限流逻辑，可被批量调用进行短信轰炸或撞码",
                          "存在频控相关写法，需人工确认阈值与维度（手机号/IP/设备）",
                          "未发现短信/验证码发送方法")
    return res


def check_auth_lock(texts):
    name_re = re.compile(r"^(dl|login|pwdLogin|doLogin|loginByPwd|pwdlogin|queryLogin|wxdl)$")
    lock_re = re.compile(r"(?i)fail|errCount|errorCount|retry|lock|锁定|冻结|limit|throttl")
    res, _ = _method_hits(texts, name_re, lock_re,
                          "对连续失败计数并在阈值后临时锁定/加验证码，锁定维度覆盖账号与 IP",
                          "AUTH-LOCK", "登录缺失败计数/锁定", ["2.4.1"],
                          "登录/查询密码方法体内未见失败计数或锁定逻辑，可被在线爆破",
                          "存在失败计数/锁定相关写法，需人工确认阈值与解锁策略",
                          "未发现登录方法（可能由中台统一认证）")
    return res


# ---------------------------------------------------------------- 会话类
def check_sess_random(texts):
    ev_list, ok_ev = [], []
    weak_re = re.compile(r"new\s+Random\s*\(|Math\.random\s*\(|RandomStringUtils\.random\s*\(")
    ctx_re = re.compile(r"(?i)token|yzm|smscode|sms_code|captcha|nonce|salt|verifycode|verify_code|randcode|验证码|令牌")
    for f, t in texts.items():
        c = strip_comments(t)
        if not re.search(r"(?i)token|验证码|yzm|smscode|captcha|随机|nonce", c):
            continue
        for m in weak_re.finditer(c):
            ln = line_of(c, m.start())
            line_txt = snippet(t, ln)
            if ctx_re.search(line_txt):
                ev_list.append(ev(texts, f, ln))
        if SECURE_RANDOM.search(c):
            m = SECURE_RANDOM.search(c)
            ok_ev.append(ev(texts, f, line_of(c, m.start())))
    if ev_list:
        return result("SESS-RANDOM", "令牌/验证码随机源弱", "会话机制", ["2.4.3", "2.6.4"], "risk", ev_list[:4],
                      "令牌/随机码使用 java.util.Random / Math.random 等可预测随机源生成",
                      "改用 SecureRandom（或 UUID v4 / 足够熵的安全随机）生成令牌与验证码")
    if ok_ev:
        return result("SESS-RANDOM", "令牌/验证码随机源弱", "会话机制", ["2.4.3", "2.6.4"], "ok", ok_ev[:3],
                      "令牌/随机码相关代码使用 SecureRandom/UUID.randomUUID，未发现弱随机",
                      "保持安全随机源；禁止对令牌做可预测拼接")
    return result("SESS-RANDOM", "令牌/验证码随机源弱", "会话机制", ["2.4.3", "2.6.4"], "unknown", [],
                  "未定位到令牌/验证码生成代码（可能由中台签发）", "人工确认令牌随机源与熵值")


def check_sess_ttl(texts):
    ev_list, ok_ev = [], []
    name_re = re.compile(r"^(saveToken|addToken|putToken|createToken|storeToken|saveTokenInfo|putTokenInfo)$", re.I)
    ttl_re = re.compile(r"(?i)expire|timeunit|setex|ttl|\bmax_?\w*timeout|minutes|hours|seconds|过期|\d+\s*\*\s*60|set\s*\([^;]*,\s*\d{2,}\s*\)")
    found_any = False
    for f, t in texts.items():
        c = strip_comments(t)
        if not re.search(r"(?i)token", c):
            continue
        for mname, params, pos, body in iter_methods(c, name_re):
            found_any = True
            ln = line_of(c, pos)
            if ttl_re.search(body) or re.search(r"(?i)expire|ttl|setex|timeunit", c):
                ok_ev.append((f, ln))
            else:
                ev_list.append((f, ln))
    if ev_list:
        return result("SESS-TTL", "令牌未设置过期", "会话机制", ["2.4.3"], "risk",
                      [ev(texts, f, ln) for f, ln in ev_list[:4]],
                      "令牌写入方法体内未见过期时间设置，令牌可长期有效",
                      "令牌签发时设置合理 TTL（如 30 分钟滑动过期），并支持注销/强制失效")
    if ok_ev:
        return result("SESS-TTL", "令牌未设置过期", "会话机制", ["2.4.3"], "ok",
                      [ev(texts, f, ln) for f, ln in ok_ev[:3]],
                      "令牌存取代码出现过期/时间单位相关设置，需人工确认 TTL 与注销机制",
                      "保持合理 TTL 与注销能力")
    if found_any:
        return result("SESS-TTL", "令牌未设置过期", "会话机制", ["2.4.3"], "unknown", [],
                      "发现令牌方法但未定位过期设置", "人工确认令牌 TTL")
    return result("SESS-TTL", "令牌未设置过期", "会话机制", ["2.4.3"], "unknown", [],
                  "未定位到令牌写入方法（令牌可能由中台签发并管理）", "人工确认令牌 TTL 与注销机制")


# ---------------------------------------------------------------- 加密实现类（D08）
def check_cry_ecb(texts):
    ev_list, ok_ev = [], []
    ecb_re = re.compile(r'Cipher\.getInstance\s*\(\s*"(?:AES|DES|DESede|Blowfish|SM4)"\s*\)|'
                        r'Cipher\.getInstance\s*\(\s*"(?:AES|DES|DESede|Blowfish|SM4)[^"]*/ECB/')
    other_re = re.compile(r'Cipher\.getInstance\s*\(\s*"[^"]*/(?:CBC|GCM|CTR|CFB|OFB)/')
    for f, t in texts.items():
        c = strip_comments(t)
        for m in ecb_re.finditer(c):
            ev_list.append(ev(texts, f, line_of(c, m.start())))
        for m in other_re.finditer(c):
            ok_ev.append(ev(texts, f, line_of(c, m.start())))
    if ev_list:
        return result("CRY-ECB", "分组密码使用 ECB 模式", "加密实现", ["2.6.1"], "risk", ev_list[:4],
                      "Cipher.getInstance 未指定模式（默认 ECB）或显式使用 ECB：相同明文产生相同密文，泄漏结构",
                      "改用 AES/GCM（或 CBC + 随机 IV + HMAC），禁止 ECB")
    if ok_ev:
        return result("CRY-ECB", "分组密码使用 ECB 模式", "加密实现", ["2.6.1"], "ok", ok_ev[:3],
                      "发现显式 CBC/GCM/CTR 等非 ECB 模式调用", "确认 IV 随机且不复用")
    return result("CRY-ECB", "分组密码使用 ECB 模式", "加密实现", ["2.6.1"], "unknown", [],
                  "未发现分组密码加解密调用", "人工确认是否使用对称加密及其模式")


def check_cry_iv(texts):
    ev_list, ok_ev = [], []
    static_iv = re.compile(r'new\s+IvParameterSpec\s*\(\s*"[^"]*"|new\s+IvParameterSpec\s*\(\s*new\s+byte\s*\[\s*\d+\s*\]')
    rand_iv = re.compile(r'IvParameterSpec|new\s+byte\s*\[\s*(?:16|12)\s*\]|SecureRandom')
    for f, t in texts.items():
        c = strip_comments(t)
        for m in static_iv.finditer(c):
            ev_list.append(ev(texts, f, line_of(c, m.start())))
        if re.search(r"\.init\s*\([^;]*IvParameterSpec", c):
            for m in rand_iv.finditer(c):
                ln = line_of(c, m.start())
                line_txt = snippet(t, ln)
                if "SecureRandom" in line_txt or "nextBytes" in line_txt:
                    ok_ev.append(ev(texts, f, ln))
    if ev_list:
        return result("CRY-IV", "使用静态/全零 IV", "加密实现", ["2.6.3"], "risk", ev_list[:4],
                      "IvParameterSpec 由固定字符串或全零字节数组构造：IV 可预测/复用，弱化 CBC/CTR 等模式安全性",
                      "每次加密用 SecureRandom 生成随机 IV，并与密文一起输出")
    if ok_ev:
        return result("CRY-IV", "使用静态/全零 IV", "加密实现", ["2.6.3"], "ok", ok_ev[:3],
                      "发现基于 SecureRandom 的 IV 生成", "确认 IV 每次随机且不重用")
    return result("CRY-IV", "使用静态/全零 IV", "加密实现", ["2.6.3"], "unknown", [],
                  "未发现带 IV 的加解密调用", "人工确认 IV 生成方式")


def check_cry_kdf(texts):
    ev_list, ok_ev = [], []
    weak_re = re.compile(r'(?:DigestUtils\.(?:md5Hex|sha1Hex)|MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1)"\s*\))[^\n]{0,80}(?i:password|passwd|pwd)')
    ok_re = re.compile(r'BCryptPasswordEncoder|Argon2PasswordEncoder|Pbkdf2PasswordEncoder|SCryptPasswordEncoder|PBKDF2WithHmacSHA')
    for f, t in texts.items():
        c = strip_comments(t)
        for m in weak_re.finditer(c):
            ev_list.append(ev(texts, f, line_of(c, m.start())))
        for m in ok_re.finditer(c):
            ok_ev.append(ev(texts, f, line_of(c, m.start())))
    if ev_list:
        return result("CRY-KDF", "口令使用快速哈希（MD5/SHA1）", "加密实现", ["2.6.1"], "risk", ev_list[:4],
                      "口令使用 MD5/SHA-1 等快速哈希派生，可被彩虹表/暴力破解",
                      "改用 bcrypt/Argon2/PBKDF2 等慢哈希并加盐")
    if ok_ev:
        return result("CRY-KDF", "口令使用快速哈希（MD5/SHA1）", "加密实现", ["2.6.1"], "ok", ok_ev[:3],
                      "发现 bcrypt/PBKDF2 等慢哈希实现", "确认参数与盐值强度")
    return result("CRY-KDF", "口令使用快速哈希（MD5/SHA1）", "加密实现", ["2.6.1"], "unknown", [],
                  "未发现口令哈希实现（口令可能由上游中台校验）", "人工确认口令存储方式")


CHECKS = [check_sig_key, check_sig_downgrade, check_sig_failopen, check_sig_replay, check_sig_compare,
          check_auth_sms, check_auth_lock, check_sess_random, check_sess_ttl,
          check_cry_ecb, check_cry_iv, check_cry_kdf]


def run(root):
    texts = load_sources(root)
    checks = [fn(texts) for fn in CHECKS]
    stats = {"risk": 0, "ok": 0, "unknown": 0, "low": 0}
    for c in checks:
        stats[c["status"]] = stats.get(c["status"], 0) + 1
    return {
        "meta": {"root": os.path.abspath(root), "generated_at": utcnow(), "files_scanned": len(texts),
                 "note": "机制体检为静态启发式，不构成审计结论；risk 需人工复核，ok 不代表机制整体无缺陷"},
        "stats": stats,
        "checks": checks,
    }


STATUS_LABEL = {"risk": "风险", "ok": "未见异常", "unknown": "未确认", "low": "提示"}


def write_md(path, doc):
    lines = ["# 机制体检（L3）", "",
             "- 目录：%s" % doc["meta"]["root"],
             "- 生成时间：%s" % doc["meta"]["generated_at"],
             "- 检查项：%d（风险 %d / 未见异常 %d / 未确认 %d / 提示 %d）" % (
                 len(doc["checks"]), doc["stats"].get("risk", 0), doc["stats"].get("ok", 0),
                 doc["stats"].get("unknown", 0), doc["stats"].get("low", 0)), "",
             "| 编号 | 检查项 | 状态 | 规范条款 | 说明 |", "|---|---|---|---|---|"]
    for c in doc["checks"]:
        lines.append("| %s | %s | %s | %s | %s |" % (
            c["id"], c["name"], STATUS_LABEL.get(c["status"], c["status"]),
            "、".join(c["clauses"]) or "—", c["why"].replace("|", "/")))
    lines.append("")
    for c in doc["checks"]:
        if c["status"] not in ("risk", "low"):
            continue
        lines += ["## %s %s（%s）" % (c["id"], c["name"], STATUS_LABEL[c["status"]]), "", "**原因**：%s" % c["why"], ""]
        if c["evidence"]:
            lines.append("**证据**：")
            for e in c["evidence"]:
                lines.append("- `%s:%d` —— `%s`" % (e["file"], e["line"], e["snippet"]))
            lines.append("")
        lines += ["**建议**：%s" % c["advice"], ""]
    lines.append("> 机制体检为静态启发式：risk 项可能已由上游中台/网关承接，需人工核实；ok 项仅表示未发现对应写法，不等于机制无缺陷。")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="机制体检：验签/认证/会话机制（只读）")
    ap.add_argument("root")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--md", dest="md_out")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    doc = run(args.root)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        write_md(args.md_out, doc)
    if not args.quiet:
        print("机制体检：%s" % ("，".join("%s %d" % (k, v) for k, v in doc["stats"].items())))
        for c in doc["checks"]:
            if c["status"] in ("risk", "low"):
                print("  [%s] %s %s —— %s" % (STATUS_LABEL[c["status"]], c["id"], c["name"], c["why"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
