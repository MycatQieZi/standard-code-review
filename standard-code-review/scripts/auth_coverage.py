#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""鉴权覆盖分析（规则之外的架构/语义层初筛）。

解决的问题：规则库是「已知危险模式」匹配，覆盖不了「接口根本没挂鉴权」「任意功能号透传中台」
这类设计级缺陷。本脚本从「鉴权机制 → 接口是否被覆盖」反推：

1. 找鉴权机制：注解切面（@ControllerToken 等，必须被切面/拦截器引用才算生效）、
   拦截器（addInterceptors/addPathPatterns/excludePathPatterns）、过滤器、Spring Security 配置。
2. 抽全部 HTTP 接口（class 前缀 + 方法映射），判断每个接口的鉴权覆盖状态：
   注解保护 / 拦截器保护 / 全局安全配置(未知) / **无鉴权（匿名）**。
3. 标记「透传/代理型接口」：接收原始请求体或路径参数、原样转发给下游/中台（RestTemplate、
   restfulDirect、getResponseFromZt、HttpUtil…），匿名 + 透传 = 高危设计面。

边界：启发式静态分析，**不产生审计结论**；输出为人工判定（2.5.1/2.3.2 等 SEMI/MANUAL 条款）
与攻击链撰写提供输入；只读，不修改源码。
零依赖，Python 3.8+。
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
AUTH_NAME_RE = re.compile(r"(Token|Auth|Login|Permission|PreAuthorize|RequiresRoles|Authenticated|PermissionCheck)", re.I)
MAPPING_RE = re.compile(r"@(Request|Get|Post|Put|Delete|Patch)Mapping\s*\(([^)]{0,400})\)", re.S)
FORWARD_RE = re.compile(r"RestTemplate|HttpUtil|HttpClients|OkHttpClient|OkHttp|WebClient|URLConnection|"
                        r"restfulDirect|getResponseFromZt|sendPost|HttpURLConnection|forward\s*\(")
RAW_PARAM_RE = re.compile(r"@RequestBody\s+String|HttpServletRequest|@PathVariable|getRequestURI|getParameter\(")
SECURITY_CONFIG_RE = re.compile(r"SecurityFilterChain|WebSecurityConfigurerAdapter|@EnableWebSecurity|authorizeHttpRequests|"
                                r"antMatchers|SecurityProperties")
ANNOTATION_DEF_RE = re.compile(r"@interface\s+(\w+)")
SECURITY_SKIP = {"test", "tests", "mock"}


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def iter_java(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            if fn.endswith(".java"):
                p = os.path.join(dirpath, fn)
                low = p.lower()
                if "/src/test/" in low.replace("\\", "/"):
                    continue
                yield p


def rel(root, p):
    return os.path.relpath(p, root).replace("\\", "/")


def strip_comments(s):
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s


def ant_to_regex(pat):
    out, i = "", 0
    pat = "/" + pat.strip("/")
    if pat == "/":
        return re.compile(r"^/$")
    while i < len(pat):
        if pat.startswith("/**", i):
            out += "(?:/.*)?"
            i += 3
        elif pat.startswith("**", i):
            out += ".*"
            i += 2
        elif pat[i] == "*":
            out += "[^/]*"
            i += 1
        elif pat[i] == "{":
            j = pat.find("}", i)
            out += "[^/]+"
            i = j + 1 if j > 0 else i + 1
        else:
            out += re.escape(pat[i])
            i += 1
    return re.compile("^" + out + "/?$")


def match_any(path, patterns):
    for p in patterns:
        try:
            if ant_to_regex(p).match(path):
                return True
        except Exception:
            continue
    return False


def norm_path(*parts):
    segs = []
    for part in parts:
        if not part:
            continue
        segs.extend([x for x in part.split("/") if x])
    return "/" + "/".join(segs)


# ---------------------------------------------------------------- 机制发现
def load_sources(root):
    """使用共享文件缓存加载 Java 源文件。"""
    pf = ProjectFiles(root, SKIP_DIRS, code_ext={".java"})
    texts = {}
    for rel_path in pf.java_files():
        # 跳过测试文件
        if "/src/test/" in rel_path.lower():
            continue
        text = pf.get_text(rel_path)
        if text:
            # 保持原有接口：返回绝对路径 -> 文本的映射
            abs_path = os.path.join(root, rel_path)
            texts[abs_path] = text
    return texts


def discover_mechanisms(root, texts):
    declared = {}
    for p, t in texts.items():
        for m in ANNOTATION_DEF_RE.finditer(t):
            declared[m.group(1)] = rel(root, p)

    candidates = [n for n in declared if AUTH_NAME_RE.search(n)]
    enforced = set()
    for p, t in texts.items():
        for name in candidates:
            if ("@annotation(" in t and name in t) or ("within(@" in t and name in t) \
                    or (name + ".class" in t):
                enforced.add(name)

    interceptors = []  # 仅未注释的注册
    for p, t in texts.items():
        clean = strip_comments(t)
        for m in re.finditer(r"addInterceptor\s*\(\s*(\w+)|registry\.addInterceptor\s*\(\s*(\w+)", clean):
            cls = m.group(1) or m.group(2)
            if AUTH_NAME_RE.search(cls) or "Auth" in cls:
                tail = clean[m.end():m.end() + 400]
                inc = re.search(r'addPathPatterns\s*\(([^)]*)\)', tail)
                exc = re.search(r'excludePathPatterns\s*\(([^)]*)\)', tail)
                interceptors.append({
                    "class": cls, "file": rel(root, p),
                    "include": re.findall(r'"([^"]+)"', inc.group(1)) if inc else [],
                    "exclude": re.findall(r'"([^"]+)"', exc.group(1)) if exc else []})

    filters = []
    for p, t in texts.items():
        if re.search(r"\bimplements\s+Filter\b|extends\s+OncePerRequestFilter", t):
            name = os.path.basename(p)[:-5]
            if AUTH_NAME_RE.search(name):
                filters.append({"class": name, "file": rel(root, p)})

    global_security = any(SECURITY_CONFIG_RE.search(strip_comments(t)) for t in texts.values())
    return {"files": len(texts), "declared_annotations": candidates, "enforced_annotations": sorted(enforced),
            "interceptors": interceptors, "filters": filters, "global_security": global_security}


# ---------------------------------------------------------------- 接口抽取
def find_class_block(text):
    """返回 (class_name, class_prefix, class_annotations_text) 或 None。"""
    m = re.search(r"(?:public\s+)?(?:abstract\s+|final\s+)?class\s+(\w+)", text)
    if not m:
        return None
    head = text[:m.start()]
    # 类注解块：最后一个 ; 或 } 之后到 class 声明前
    cut = max(head.rfind(";"), head.rfind("}"))
    block = head[cut + 1:] if cut >= 0 else head
    if "@RestController" not in block and "@Controller" not in block:
        return None
    pm = re.search(r"@RequestMapping\s*\(([^)]*)\)", block)
    prefix = ""
    if pm:
        quoted = re.findall(r'"([^"]*)"', pm.group(1))
        prefix = quoted[0] if quoted else ""
    return {"name": m.group(1), "prefix": prefix, "annos": block}


def extract_endpoints(root, p, text):
    info = find_class_block(text)
    if not info:
        return []
    cls_auth = [a for a in info["annos"].split("@") if a and AUTH_NAME_RE.match(a.split("(")[0].split()[0] if a.split() else "")]
    # 更稳妥：类注解名集合
    cls_anno_names = set(re.findall(r"@(\w+)", info["annos"]))
    out = []
    cm = re.search(r"\bclass\s+" + re.escape(info["name"]) + r"\b", text)
    class_pos = cm.end() if cm else 0
    for m in MAPPING_RE.finditer(text):
        if m.start() < class_pos:
            continue  # 跳过类级别的 @RequestMapping（否则会被当成一个接口）
        kind, args = m.group(1), m.group(2)
        paths = re.findall(r'"([^"]*)"', args)
        if not paths:
            paths = [""]
        # 方法注解块：向前 400 字符，截到上一个 ; 或 } 之后
        pre_start = max(0, m.start() - 400)
        pre = text[pre_start:m.start()]
        cut = max(pre.rfind(";"), pre.rfind("}"))
        pre = pre[cut + 1:] if cut >= 0 else pre
        meth_annos = set(re.findall(r"@(\w+)", pre))
        # 方法名
        tail = text[m.end():m.end() + 500]
        mm = re.search(r"(?:public|private|protected)\s+[\w<>\[\], ?]+\s+(\w+)\s*\(", tail)
        # 注解也可能写在 @RequestMapping 与方法声明之间
        if mm:
            meth_annos |= set(re.findall(r"@(\w+)", tail[:mm.start()]))
        handler = mm.group(1) if mm else ""
        # 方法体：从方法声明后到下一个 Mapping 注解或 4000 字符
        body_start = m.end()
        nxt = MAPPING_RE.search(text, m.end())
        body = text[body_start: min(nxt.start() if nxt else len(text), body_start + 4000)]
        fwd_tokens = sorted(set(FORWARD_RE.findall(body)))
        raw_param = bool(RAW_PARAM_RE.search(body))
        method = {"Request": "ANY", "Get": "GET", "Post": "POST", "Put": "PUT",
                  "Delete": "DELETE", "Patch": "PATCH"}[kind]
        for mpath in paths:
            full = norm_path(info["prefix"], mpath)
            out.append({
                "method": method, "path": full, "handler": handler,
                "file": rel(root, p), "line": text.count("\n", 0, m.start()) + 1,
                "class": info["name"],
                "class_annotations": sorted(cls_anno_names),
                "method_annotations": sorted(meth_annos),
                "forward": bool(fwd_tokens), "forward_tokens": fwd_tokens,
                "raw_param": raw_param,
            })
    return out


def analyze(root):
    texts = load_sources(root)
    mech = discover_mechanisms(root, texts)
    enforced = set(mech["enforced_annotations"])
    endpoints = []
    for p, t in texts.items():
        endpoints.extend(extract_endpoints(root, p, t))

    for e in endpoints:
        annos = set(e["method_annotations"]) | set(e["class_annotations"])
        hit = sorted(annos & enforced)
        if hit:
            e["auth"] = "已标注鉴权"
            e["auth_source"] = ",".join("@" + h for h in hit)
        elif match_any(e["path"], [pat for i in mech["interceptors"] for pat in i["include"]]):
            e["auth"] = "拦截器覆盖"
            e["auth_source"] = ",".join(i["class"] for i in mech["interceptors"])
        elif mech["global_security"]:
            e["auth"] = "全局安全配置"
            e["auth_source"] = "Spring Security（需人工核对 permitAll）"
        else:
            e["auth"] = "无鉴权（匿名）"
            e["auth_source"] = "未被任何鉴权注解/拦截器覆盖"

    anon = [e for e in endpoints if e["auth"] == "无鉴权（匿名）"]
    fwd = [e for e in endpoints if e["forward"]]
    anon_fwd = [e for e in anon if e["forward"]]
    return {
        "meta": {"root": os.path.abspath(root), "generated_at": utcnow(),
                 "note": "启发式静态分析，不构成审计结论；受保护/匿名判断需人工确认"},
        "mechanisms": mech,
        "stats": {"endpoints": len(endpoints), "anonymous": len(anon),
                  "forward": len(fwd), "anonymous_forward": len(anon_fwd)},
        "endpoints": endpoints,
    }


def write_md(path, doc):
    mech = doc["mechanisms"]
    st = doc["stats"]
    lines = ["# 鉴权覆盖分析（规则之外的架构层初筛）", "",
             "- 目录：%s" % doc["meta"]["root"],
             "- 生成时间：%s" % doc["meta"]["generated_at"],
             "- 接口总数 %d ｜ 无鉴权（匿名）%d ｜ 透传/代理型 %d ｜ **匿名且透传 %d**"
             % (st["endpoints"], st["anonymous"], st["forward"], st["anonymous_forward"]), "",
             "> 启发式静态分析：从「鉴权机制 → 是否覆盖到接口」反推匿名入口。",
             "> 它补的是规则库覆盖不到的设计级缺陷（如接口未挂鉴权、任意功能号透传中台），",
             "> **不产生判定结论**，供人工判定 2.5.1/2.3.2 等条款与撰写攻击链使用。", "",
             "## 一、识别到的鉴权机制", ""]
    lines += ["- 生效的鉴权注解（被切面/拦截器引用）：%s" % ("、".join("@" + a for a in mech["enforced_annotations"]) or "无"),
              "- 鉴权拦截器（未注释）：%s" % ("、".join(i["class"] for i in mech["interceptors"]) or "无"),
              "- 鉴权过滤器：%s（注册方式需人工确认 urlPatterns）" % ("、".join(f["class"] for f in mech["filters"]) or "无"),
              "- Spring Security 全局配置：%s" % ("是" if mech["global_security"] else "否"), ""]

    lines += ["## 二、匿名接口清单（未被任何鉴权机制覆盖）", ""]
    if doc["stats"]["anonymous"]:
        lines += ["| 方法 | 路径 | handler | 位置 | 透传 | 原始参数 |", "|---|---|---|---|---|---|"]
        for e in doc["endpoints"]:
            if e["auth"] == "无鉴权（匿名）":
                lines.append("| %s | `%s` | %s | `%s:%d` | %s | %s |" % (
                    e["method"], e["path"], e["handler"], e["file"], e["line"],
                    "是" if e["forward"] else "否", "是" if e["raw_param"] else "否"))
        lines.append("")
    else:
        lines += ["未发现明确匿名接口（或鉴权机制未能被识别，须人工核对）。", ""]

    lines += ["## 三、透传/代理型接口（原始参数原样转发下游）", ""]
    fwd = [e for e in doc["endpoints"] if e["forward"]]
    if fwd:
        lines += ["| 方法 | 路径 | 位置 | 鉴权状态 | 转发调用 |", "|---|---|---|---|---|"]
        for e in fwd:
            lines.append("| %s | `%s` | `%s:%d` | %s | %s |" % (
                e["method"], e["path"], e["file"], e["line"], e["auth"], ", ".join(e["forward_tokens"])))
        lines.append("")
    else:
        lines += ["未发现透传/代理型接口。", ""]

    lines += ["## 四、规则库覆盖缺口说明", "",
              "- 本清单对应的缺陷类型（默认拒绝、最小权限、服务端授权判定）在规则库中是多为基础约束或 SEMI/MANUAL 项，",
              "  正则/AST 规则无法从「缺失鉴权注解」直接判出缺陷；本分析以「鉴权机制是否覆盖到接口」作为补位。",
              "- 匿名接口不等于一定可被利用：还要看网关/WAF/上游是否另有鉴权（源码外证据），须人工确认并在判定理由中写清。",
              "- 每条匿名且透传的接口，应进入攻击链推演（attack_paths.json），确认可调用的下游能力范围。", ""]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="鉴权覆盖分析（只读）")
    ap.add_argument("root")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--md", dest="md_out")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    doc = analyze(args.root)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.md_out:
        write_md(args.md_out, doc)
    if not args.quiet:
        print("接口 %d ｜ 匿名 %d ｜ 透传 %d ｜ 匿名且透传 %d ｜ 机制：%s" % (
            doc["stats"]["endpoints"], doc["stats"]["anonymous"], doc["stats"]["forward"],
            doc["stats"]["anonymous_forward"],
            ",".join(doc["mechanisms"]["enforced_annotations"]) or "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
