#!/usr/bin/env python3
"""
lookup_vulns.py - Query public vulnerability info for pinned dependencies.

Reads the JSON inventory produced by scan_stack.py and queries the OSV API
(https://osv.dev, public & keyless) in batches for every pinned component that
has a PURL. Emits a structured JSON result plus a Markdown report.

Zero-dependency (Python 3.8+ standard library only).

Usage:
    python3 lookup_vulns.py <stack.json> [--json OUT.json] [--md OUT.md]
                            [--severity CRITICAL,HIGH,MEDIUM,LOW]
                            [--no-unpinned] [--batch-size 100] [--timeout 30]

Input : scan_stack.py JSON (schema code-audit/stack-inventory/v1)
Output: JSON with per-component vuln lists + summary; Markdown report.

Severity is taken from OSV's database_specific.severity when present,
otherwise inferred from the CVSS v3/v4 vector's base metrics.

Exit codes:
    0  success
    1  invalid input / no queryable components
    2  output write error
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime, timezone
import hashlib

VERSION = "1.0.0"
OSV_QUERY_URL = "https://api.osv.dev/v1/querybatch"
OSV_QUERY_ONE = "https://api.osv.dev/v1/query"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"

# OSV 缓存配置
CACHE_DIR = os.path.expanduser("~/.cache/code-audit/osv")
CACHE_TTL = 7 * 24 * 3600  # 7 天（秒）

SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


def init_cache():
    """初始化缓存目录。"""
    os.makedirs(CACHE_DIR, exist_ok=True)


def get_cache_path(url):
    """根据 URL 生成缓存文件路径。"""
    url_hash = hashlib.sha256(url.encode('utf-8')).hexdigest()[:16]
    return os.path.join(CACHE_DIR, f"{url_hash}.json")


def is_cache_valid(cache_path):
    """检查缓存是否有效（未过期）。"""
    if not os.path.exists(cache_path):
        return False
    mtime = os.path.getmtime(cache_path)
    return (time.time() - mtime) < CACHE_TTL


def read_cache(cache_path):
    """读取缓存的 JSON 数据。"""
    try:
        with open(cache_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def write_cache(cache_path, data):
    """写入数据到缓存。"""
    try:
        with open(cache_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False)
    except OSError:
        pass  # 缓存写入失败不影响主流程


def http_json(url, payload, timeout):
    """POST JSON, return parsed JSON. Raises on network/HTTP error."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def http_get_json(url, timeout, use_cache=True):
    """GET JSON, return parsed JSON. Raises on network/HTTP error.
    
    支持缓存：如果 use_cache=True 且缓存有效，直接返回缓存数据。
    """
    if use_cache:
        init_cache()
        cache_path = get_cache_path(url)
        if is_cache_valid(cache_path):
            cached_data = read_cache(cache_path)
            if cached_data is not None:
                return cached_data
    
    req = urllib.request.Request(url, headers={"User-Agent": "code-audit/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        
        # 写入缓存
        if use_cache:
            write_cache(cache_path, data)
        
        return data


def fetch_vuln_details(vuln_ids, timeout, retries=2, workers=12):
    """OSV querybatch returns only {id, modified}; fetch full records by id.

    Uses a thread pool (public API, be polite) to avoid the ~2s/serial
    latency. Returns dict id -> full record (or None on failure).
    
    优化：workers 从 6 增加到 12，提高并发获取速度。
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    def fetch_one(vid):
        for attempt in range(retries + 1):
            try:
                return vid, http_get_json(OSV_VULN_URL + urllib.parse.quote(vid, safe=""), timeout, use_cache=True)
            except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
                if attempt >= retries:
                    return vid, None
                time.sleep(0.6 * (attempt + 1))
        return vid, None

    details = {}
    unique_ids = sorted(set(v for v in vuln_ids if v))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(fetch_one, vid) for vid in unique_ids]
        for fut in as_completed(futures):
            vid, record = fut.result()
            details[vid] = record
            if record is None:
                print("warning: failed to fetch details for %s" % vid, file=sys.stderr)
    return details


def normalize_severity(vuln):
    """Return CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN from OSV record."""
    db = vuln.get("database_specific") or {}
    s = str(db.get("severity", "")).upper()
    if s in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"):
        return "MEDIUM" if s == "MODERATE" else s
    # fall back to CVSS vector base score heuristic
    for sev in vuln.get("severity", []) or []:
        score = str(sev.get("score", ""))
        if score.startswith("CVSS:3"):
            m = dict(re.findall(r"([A-Z]{1,2}):([A-Za-z0-9]+)", score))
            # rough impact signal: high C/I/A + network + low privilege
            impact = sum(1 for k in ("C", "I", "A") if m.get(k) in ("H",))
            if m.get("AV") == "N" and m.get("PR") in ("N", "L") and impact >= 2:
                return "HIGH"
            if impact >= 1:
                return "MEDIUM"
            return "LOW"
    return "UNKNOWN"


def cve_aliases(vuln):
    aliases = vuln.get("aliases") or []
    return [a for a in aliases if re.match(r'^CVE-\d{4}-\d+$', a)]


def extract_fixed_versions(vuln):
    """Collect 'fixed' versions from affected[].ranges[].events."""
    fixed = set()
    for aff in vuln.get("affected", []) or []:
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixed.add(str(ev["fixed"]))
        for v in aff.get("versions", []) or []:  # some records list explicit versions
            pass
    return sorted(fixed)


def summarize_vuln(vuln):
    sev = normalize_severity(vuln)
    refs = vuln.get("references") or []
    cve = cve_aliases(vuln)
    return {
        "id": vuln.get("id", ""),
        "cve": cve,
        "severity": sev,
        "summary": (vuln.get("summary") or "").strip()[:300],
        "fixed_versions": extract_fixed_versions(vuln),
        "cwe": (vuln.get("database_specific") or {}).get("cwe_ids", []) or [],
        "published": vuln.get("published", ""),
        "references": [r.get("url", "") for r in refs if r.get("url")][:5],
    }


def load_inventory(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or "findings" not in data:
        raise ValueError("not a scan_stack JSON (no 'findings' key)")
    return data


def collect_queryable(inv, include_unpinned):
    """Group queryable findings by purl for de-dup; keep mapping back to findings."""
    groups = {}
    skipped = []
    for f in inv.get("findings", []):
        if not f.get("pinned") or not f.get("version"):
            skipped.append({"finding": f, "reason": "unpinned or no version"})
            continue
        purl = f.get("purl")
        if not purl:
            skipped.append({"finding": f, "reason": "no PURL (container/runtime - use Trivy/NVD CPE)"})
            continue
        g = groups.setdefault(purl, {
            "purl": purl, "ecosystem": f.get("ecosystem"), "name": f.get("name"),
            "version": f.get("version"), "occurrences": [],
        })
        g["occurrences"].append({
            "module": f.get("module", "(root)"), "source": f.get("source"), "line": f.get("line"),
        })
    return groups, skipped


def query_osv(purls, batch_size, timeout, retries=2):
    """Query OSV querybatch in chunks. Returns dict purl -> list of raw vulns."""
    result = {}
    purls = list(purls)
    for start in range(0, len(purls), batch_size):
        chunk = purls[start:start + batch_size]
        payload = {"queries": [{"package": {"purl": p}} for p in chunk]}
        data = None
        last_err = None
        for attempt in range(retries + 1):
            try:
                data = http_json(OSV_QUERY_URL, payload, timeout)
                break
            except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
                last_err = exc
                if attempt < retries:
                    time.sleep(1.5 * (attempt + 1))
        if data is None:
            print("warning: OSV batch %d failed: %s" % (start // batch_size + 1, last_err),
                  file=sys.stderr)
            for p in chunk:
                result[p] = None  # None = query failed
            continue
        for p, r in zip(chunk, data.get("results", [])):
            result[p] = r.get("vulns", []) or []
    return result


def build_report(inv, groups, raw_results, skipped):
    components = []
    total_vulns = 0
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    failed = 0
    for purl, g in groups.items():
        raw = raw_results.get(purl)
        if raw is None:
            failed += 1
            components.append({
                "purl": purl, "ecosystem": g["ecosystem"], "name": g["name"],
                "version": g["version"], "occurrences": g["occurrences"],
                "vuln_count": None, "query_error": True, "vulns": [],
            })
            continue
        vulns = [summarize_vuln(v) for v in raw]
        vulns.sort(key=lambda v: (-SEV_ORDER.get(v["severity"], 0), v["id"]))
        total_vulns += len(vulns)
        for v in vulns:
            sev_counts[v["severity"]] = sev_counts.get(v["severity"], 0) + 1
        components.append({
            "purl": purl, "ecosystem": g["ecosystem"], "name": g["name"],
            "version": g["version"], "occurrences": g["occurrences"],
            "vuln_count": len(vulns), "query_error": False, "vulns": vulns,
        })
    components.sort(key=lambda c: (-(c["vuln_count"] if c["vuln_count"] is not None else -1),
                                   c["name"] or ""))
    return {
        "schema": "code-audit/vuln-report/v1",
        "scanner_version": VERSION,
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(),
        "source_inventory": inv.get("project_root", ""),
        "vuln_source": "OSV (https://osv.dev)",
        "summary": {
            "components_queried": len(groups),
            "components_with_vulns": sum(1 for c in components if c.get("vuln_count", 0)),
            "total_vulns": total_vulns,
            "severity_counts": sev_counts,
            "query_failures": failed,
            "skipped_no_purl": len(skipped),
        },
        "components": components,
        "skipped": [
            {"ecosystem": s["finding"].get("ecosystem"), "name": s["finding"].get("name"),
             "version": s["finding"].get("version"), "reason": s["reason"]}
            for s in skipped
        ],
    }


def to_markdown(report):
    s = report["summary"]
    lines = [
        "# 依赖漏洞查询报告", "",
        "- 数据来源：%s" % report["vuln_source"],
        "- 生成时间：%s" % report["generated_at"],
        "- 查询组件：**%d**，有漏洞组件：**%d**，漏洞总数：**%d**" % (
            s["components_queried"], s["components_with_vulns"], s["total_vulns"]),
        "- 严重度：严重 %d / 高 %d / 中 %d / 低 %d / 未知 %d" % (
            s["severity_counts"].get("CRITICAL", 0), s["severity_counts"].get("HIGH", 0),
            s["severity_counts"].get("MEDIUM", 0), s["severity_counts"].get("LOW", 0),
            s["severity_counts"].get("UNKNOWN", 0)),
        "- 查询失败：%d，跳过（无 PURL）：%d" % (s["query_failures"], s["skipped_no_purl"]),
        "",
        "## 组件漏洞汇总", "",
        "| 生态 | 组件 | 版本 | 漏洞数 | 最高严重度 | PURL |",
        "|---|---|---|---:|---|---|",
    ]
    for c in report["components"]:
        top = c["vulns"][0]["severity"] if c["vulns"] else ("查询失败" if c.get("query_error") else "-")
        lines.append("| %s | %s | %s | %s | %s | %s |" % (
            c["ecosystem"], c["name"] or "-", c["version"] or "-",
            "?" if c["vuln_count"] is None else c["vuln_count"], top, c["purl"]))
    lines += ["", "## 漏洞明细", ""]
    for c in report["components"]:
        if not c["vulns"]:
            continue
        occ = "; ".join("%s:%s" % (o.get("source", "?"), o.get("line", 0)) for o in c["occurrences"][:5])
        lines += ["### %s %s (%s)" % (c["ecosystem"], c["name"], c["version"]),
                  "> 引用位置：%s" % (occ or "-"), ""]
        for v in c["vulns"]:
            cve = ", ".join(v["cve"]) if v["cve"] else "-"
            fix = ", ".join(v["fixed_versions"]) if v["fixed_versions"] else "无明确修复版本"
            lines.append("- **%s** [%s] %s — %s｜CVE: %s｜修复: %s" % (
                v["id"], v["severity"], v["summary"][:120], "", cve, fix))
            if v["references"]:
                lines.append("  - 参考: %s" % v["references"][0])
        lines.append("")
    if report["skipped"]:
        lines += ["## 跳过项（无 PURL，需人工核验）", "",
                  "| 生态 | 组件 | 版本 | 原因 |", "|---|---|---|---|"]
        for x in report["skipped"]:
            lines.append("| %s | %s | %s | %s |" % (
                x["ecosystem"], x["name"], x["version"] or "(未指定)", x["reason"]))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Query public vulns for pinned dependencies via OSV.")
    ap.add_argument("inventory", help="scan_stack.py JSON output")
    ap.add_argument("--json", dest="json_out", help="write JSON vuln report")
    ap.add_argument("--md", dest="md_out", help="write Markdown vuln report")
    ap.add_argument("--batch-size", type=int, default=500, help="OSV querybatch size (default 500)")
    ap.add_argument("--timeout", type=int, default=30, help="HTTP timeout seconds")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    try:
        inv = load_inventory(args.inventory)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print("error: cannot read inventory: %s" % exc, file=sys.stderr)
        return 1

    groups, skipped = collect_queryable(inv, include_unpinned=True)
    if not groups:
        print("error: no queryable components (pinned with PURL) in inventory", file=sys.stderr)
        return 1

    raw = query_osv(list(groups.keys()), args.batch_size, args.timeout)
    # querybatch only returns id+modified; hydrate full records for summary/severity/CVE
    all_ids = []
    for recs in raw.values():
        if recs:
            all_ids.extend([v.get("id") for v in recs if v.get("id")])
    all_ids = sorted(set(all_ids))
    if all_ids:
        details = fetch_vuln_details(all_ids, args.timeout)
        for purl, recs in raw.items():
            if not recs:
                continue
            raw[purl] = [details.get(v.get("id")) or v for v in recs]
    report = build_report(inv, groups, raw, skipped)
    md = to_markdown(report)

    if args.json_out:
        try:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(report, fh, ensure_ascii=False, indent=2)
        except OSError as exc:
            print("error: cannot write JSON: %s" % exc, file=sys.stderr)
            return 2
    if args.md_out:
        try:
            with open(args.md_out, "w", encoding="utf-8") as fh:
                fh.write(md)
        except OSError as exc:
            print("error: cannot write Markdown: %s" % exc, file=sys.stderr)
            return 2

    if not args.quiet:
        if args.json_out or args.md_out:
            print("queried %d components, %d vulns (json=%s md=%s)" % (
                report["summary"]["components_queried"], report["summary"]["total_vulns"],
                args.json_out or "-", args.md_out or "-"))
        else:
            print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
