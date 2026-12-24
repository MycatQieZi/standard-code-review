#!/usr/bin/env python3
"""
scan_stack.py - Project technology-stack & dependency scanner.

Zero-dependency (Python 3.8+ standard library only). Scans a source tree for
manifest, lockfile and configuration files across all major ecosystems,
extracts language/runtime/framework/component/middleware versions, and emits
a structured JSON inventory with source file + line number for every finding.

Designed as the "background recon" step of a code-audit workflow: the JSON
output is the machine-readable input for downstream vulnerability lookups
(PURL / ecosystem / name / version are all included).

Usage:
    python3 scan_stack.py <project_root> [--json OUT.json] [--md OUT.md]
                          [--quiet] [--no-color] [--max-bytes N]

Exit codes:
    0  success
    1  project root invalid
    2  output write error
"""

import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Finding data model
# ---------------------------------------------------------------------------

def make_finding(ecosystem, name, version, source, line=0, category="library",
                 version_raw=None, pinned=True, purl=None, note=None):
    """Build a normalized finding dict.

    ecosystem : npm | pypi | maven | gradle | gomod | cargo | composer | rubygems
                | nuget | pub | cocoapods | SwiftPM | docker | k8s | runtime | middleware | database
    category  : language | runtime | framework | library | middleware | database | tool
    pinned    : True if version is exact (lockfile), False if a range/constraint (manifest)
    """
    f = {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "version_raw": version_raw if version_raw is not None else version,
        "category": category,
        "pinned": bool(pinned),
        "source": source,          # relative path within project
        "line": int(line),
    }
    if purl:
        f["purl"] = purl
    if note:
        f["note"] = note
    return f


def purl_for(ecosystem, name, version):
    """Build a Package URL (purl) string for vulnerability DB lookups."""
    TYPE_MAP = {
        "npm": "npm", "pypi": "pypi", "maven": "maven", "gradle": "maven",
        "gomod": "golang", "cargo": "cargo", "composer": "composer",
        "rubygems": "gem", "nuget": "nuget", "pub": "pub",
        "cocoapods": "cocoapods", "swiftpm": "swift",
    }
    t = TYPE_MAP.get(ecosystem)
    if not t or not name:
        return None
    # Maven purl requires namespace/name; keep simple group:artifact form
    ver = ("@" + str(version)) if version else ""
    return "pkg:%s/%s%s" % (t, name, ver)


def clean_version(v):
    """Normalize a version token to a comparable string."""
    if v is None:
        return ""
    v = str(v).strip().strip('"').strip("'")
    if v.lower() in ("", "*", "any", "x"):
        return ""
    return v


PLACEHOLDER_RE = re.compile(r'\$\{([^}]+)\}')


def has_placeholder(v):
    """True if the version still contains an unresolved ${...} placeholder."""
    return bool(v and '${' in str(v))


def is_exact_version(v):
    """A version is 'pinned' only if it is concrete: no placeholder, no range."""
    if not v or has_placeholder(v):
        return False
    if v.lower() in ("latest", "snapshot"):
        return False
    if any(c in v for c in "[(),]"):      # Maven ranges: [1.0,2.0), (,1.0]
        return False
    return True


def resolve_placeholders(value, props, _depth=0):
    """Recursively expand ${key} placeholders using the props dict.

    Unresolvable placeholders are left intact so callers can detect them via
    has_placeholder() and mark the finding as unpinned.
    """
    if not value or _depth > 12:
        return value
    value = str(value)

    def repl(match):
        key = match.group(1).strip()
        if key in props and props[key] not in (None, ""):
            return resolve_placeholders(str(props[key]), props, _depth + 1)
        return match.group(0)

    prev = None
    for _ in range(12):
        if prev == value:
            break
        prev = value
        value = PLACEHOLDER_RE.sub(repl, value)
    return value


# ---------------------------------------------------------------------------
# File discovery
# ---------------------------------------------------------------------------

SKIP_DIRS = {
    ".git", ".svn", ".hg", "node_modules", "__pycache__", ".venv", "venv",
    "env", ".tox", ".mypy_cache", ".pytest_cache", "target", "build", "dist",
    "out", ".gradle", ".idea", ".vscode", "vendor", "Pods", ".terraform",
    ".next", ".nuxt", "coverage", ".cache", "bin", "obj", ".nx",
}


def discover(root, max_bytes):
    """Walk tree, return dict[filename_lower] -> list of relative paths (skip huge dirs)."""
    found = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(full) > max_bytes:
                    continue
            except OSError:
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            found.setdefault(fn.lower(), []).append(rel)
    return found


def read_lines(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()
    except OSError:
        return []


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# Parsers by ecosystem
# ---------------------------------------------------------------------------

def scan_npm(root, files, out):
    """package.json (declared ranges) + package-lock/yarn/pnpm (pinned)."""
    # package.json
    for rel in files.get("package.json", []):
        try:
            data = json.loads(read_text(os.path.join(root, rel)))
        except (ValueError, OSError):
            continue
        # engines / runtime
        engines = data.get("engines", {}) or {}
        for k in ("node", "npm", "yarn", "pnpm"):
            if k in engines:
                out.append(make_finding("runtime", k, clean_version(engines[k]), rel,
                                        category="runtime", version_raw=str(engines[k]), pinned=False,
                                        note="engines field"))
        deps = {}
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            scope = data.get(key, {}) or {}
            for n, v in scope.items():
                deps[n] = (v, key)
        for name, (ver, scope) in sorted(deps.items()):
            out.append(make_finding("npm", name, clean_version(ver), rel,
                                    category="framework" if name.startswith(("@angular/", "react", "vue", "next", "nuxt", "express", "spring")) else "library",
                                    version_raw=str(ver), pinned=False,
                                    purl=purl_for("npm", name, clean_version(ver)),
                                    note=scope))
    # package-lock.json (v1 dependencies / v2+ packages)
    for rel in files.get("package-lock.json", []):
        try:
            data = json.loads(read_text(os.path.join(root, rel)))
        except (ValueError, OSError):
            continue
        seen = set()
        pkgs = data.get("packages", {}) or {}
        for key, meta in pkgs.items():
            if not key:
                continue
            name = key.split("node_modules/")[-1]
            ver = clean_version(meta.get("version", ""))
            k = (name, ver)
            if k in seen:
                continue
            seen.add(k)
            out.append(make_finding("npm", name, ver, rel, category="library",
                                    pinned=True, purl=purl_for("npm", name, ver),
                                    note="lockfile"))
        for name, meta in (data.get("dependencies", {}) or {}).items():
            ver = clean_version(meta.get("version", "")) if isinstance(meta, dict) else clean_version(meta)
            k = (name, ver)
            if k in seen:
                continue
            seen.add(k)
            out.append(make_finding("npm", name, ver, rel, category="library",
                                    pinned=True, purl=purl_for("npm", name, ver),
                                    note="lockfile"))
    # yarn.lock / pnpm-lock.yaml - simple version extraction
    for lockname, eco in (("yarn.lock", "npm"), ("pnpm-lock.yaml", "npm"), ("bun.lockb", "npm")):
        for rel in files.get(lockname, []):
            lines = read_lines(os.path.join(root, rel))
            for i, line in enumerate(lines, 1):
                m = re.match(r'^["\']?(@?[^@"\']+?)@[~^]?[\d]', line.strip())
                if m and ("version" in line or ":" in line):
                    name = m.group(1).strip('"\'')
                    # find version on following indented line(s)
                    ver = ""
                    for j in range(i, min(i + 4, len(lines))):
                        vm = re.search(r'version\s*[:=]?\s*["\']?([\d][^\s"\',]*)', lines[j - 1])
                        if vm:
                            ver = clean_version(vm.group(1))
                            break
                    if name and ver:
                        out.append(make_finding(eco, name, ver, rel, line=i,
                                                pinned=True, purl=purl_for(eco, name, ver),
                                                note=lockname))


def scan_python(root, files, out):
    # requirements*.txt
    for key in [k for k in files if re.match(r'^requirements.*\.txt$', k)]:
        for rel in files[key]:
            for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
                s = line.strip()
                if not s or s.startswith("#") or s.startswith("-"):
                    continue
                s = s.split("#", 1)[0].strip()
                m = re.match(r'^([A-Za-z0-9_.\-]+)\s*([<>=!~]=?|==|!=|>=|<=|~=)\s*([^;,\s]+)', s)
                if m:
                    name, op, ver = m.group(1), m.group(2), clean_version(m.group(3))
                    out.append(make_finding("pypi", name, ver, rel, line=i,
                                            pinned=(op == "=="), version_raw=op + ver,
                                            purl=purl_for("pypi", name, ver),
                                            note="requirements"))
                else:
                    m2 = re.match(r'^([A-Za-z0-9_.\-]+)$', s)
                    if m2:
                        out.append(make_finding("pypi", m2.group(1), "", rel, line=i,
                                                pinned=False, version_raw="(unpinned)",
                                                purl=purl_for("pypi", m2.group(1), ""),
                                                note="requirements"))
    # pyproject.toml - dependencies + requires-python (lightweight TOML scan)
    for rel in files.get("pyproject.toml", []):
        text = read_text(os.path.join(root, rel))
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            mp = re.search(r'requires-python\s*=\s*["\']([^"\']+)', line)
            if mp:
                out.append(make_finding("runtime", "python", clean_version(mp.group(1)), rel,
                                        line=i, category="runtime", version_raw=mp.group(1),
                                        pinned=False, note="requires-python"))
        # [project] dependencies and poetry dependencies style entries "name = "version""
        in_deps = False
        for i, line in enumerate(lines, 1):
            st = line.strip()
            if re.match(r'^\[.*dependenc', st) or re.match(r'^dependencies\s*=\s*\[', st):
                in_deps = True
            elif st.startswith("[") and not re.match(r'^\[.*dependenc', st):
                in_deps = False
            m = re.match(r'["\']?([A-Za-z0-9_.\-]+)["\']?\s*=\s*["\']([^"\']+)["\']', st)
            if m and in_deps:
                name, ver = m.group(1), clean_version(m.group(2))
                ver = re.sub(r'^[<>=!~^]+', "", ver)
                out.append(make_finding("pypi", name, ver, rel, line=i,
                                        pinned=False, version_raw=m.group(2),
                                        purl=purl_for("pypi", name, ver), note="pyproject"))
            # PEP621 array style: dependencies = ["numpy>=1.24", "pandas==2.1.0"]
            # Also handles multi-line arrays where each line has one quoted item.
            if in_deps:
                for item in re.findall(r'["\']([^"\']+)["\']', st):
                    ma = re.match(r'^([A-Za-z0-9_.\-]+)\s*([<>=!~]=?|>=|<=|~=)?\s*([^;\s]*)', item)
                    if ma and ma.group(1) and not ma.group(1).startswith(("python", "额外的")):
                        pname = ma.group(1)
                        pop = ma.group(2) or ""
                        pver = clean_version(ma.group(3))
                        if not pver:
                            continue
                        out.append(make_finding("pypi", pname, pver, rel, line=i,
                                                pinned=(pop == "=="), version_raw=pop + pver,
                                                purl=purl_for("pypi", pname, pver), note="pyproject"))
    # Pipfile
    for rel in files.get("pipfile", []):
        text = read_text(os.path.join(root, rel))
        for i, line in enumerate(text.splitlines(), 1):
            m = re.match(r'\s*([A-Za-z0-9_.\-]+)\s*=\s*["\']([^"\']*)["\']', line)
            if m and m.group(1) not in ("python_version", "python_full_version"):
                name, ver = m.group(1), clean_version(re.sub(r'^[<>=!~^]+', "", m.group(2)))
                out.append(make_finding("pypi", name, ver, rel, line=i,
                                        pinned=bool(m.group(2).startswith("==")),
                                        version_raw=m.group(2),
                                        purl=purl_for("pypi", name, ver), note="Pipfile"))
            mv = re.search(r'python_version\s*=\s*["\']([\d.]+)["\']', line)
            if mv:
                out.append(make_finding("runtime", "python", mv.group(1), rel, line=i,
                                        category="runtime", note="Pipfile"))
    # poetry.lock / Pipfile.lock / uv.lock - pinned
    for lk in ("poetry.lock", "pipfile.lock", "uv.lock"):
        for rel in files.get(lk, []):
            text = read_text(os.path.join(root, rel))
            lines = text.splitlines()
            for i, line in enumerate(lines, 1):
                m = re.match(r'^name\s*=\s*["\']([^"\']+)["\']', line.strip())
                if m:
                    ver = ""
                    for j in range(i, min(i + 3, len(lines) + 1)):
                        vm = re.match(r'^version\s*=\s*["\']([^"\']+)["\']', lines[j - 1].strip())
                        if vm:
                            ver = clean_version(vm.group(1))
                            break
                    out.append(make_finding("pypi", m.group(1), ver, rel, line=i,
                                            pinned=True, purl=purl_for("pypi", m.group(1), ver),
                                            note=lk))


def _tag(t):
    """Strip XML namespace from an ElementTree tag."""
    return t.split("}")[-1]


def _collect_maven_properties(root, files):
    """Phase 1: gather <properties> and project version from every pom.xml.

    Returns a dict mapping each pom's relative path to its property dict,
    plus a global merged property dict. Child poms inherit parent properties;
    a global merge handles single-file scans and cross-module references.
    Also resolves Maven parent <relativePath> and relative parent poms.
    """
    per_file = {}
    pom_by_path = {}
    for rel in files.get("pom.xml", []):
        text = read_text(os.path.join(root, rel))
        try:
            tree = ET.fromstring(text)
        except ET.ParseError:
            per_file[rel] = {}
            continue
        props = {}
        # direct <properties> child of <project>
        for elem in tree.iter():
            if _tag(elem.tag) == "properties":
                for child in elem:
                    props[_tag(child.tag)] = (child.text or "").strip()
        # parent version as a usable property
        for elem in tree.iter():
            if _tag(elem.tag) == "parent":
                pv = None
                for child in elem:
                    if _tag(child.tag) == "version":
                        pv = (child.text or "").strip()
                if pv:
                    props["project.parent.version"] = pv
                    props["pom.parent.version"] = pv
        # project's own version
        for child in tree:
            if _tag(child.tag) == "version" and (child.text or "").strip():
                props["project.version"] = (child.text or "").strip()
                props["pom.version"] = (child.text or "").strip()
        props.setdefault("project.groupId", "")
        per_file[rel] = props
        pom_by_path[rel] = tree

    # Inherit: for each pom, merge parent pom properties (parent first, child overrides)
    def parent_relpath(rel, tree):
        for elem in tree.iter():
            if _tag(elem.tag) == "parent":
                rp = None
                for child in elem:
                    if _tag(child.tag) == "relativePath":
                        rp = (child.text or "").strip()
                rp = rp if rp is not None else "../pom.xml"
                if not rp:
                    return None
                base = os.path.dirname(rel)
                cand = os.path.normpath(os.path.join(base, rp)).replace(os.sep, "/")
                if cand in pom_by_path:
                    return cand
        return None

    for rel in list(per_file.keys()):
        seen = set()
        cur = rel
        chain = []
        while cur in pom_by_path and cur not in seen:
            seen.add(cur)
            chain.append(cur)
            cur = parent_relpath(cur, pom_by_path[cur])
        # chain = [child, parent, grandparent...]; merge deepest-first (root wins as base)
        merged = {}
        for p in reversed(chain):
            merged.update(per_file[p])
        per_file[rel] = merged

    # Do NOT build a global merged property table: in a monorepo two modules may
    # define the same property name with different values, and a global merge
    # would make module A resolve its dependency with module B's value (cross-talk).
    # Each pom resolves strictly from its own inheritance chain.
    return per_file


def scan_java(root, files, out):
    # ---- Maven: two-phase properties resolution ----
    per_file = _collect_maven_properties(root, files)
    for rel in files.get("pom.xml", []):
        text = read_text(os.path.join(root, rel))
        # Only this pom's own inheritance chain; no cross-module property bleed.
        props = per_file.get(rel, {})
        try:
            tree = ET.fromstring(text)
        except ET.ParseError:
            continue
        for elem in tree.iter():
            if _tag(elem.tag) in ("dependency", "plugin", "pluginDependency"):
                gid = ver = aid = None
                for child in elem:
                    ct = _tag(child.tag)
                    if ct == "groupId":
                        gid = (child.text or "").strip()
                    elif ct == "artifactId":
                        aid = (child.text or "").strip()
                    elif ct == "version":
                        ver = (child.text or "").strip()
                if not aid:
                    continue
                name = ("%s:%s" % (gid, aid)) if gid else aid
                ver_raw = clean_version(ver)
                resolved = clean_version(resolve_placeholders(ver_raw, props))
                pinned = is_exact_version(resolved)
                note = "pom.xml"
                if resolved and resolved != ver_raw:
                    note = "pom.xml; resolved from property %s" % ver_raw
                elif has_placeholder(resolved):
                    note = "pom.xml; UNRESOLVED property %s" % resolved
                out.append(make_finding(
                    "maven", name, resolved, rel,
                    category="framework" if any(x in (aid or "") for x in
                                                ("spring", "spring-boot", "struts", "hibernate", "mybatis")) else "library",
                    pinned=pinned, version_raw=ver_raw,
                    purl=purl_for("maven", name, resolved) if pinned else None, note=note))
        # java.version / compiler source/target as runtime hints (resolve too)
        for m in re.finditer(r'<(java\.version|maven\.compiler\.source|maven\.compiler\.target)>([^<]+)<', text):
            jv = clean_version(resolve_placeholders(m.group(2), props))
            if jv:
                out.append(make_finding("runtime", "java", jv, rel,
                                        category="runtime", pinned=is_exact_version(jv), note=m.group(1)))

    # ---- Gradle: gather properties from gradle.properties, resolve ${...} ----
    gradle_props = {}
    for rel in files.get("gradle.properties", []):
        for line in read_lines(os.path.join(root, rel)):
            m = re.match(r'\s*([\w.\-]+)\s*=\s*(\S+)', line)
            if m and not m.group(1).startswith("systemProp."):
                gradle_props[m.group(1)] = m.group(2).strip()
    for key in ("build.gradle", "build.gradle.kts"):
        for rel in files.get(key, []):
            for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
                m = re.search(r"['\"]([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([^'\"]+)['\"]", line)
                if m:
                    name = "%s:%s" % (m.group(1), m.group(2))
                    ver_raw = clean_version(m.group(3))
                    resolved = clean_version(resolve_placeholders(ver_raw, gradle_props))
                    pinned = is_exact_version(resolved)
                    out.append(make_finding(
                        "gradle", name, resolved, rel, line=i, pinned=pinned,
                        version_raw=ver_raw,
                        purl=purl_for("gradle", name, resolved) if pinned else None,
                        note=key + ("; resolved/unresolved property" if ver_raw != resolved else "")))
                ms = re.search(r'sourceCompatibility\s*=\s*JavaVersion\.VERSION_?(\d+)', line)
                if ms:
                    out.append(make_finding("runtime", "java", ms.group(1), rel, line=i,
                                            category="runtime", note="sourceCompatibility"))
    for rel in files.get("gradle.properties", []):
        for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
            m = re.match(r'\s*(java\.version|sourceCompatibility)\s*=\s*(\S+)', line)
            if m:
                out.append(make_finding("runtime", "java", clean_version(m.group(2)), rel,
                                        line=i, category="runtime", note=m.group(1)))


def scan_go(root, files, out):
    for rel in files.get("go.mod", []):
        for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
            s = line.strip()
            if s.startswith("go "):
                out.append(make_finding("runtime", "go", clean_version(s.split(None, 1)[1]), rel,
                                        line=i, category="runtime", note="go directive"))
            m = re.match(r'^require\s+([\w.\-/]+)\s+(v[\d.][^\s]*)', s)
            if m:
                out.append(make_finding("gomod", m.group(1), clean_version(m.group(2)), rel,
                                        line=i, pinned=True, purl=purl_for("gomod", m.group(1), m.group(2)),
                                        note="go.mod"))
            if s.startswith("require ("):
                continue
            m2 = re.match(r'^([\w.\-/]+)\s+(v[\d.][^\s]*)', s)
            if m2 and not s.startswith("//"):
                out.append(make_finding("gomod", m2.group(1), clean_version(m2.group(2)), rel,
                                        line=i, pinned=True, purl=purl_for("gomod", m2.group(1), m2.group(2)),
                                        note="go.mod"))


def scan_rust(root, files, out):
    for rel in files.get("cargo.toml", []):
        in_deps = False
        for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
            st = line.strip()
            if st.startswith("["):
                in_deps = st in ("[dependencies]", "[dev-dependencies]", "[build-dependencies]",
                                 "[workspace.dependencies]")
            m = re.match(r'([A-Za-z0-9_.\-]+)\s*=\s*["\']([^"\']+)["\']', st)
            if m and in_deps:
                name, ver = m.group(1), clean_version(re.sub(r'^[<>=!~^]+', "", m.group(2)))
                out.append(make_finding("cargo", name, ver, rel, line=i,
                                        pinned=False, purl=purl_for("cargo", name, ver), note="Cargo.toml"))
    for rel in files.get("cargo.lock", []):
        text = read_text(os.path.join(root, rel))
        for m in re.finditer(r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text):
            out.append(make_finding("cargo", m.group(1), clean_version(m.group(2)), rel,
                                    pinned=True, purl=purl_for("cargo", m.group(1), m.group(2)),
                                    note="Cargo.lock"))


def scan_php(root, files, out):
    for rel in files.get("composer.json", []):
        try:
            data = json.loads(read_text(os.path.join(root, rel)))
        except (ValueError, OSError):
            continue
        for key in ("require", "require-dev"):
            for name, ver in (data.get(key, {}) or {}).items():
                ver = clean_version(re.sub(r'^[<>=!~^]+', "", str(ver)))
                out.append(make_finding("composer", name, ver, rel,
                                        category="framework" if name in ("laravel/framework", "symfony/symfony") else "library",
                                        pinned=False, purl=purl_for("composer", name, ver), note=key))
            if "php" in (data.get(key, {}) or {}):
                pv = data[key]["php"]
                out.append(make_finding("runtime", "php", clean_version(re.sub(r'^[<>=!~^]+', "", str(pv))),
                                        rel, category="runtime", pinned=False, version_raw=str(pv)))


def scan_ruby(root, files, out):
    for rel in files.get("gemfile", []):
        for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
            m = re.match(r"\s*gem\s+['\"]([^'\"]+)['\"]\s*,?\s*['\"]?([~<>=]*\s*[\d.]+)?", line)
            if m:
                name = m.group(1)
                ver = clean_version((m.group(2) or "").strip())
                out.append(make_finding("rubygems", name, ver, rel, line=i,
                                        pinned=False, purl=purl_for("rubygems", name, ver), note="Gemfile"))
    for rel in files.get("gemfile.lock", []):
        in_specs = False
        for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
            if re.search(r'\bspecs:|SPECIFICATIONS', line):
                in_specs = True
            if in_specs:
                m = re.match(r'^\s{4}([A-Za-z0-9_.\-]+)\s+\(([^)]+)\)', line)
                if m:
                    out.append(make_finding("rubygems", m.group(1), clean_version(m.group(2)), rel,
                                            line=i, pinned=True,
                                            purl=purl_for("rubygems", m.group(1), m.group(2)),
                                            note="Gemfile.lock"))


def scan_dotnet(root, files, out):
    for key in [k for k in files if k.endswith((".csproj", ".fsproj", ".vbproj"))]:
        for rel in files[key]:
            text = read_text(os.path.join(root, rel))
            try:
                tree = ET.fromstring(text)
                for elem in tree.iter():
                    if elem.tag.split("}")[-1] == "PackageReference":
                        name = elem.attrib.get("Include", "")
                        ver = clean_version(elem.attrib.get("Version", ""))
                        if name:
                            out.append(make_finding("nuget", name, ver, rel,
                                                    pinned=bool(ver), purl=purl_for("nuget", name, ver),
                                                    note=key))
            except ET.ParseError:
                for i, line in enumerate(text.splitlines(), 1):
                    m = re.search(r'PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"', line)
                    if m:
                        out.append(make_finding("nuget", m.group(1), clean_version(m.group(2)), rel,
                                                line=i, pinned=True,
                                                purl=purl_for("nuget", m.group(1), m.group(2)), note=key))
    for rel in files.get("global.json", []):
        try:
            data = json.loads(read_text(os.path.join(root, rel)))
            sdk = (data.get("sdk", {}) or {}).get("version")
            if sdk:
                out.append(make_finding("runtime", "dotnet-sdk", clean_version(sdk), rel,
                                        category="runtime", pinned=True, note="global.json"))
        except (ValueError, OSError):
            pass


def scan_dart_swift(root, files, out):
    # pubspec.yaml
    for rel in files.get("pubspec.yaml", []):
        in_deps = False
        for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
            st = line.rstrip()
            if re.match(r'^(dependencies|dev_dependencies):', st):
                in_deps = True
                continue
            if re.match(r'^\S', st) and not st.startswith(" "):
                in_deps = False
            m = re.match(r'^\s{2}([A-Za-z0-9_]+):\s*["\']?([^"\'\n#]+)', st)
            if m and in_deps:
                name, ver = m.group(1), clean_version(m.group(2).strip())
                out.append(make_finding("pub", name, ver, rel, line=i,
                                        pinned=False, purl=purl_for("pub", name, ver), note="pubspec.yaml"))
            mv = re.search(r'^\s*sdk:\s*["\']?([\d.]+)', st)
            if mv:
                out.append(make_finding("runtime", "dart", clean_version(mv.group(1)), rel,
                                        line=i, category="runtime", note="dart sdk"))
    for rel in files.get("podfile.lock", []):
        in_pods = False
        for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
            if "PODS:" in line:
                in_pods = True
                continue
            if in_pods:
                m = re.match(r'\s*-\s+([A-Za-z0-9_.\-/]+)\s+\(([^)]+)\)', line)
                if m:
                    out.append(make_finding("cocoapods", m.group(1), clean_version(m.group(2)), rel,
                                            line=i, pinned=True,
                                            purl=purl_for("cocoapods", m.group(1), m.group(2)),
                                            note="Podfile.lock"))
    for rel in files.get("package.swift", []):
        text = read_text(os.path.join(root, rel))
        for m in re.finditer(r'\.package\(\s*url\s*:\s*"([^"]+)"[^)]*from\s*:\s*"([^"]+)"', text):
            name = m.group(1).rstrip("/").split("/")[-1]
            if name.endswith(".git"):
                name = name[:-4]
            out.append(make_finding("swiftpm", name, clean_version(m.group(2)), rel,
                                    pinned=False, purl=purl_for("swiftpm", name, m.group(2)),
                                    note="Package.swift"))


def scan_containers(root, files, out):
    """Dockerfile FROM + docker-compose image + k8s image, plus middleware detection."""
    MIDDLEWARE_HINTS = {
        "redis": "middleware", "mysql": "database", "postgres": "database",
        "postgresql": "database", "mariadb": "database", "mongodb": "database",
        "mongo": "database", "elasticsearch": "middleware", "kafka": "middleware",
        "zookeeper": "middleware", "rabbitmq": "middleware", "nginx": "middleware",
        "httpd": "middleware", "apache": "middleware", "tomcat": "middleware",
        "jetty": "middleware", "memcached": "middleware", "minio": "middleware",
        "consul": "middleware", "etcd": "middleware", "nacos": "middleware",
        "jenkins": "tool", "grafana": "tool", "prometheus": "tool",
        "clickhouse": "database", "oracle": "database", "oracle-xe": "database",
        "sqlserver": "database", "mssql": "database", "db2": "database",
        "neo4j": "database", "cassandra": "database", "influxdb": "database",
        "activemq": "middleware", "rocketmq": "middleware", "nats": "middleware",
        "pulsar": "middleware", "kong": "middleware", "traefik": "middleware",
        "haproxy": "middleware", "flink": "middleware", "spark": "middleware",
        "keycloak": "middleware", "vault": "middleware", "opensearch": "middleware",
    }
    def detect_extra(image):
        base = image.split("/")[-1].split(":")[0].split("@")[0].lower()
        for k, cat in sorted(MIDDLEWARE_HINTS.items(), key=lambda x: -len(x[0])):
            if k in base:
                return cat
        return "middleware"

    def split_image(image):
        """Return (name, normalized_version, note).

        Handles tag (redis:7.2-alpine -> 7.2), digest (@sha256: -> unpinned),
        and implicit latest. The normalized numeric-ish version is what NVD CPE
        and Trivy expect; the original tag stays in version_raw at call sites.
        """
        # strip trailing punctuation from flow-style YAML "{image: nginx:1.2}"
        image = image.rstrip("}").rstrip(",").rstrip('"').rstrip("'")
        if "@" in image:
            name = image.split("@", 1)[0]
            return name, "", "digest-pinned (verify image digest)"
        last = image.rsplit("/", 1)[-1]
        if ":" in last:
            name, tag = image.rsplit(":", 1)
            # strip common distro suffixes: 7.2-alpine, 15.4-bookworm, 8.0-jdk17
            m = re.match(r'^(\d[\d.]*(?:-\d+)?)(?:[-_].*)?$', tag)
            ver = m.group(1) if m else tag
            return name, clean_version(ver), ""
        return image, "", "implicit latest (unpinned)"

    for rel in files.get("dockerfile", []):
        for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
            m = re.match(r'\s*FROM\s+([^\s]+)', line, re.I)
            if m:
                image = m.group(1)
                if image.lower() in ("scratch",):
                    continue
                name, ver, vnote = split_image(image)
                note = "Dockerfile FROM" + ("; " + vnote if vnote else "")
                out.append(make_finding("docker", name, ver, rel, line=i,
                                        category=detect_extra(image), pinned=is_exact_version(ver),
                                        version_raw=image, note=note))
    for key in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        for rel in files.get(key, []):
            for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
                m = re.search(r'\bimage:\s*["\']?([^\s"\']+)', line)
                if m:
                    image = m.group(1)
                    name, ver, vnote = split_image(image)
                    note = key + ("; " + vnote if vnote else "")
                    out.append(make_finding("docker", name, ver, rel, line=i,
                                            category=detect_extra(image), pinned=is_exact_version(ver),
                                            version_raw=image, note=note))
    # k8s manifests: any yaml with 'image:'
    for key, rels in files.items():
        if not (key.endswith(".yaml") or key.endswith(".yml")):
            continue
        if key in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            continue
        for rel in rels:
            for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
                m = re.search(r'\bimage:\s*["\']?([^\s"\']+)', line)
                if m and ("/" in m.group(1) or ":" in m.group(1)):
                    image = m.group(1)
                    name, ver, vnote = split_image(image)
                    note = "k8s manifest" + ("; " + vnote if vnote else "")
                    out.append(make_finding("k8s", name, ver, rel, line=i,
                                            category=detect_extra(image), pinned=is_exact_version(ver),
                                            version_raw=image, note=note))

    # Helm Chart.yaml (appVersion)
    for rel in files.get("chart.yaml", []):
        for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
            m = re.match(r'\s*appVersion:\s*["\']?([^"\'\s]+)', line)
            if m:
                out.append(make_finding("helm", rel.split("/")[0] or "chart", clean_version(m.group(1)),
                                        rel, line=i, pinned=True, note="appVersion"))


def scan_misc_runtime(root, files, out):
    """Version files and misc config-based version hints."""
    version_files = {
        ".nvmrc": "node", ".node-version": "node",
        ".python-version": "python", "runtime.txt": "python",
        ".java-version": "java", ".tool-versions": None,
    }
    for key, runtime in version_files.items():
        for rel in files.get(key, []):
            lines = [l.strip() for l in read_lines(os.path.join(root, rel)) if l.strip()]
            if not lines:
                continue
            if runtime:
                out.append(make_finding("runtime", runtime, clean_version(lines[0]), rel,
                                        category="runtime", pinned=True, note=key))
            else:
                # asdf .tool-versions: "nodejs 18.20.0"
                for i, line in enumerate(lines, 1):
                    parts = line.split()
                    if len(parts) >= 2:
                        name = "node" if parts[0] == "nodejs" else parts[0]
                        out.append(make_finding("runtime", name, clean_version(parts[1]), rel,
                                                line=i, category="runtime", pinned=True, note=".tool-versions"))
    # .env files - only version-like keys
    for key, rels in files.items():
        if key.startswith(".env") or key.endswith(".env"):
            for rel in rels:
                for i, line in enumerate(read_lines(os.path.join(root, rel)), 1):
                    m = re.match(r'^(NODE_VERSION|PYTHON_VERSION|JAVA_VERSION|REDIS_VERSION|MYSQL_VERSION|PHP_VERSION|GO_VERSION)\s*=\s*["\']?([^"\'\s]+)', line)
                    if m:
                        out.append(make_finding("runtime", m.group(1).lower().replace("_version", ""),
                                                clean_version(m.group(2)), rel, line=i,
                                                category="runtime", pinned=True, note=key))


# ---------------------------------------------------------------------------
# Orchestration & output
# ---------------------------------------------------------------------------

PARSERS = [
    scan_npm, scan_python, scan_java, scan_go, scan_rust, scan_php,
    scan_ruby, scan_dotnet, scan_dart_swift, scan_containers, scan_misc_runtime,
]


MODULE_MARKERS = ("package.json", "pom.xml", "build.gradle", "build.gradle.kts",
                  "go.mod", "cargo.toml", "composer.json", "pyproject.toml",
                  "setup.py", "gemfile", "pubspec.yaml", "*.csproj")


def infer_module(source, root_files):
    """Infer which sub-project/module a finding belongs to in a monorepo.

    Walk up from the finding's directory looking for the nearest directory that
    itself contains a project marker (package.json, pom.xml, ...). Return that
    directory as the module label; root-level findings are labeled "(root)".
    """
    parts = source.split("/")
    if len(parts) <= 1:
        return "(root)"
    dirs = ["/".join(parts[:i]) for i in range(1, len(parts))]  # ancestors, shallow->deep
    marker_names = {m for m in MODULE_MARKERS if not m.startswith("*")}
    for d in reversed(dirs):  # nearest ancestor first
        for mf in root_files:
            if "/" in mf and mf.startswith(d + "/"):
                tail = mf[len(d) + 1:]
                if tail.lower() in marker_names or tail.lower().endswith(".csproj"):
                    return d
    return "(root)"


def detect_conflicts(findings):
    """Find components used at multiple distinct pinned versions across modules."""
    vers = {}
    for f in findings:
        if not f["pinned"] or not f["version"]:
            continue
        key = (f["ecosystem"], f["name"])
        vers.setdefault(key, {}).setdefault(f["version"], set()).add(f.get("module", "(root)"))
    conflicts = []
    for (eco, name), vmap in sorted(vers.items()):
        if len(vmap) > 1:
            conflicts.append({
                "ecosystem": eco,
                "name": name,
                "versions": [
                    {"version": v, "modules": sorted(mods)} for v, mods in sorted(vmap.items())
                ],
            })
    return conflicts


def scan(root, max_bytes):
    files = discover(root, max_bytes)
    findings = []
    for parser in PARSERS:
        try:
            parser(root, files, findings)
        except Exception as exc:  # keep scanning other ecosystems on parser error
            print("warning: parser %s failed: %s" % (parser.__name__, exc), file=sys.stderr)
    # de-duplicate exact same (ecosystem,name,version,source,line)
    seen = set()
    unique = []
    for f in findings:
        k = (f["ecosystem"], f["name"], f["version"], f["source"], f["line"])
        if k not in seen:
            seen.add(k)
            unique.append(f)
    # annotate module ownership for monorepo projects
    all_rel = [p for paths in files.values() for p in paths]
    for f in unique:
        f["module"] = infer_module(f["source"], all_rel)
    unique.sort(key=lambda f: (f["module"], f["ecosystem"], f["name"], f["source"]))
    return files, unique


def build_report(root, files, findings):
    by_eco = {}
    for f in findings:
        by_eco.setdefault(f["ecosystem"], []).append(f)
    by_module = {}
    for f in findings:
        by_module.setdefault(f.get("module", "(root)"), []).append(f)
    conflicts = detect_conflicts(findings)
    # distinct pinned components (middleware dedup view)
    distinct = {}
    for f in findings:
        if f["pinned"] and f["version"]:
            distinct.setdefault((f["ecosystem"], f["name"], f["version"]), 0)
            distinct[(f["ecosystem"], f["name"], f["version"])] += 1
    return {
        "schema": "code-audit/stack-inventory/v1",
        "scanner": "scan_stack.py",
        "scanner_version": VERSION,
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(),
        "project_root": os.path.abspath(root),
        "summary": {
            "total_findings": len(findings),
            "ecosystems": len(by_eco),
            "modules": len(by_module),
            "distinct_pinned_components": len(distinct),
            "version_conflicts": len(conflicts),
            "pinned_count": sum(1 for f in findings if f["pinned"]),
            "unpinned_count": sum(1 for f in findings if not f["pinned"]),
            "files_scanned": sum(len(v) for v in files.values()),
        },
        "by_module": {m: len(fs) for m, fs in sorted(by_module.items())},
        "version_conflicts": conflicts,
        "findings": findings,
    }


def to_markdown(report):
    r = report
    lines = [
        "# 技术栈扫描报告",
        "",
        "- 扫描根目录：`%s`" % r["project_root"],
        "- 生成时间：%s" % r["generated_at"],
        "- 发现项：**%d**，生态：**%d**，模块：**%d**，去重后精确组件：**%d**，版本冲突：**%d**，精确版本：**%d**，范围版本：**%d**，扫描文件：**%d**" % (
            r["summary"]["total_findings"], r["summary"]["ecosystems"],
            r["summary"].get("modules", 0), r["summary"].get("distinct_pinned_components", 0),
            r["summary"].get("version_conflicts", 0),
            r["summary"]["pinned_count"], r["summary"]["unpinned_count"],
            r["summary"]["files_scanned"]),
        "",
    ]
    # version conflicts first: highest-signal for large/multi-module projects
    conflicts = r.get("version_conflicts", [])
    if conflicts:
        lines += ["## 版本冲突（同一组件多版本）", "",
                  "同一组件在不同模块出现多个精确版本，建议统一以减少攻击面与补丁遗漏。", "",
                  "| 生态 | 组件 | 版本 → 所在模块 |", "|---|---|---|"]
        for c in conflicts:
            vdetails = "; ".join(
                "%s ← %s" % (v["version"], ", ".join(v["modules"])) for v in c["versions"])
            lines.append("| %s | %s | %s |" % (c["ecosystem"], c["name"], vdetails))
        lines.append("")
    # module summary
    bm = r.get("by_module", {})
    if len(bm) > 1:
        lines += ["## 按模块汇总", "", "| 模块 | 发现项 |", "|---|---:|"]
        for m, n in sorted(bm.items()):
            lines.append("| %s | %d |" % (m, n))
        lines.append("")
    lines += [
        "## 按生态汇总",
        "",
        "| 生态 | 发现项 | 精确版本 | 范围版本 |",
        "|---|---:|---:|---:|",
    ]
    by_eco = {}
    for f in r["findings"]:
        by_eco.setdefault(f["ecosystem"], []).append(f)
    for eco, fs in sorted(by_eco.items()):
        lines.append("| %s | %d | %d | %d |" % (
            eco, len(fs), sum(1 for x in fs if x["pinned"]),
            sum(1 for x in fs if not x["pinned"])))
    lines += ["", "## 明细（模块 / 生态 / 组件 / 版本 / 来源）", "",
              "| 模块 | 生态 | 组件 | 版本 | 类别 | 精确 | 来源文件 | 行 |",
              "|---|---|---|---|---|:--:|---|---:|"]
    for f in r["findings"]:
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %d |" % (
            f.get("module", "(root)"), f["ecosystem"], f["name"] or "-",
            f["version"] or "(未指定)", f["category"], "是" if f["pinned"] else "否",
            f["source"], f["line"]))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Scan a project's full technology stack and dependencies.")
    ap.add_argument("root", help="project root directory")
    ap.add_argument("--json", dest="json_out", help="write JSON inventory to this path")
    ap.add_argument("--md", dest="md_out", help="write Markdown report to this path")
    ap.add_argument("--max-bytes", dest="max_bytes", type=int, default=5 * 1024 * 1024,
                    help="skip files larger than this (default 5MB)")
    ap.add_argument("--quiet", action="store_true", help="suppress stdout summary")
    args = ap.parse_args()

    root = args.root
    if not os.path.isdir(root):
        print("error: not a directory: %s" % root, file=sys.stderr)
        return 1

    files, findings = scan(root, args.max_bytes)
    report = build_report(root, files, findings)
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
        print(md if not args.json_out and not args.md_out else
              "scanned %d findings across %d ecosystems (json=%s md=%s)" % (
                  report["summary"]["total_findings"], report["summary"]["ecosystems"],
                  args.json_out or "-", args.md_out or "-"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
