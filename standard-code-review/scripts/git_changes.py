#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Git 变更集采集：校验提交连续性并输出可审计的 commit/file diff 元数据。

只读取 Git 对象和工作区状态，不 checkout、不改源码。原始补丁不写入报告，
只保留文件、hunk 统计和高风险变更信号，避免把新增凭据复制到审计产物。
零依赖，Python 3.8+。
"""
import argparse
import ast
import atexit
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone


class GitChangeError(RuntimeError):
    pass


ROUTE_AUTH_RE = re.compile(
    r"@(Request|Get|Post|Put|Delete|Patch)Mapping\b|addInterceptors|addPathPatterns|"
    r"excludePathPatterns|SecurityFilterChain|EnableWebSecurity|PreAuthorize|"
    r"ControllerToken|OncePerRequestFilter|implements\s+Filter", re.I)
CRYPTO_AUTH_RE = re.compile(
    r"Cipher\.getInstance|MessageDigest|getInstance\(|PasswordEncoder|SecretKey|"
    r"PrivateKey|PublicKey|HmacSHA|TokenService|verifyToken|checkSign|verifySign", re.I)
DEPENDENCY_NAMES = {
    "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "pyproject.toml", "poetry.lock", "pipfile", "pipfile.lock", "uv.lock",
    "go.mod", "go.sum", "cargo.toml", "cargo.lock", "composer.json", "composer.lock",
    "gemfile", "gemfile.lock", "packages.lock.json", "project.assets.json", "dockerfile",
    "docker-compose.yml", "docker-compose.yaml", "chart.yaml",
}
GLOBAL_CONFIG_RE = re.compile(
    r"(^|/)(application[^/]*\.(properties|ya?ml)|bootstrap[^/]*\.(properties|ya?ml)|"
    r"nginx\.conf|[^/]*gateway[^/]*\.(properties|ya?ml|conf))$", re.I)
MAX_SIGNAL_DIFF_BYTES = 8 * 1024 * 1024
SECURITY_FILE_RE = re.compile(r"(Auth|Token|Sign|Crypto|Cipher|Security|Permission|Interceptor|Filter)", re.I)


def utcnow():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def write_json(path, doc):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)


def git(root, *args, check=True, timeout=60):
    exe = shutil.which("git")
    if not exe:
        raise GitChangeError("本机未找到 git")
    proc = subprocess.run(
        [exe, "-C", os.path.abspath(root), "--no-optional-locks"] + list(args),
        capture_output=True, text=True, timeout=timeout, errors="replace")
    if check and proc.returncode != 0:
        raise GitChangeError("git %s 失败：%s" % (
            " ".join(args), (proc.stderr or proc.stdout).strip()[:300]))
    return proc


def repository_root(root):
    proc = git(root, "rev-parse", "--show-toplevel")
    return os.path.abspath(proc.stdout.strip())


def resolve_commit(root, revision):
    revision = revision or "HEAD"
    proc = git(root, "rev-parse", "--verify", revision + "^{commit}")
    return proc.stdout.strip()


def verify_scanned_file_hashes(root, target_commit, file_hashes):
    """比对引擎实际读取的字节与 target blob，防止运行中脏写后恢复造成错误 commit 绑定。"""
    if not file_hashes:
        return []
    repo = repository_root(root)
    prefix = os.path.relpath(os.path.realpath(root), os.path.realpath(repo)).replace(os.sep, "/")
    paths = sorted(file_hashes)
    if any("\n" in p or "\r" in p for p in paths):
        return [{"file": p, "reason": "路径含换行，无法安全校验 Git blob"} for p in paths if "\n" in p or "\r" in p]
    requests = []
    for path in paths:
        object_path = path if prefix == "." else prefix + "/" + path
        requests.append("%s:%s" % (target_commit, object_path))
    exe = shutil.which("git")
    if not exe:
        return [{"file": p, "reason": "本机未找到 git"} for p in paths]
    proc = subprocess.run([exe, "-C", repo, "cat-file", "--batch"],
                          input=("\n".join(requests) + "\n").encode("utf-8"),
                          capture_output=True, timeout=120)
    if proc.returncode != 0:
        return [{"file": "*", "reason": "git cat-file 校验失败：%s" % proc.stderr.decode("utf-8", "replace")[:200]}]
    import io
    stream = io.BytesIO(proc.stdout)
    errors = []
    for path in paths:
        header = stream.readline().decode("utf-8", "replace").strip()
        if header.endswith(" missing"):
            errors.append({"file": path, "reason": "文件不属于目标 commit（可能是 ignored/untracked 或子目录路径错误）"})
            continue
        try:
            size = int(header.rsplit(" ", 1)[1])
        except (ValueError, IndexError):
            return errors + [{"file": path, "reason": "无法解析 git cat-file 响应：%s" % header[:120]}]
        content = stream.read(size)
        stream.read(1)
        if hashlib.sha256(content).hexdigest() != file_hashes[path]:
            errors.append({"file": path, "reason": "引擎实际读取内容与目标 commit 不一致（运行期间可能发生过修改）"})
    return errors


def materialize_commit_snapshot(root, target_commit):
    """把 target 的已跟踪普通文件展开为只读扫描副本，不 checkout、不改工作区。"""
    repo = repository_root(root)
    prefix = os.path.relpath(os.path.realpath(root), os.path.realpath(repo)).replace(os.sep, "/")
    if prefix.startswith("../"):
        raise GitChangeError("被审目录不在 Git 仓库内")
    args = ["ls-tree", "-r", "-z", target_commit]
    if prefix != ".":
        args += ["--", prefix]
    listing = git(repo, *args, timeout=120).stdout
    expected = set()
    for record in listing.split("\0"):
        if not record:
            continue
        try:
            meta, path = record.split("\t", 1)
            mode, kind, _ = meta.split(" ", 2)
        except ValueError:
            raise GitChangeError("无法解析 git ls-tree 输出")
        if mode == "120000" or kind == "commit":
            raise GitChangeError("审计范围含 symlink/submodule，不能建立可靠的 commit 扫描快照")
        if kind == "blob":
            expected.add(path)
    if any("\n" in p or "\r" in p for p in expected):
        raise GitChangeError("审计范围含换行文件名，不能安全建立 commit 扫描快照")
    tmp = tempfile.mkdtemp(prefix="code-audit-commit-")
    try:
        archive = os.path.join(tmp, "source.tar")
        args = ["archive", "--format=tar", "--output=" + archive, target_commit]
        if prefix != ".":
            args += ["--", prefix]
        git(repo, *args, timeout=300)
        extract_root = os.path.join(tmp, "extract")
        os.makedirs(extract_root)
        extracted = set()
        with tarfile.open(archive, "r") as tf:
            for member in tf:
                name = member.name.replace("\\", "/")
                if os.path.isabs(name) or ".." in name.split("/"):
                    raise GitChangeError("commit 快照包含越界路径")
                if member.isfile():
                    tf.extract(member, extract_root)
                    extracted.add(name)
        missing = sorted(expected - extracted)
        if missing:
            raise GitChangeError("commit 快照缺少跟踪文件（可能配置 export-ignore）：%s" % missing[:5])
        snapshot = extract_root if prefix == "." else os.path.join(extract_root, prefix)
        if not os.path.isdir(snapshot):
            raise GitChangeError("commit 快照目录不存在")
        atexit.register(shutil.rmtree, tmp, ignore_errors=True)
        return snapshot
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def is_ancestor(root, base, target):
    proc = git(root, "merge-base", "--is-ancestor", base, target, check=False)
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    raise GitChangeError("无法校验提交祖先关系：%s" % (proc.stderr or proc.stdout).strip()[:300])


def tracked_worktree_clean(root):
    unstaged = git(root, "diff", "--quiet", "--", check=False)
    staged = git(root, "diff", "--cached", "--quiet", "--", check=False)
    return unstaged.returncode == 0 and staged.returncode == 0


def scope_changes_to_audit_root(changes, audit_root):
    """把仓库根相对路径转换为被审目录相对路径；重复调用保持幂等。"""
    audit_root = os.path.realpath(audit_root)
    if changes.get("paths_relative_to") and os.path.realpath(changes["paths_relative_to"]) == audit_root:
        return changes
    repo_root = os.path.realpath(changes.get("repository_root") or audit_root)
    prefix = os.path.relpath(audit_root, repo_root).replace(os.sep, "/")
    if prefix.startswith("../"):
        raise GitChangeError("被审目录不在 Git 仓库根目录内")
    if prefix == ".":
        changes["paths_relative_to"] = audit_root
        changes.setdefault("outside_files", [])
        return changes
    prefix = prefix.strip("/")

    def convert(path):
        path = (path or "").replace("\\", "/")
        if path == prefix:
            return ""
        if path.startswith(prefix + "/"):
            return path[len(prefix) + 1:]
        return None

    outside = []
    for row in changes.get("files", []):
        original, original_rename = row.get("path"), row.get("old_path")
        path = convert(original)
        old_path = convert(original_rename) if original_rename else ""
        if path is None or (original_rename and old_path is None):
            outside.append({"path": original, "old_path": original_rename, "reason": "变更不在被审目录内"})
            row["outside_scope"] = True
            row["path"] = path or original
            row["old_path"] = old_path or original_rename
        else:
            row["path"] = path
            row["old_path"] = old_path
    changes["outside_files"] = outside
    changes["audit_root"] = audit_root
    changes["scope_prefix"] = prefix
    scoped_untracked, outside_untracked = [], []
    for path in changes.get("untracked_files", []):
        converted = convert(path)
        if converted is None:
            outside_untracked.append(path)
        elif converted:
            scoped_untracked.append(converted)
    changes["untracked_files"] = scoped_untracked
    changes["not_reviewed"] = [
        {"path": p, "reason": "仓库内被审目录外的未跟踪文件，不属于本次子项目范围"}
        for p in outside_untracked
    ] + [x for x in changes.get("not_reviewed", []) if convert(x.get("path")) is not None]
    for row in changes["not_reviewed"]:
        converted = convert(row.get("path"))
        if converted:
            row["path"] = converted
    changes["paths_relative_to"] = audit_root
    return changes


def untracked_files(root, exclude_prefixes=None):
    # 不使用 --exclude-standard：ignored 的 .env/源码同样会被扫描器读取，必须阻止错误的 commit 绑定。
    proc = git(root, "ls-files", "--others", "-z")
    excludes = [x.strip("/") for x in (exclude_prefixes or []) if x]
    files = []
    for path in proc.stdout.split("\0"):
        if not path:
            continue
        norm = path.replace(os.sep, "/")
        if any(norm == p or norm.startswith(p + "/") for p in excludes):
            continue
        files.append(norm)
    return files


def _commits(root, base, target):
    fmt = "%H%x1f%an%x1f%aI%x1f%s"
    proc = git(root, "log", "--reverse", "--format=" + fmt, base + ".." + target)
    commits = []
    for line in proc.stdout.splitlines():
        parts = line.split("\x1f", 3)
        if len(parts) == 4:
            commits.append({"commit": parts[0], "author": parts[1], "date": parts[2], "subject": parts[3]})
    return commits


def _name_status(root, base, target):
    proc = git(root, "diff", "--name-status", "-z", "-M", "--find-copies", base, target)
    fields = proc.stdout.split("\0")
    rows, i = [], 0
    while i < len(fields):
        status = fields[i]
        i += 1
        if not status:
            continue
        code = status[:1]
        if code in ("R", "C"):
            if i + 1 >= len(fields):
                raise GitChangeError("无法解析 rename/copy diff 输出")
            old_path, path = fields[i], fields[i + 1]
            i += 2
        else:
            if i >= len(fields):
                raise GitChangeError("无法解析 name-status diff 输出")
            old_path, path = "", fields[i]
            i += 1
        rows.append({
            "status": code,
            "status_detail": status,
            "path": path.replace(os.sep, "/"),
            "old_path": old_path.replace(os.sep, "/"),
            "added_lines": 0,
            "deleted_lines": 0,
            "binary": False,
            "hunks": [],
            "signals": [],
        })
    return rows


def _merge_numstat(root, base, target, rows):
    # 使用 --no-renames 获得稳定的 path\0 记录，再归并到 rename 行。
    proc = git(root, "diff", "--numstat", "-z", "--no-renames", base, target)
    stats = {}
    for rec in proc.stdout.split("\0"):
        if not rec:
            continue
        parts = rec.split("\t", 2)
        if len(parts) != 3:
            continue
        added, deleted, path = parts
        stats[path.replace(os.sep, "/")] = (added, deleted)
    for row in rows:
        paths = [row["path"]]
        if row["old_path"]:
            paths.append(row["old_path"])
        for path in paths:
            if path not in stats:
                continue
            added, deleted = stats[path]
            if added == "-" or deleted == "-":
                row["binary"] = True
            else:
                row["added_lines"] += int(added)
                row["deleted_lines"] += int(deleted)


def _patch_signals(root, base, target, rows):
    by_path = {r["path"]: r for r in rows}
    old_paths = {r["old_path"]: r for r in rows if r.get("old_path")}
    proc = git(root, "diff", "--no-color", "--no-ext-diff", "--unified=0", "-M", base, target,
               timeout=120)
    raw = proc.stdout
    complete = len(raw.encode("utf-8", errors="replace")) <= MAX_SIGNAL_DIFF_BYTES
    if not complete:
        return False
    current = None

    def header_path(value):
        value = value.strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            try:
                decoded = ast.literal_eval(value)
                return decoded.encode("latin-1").decode("utf-8")
            except (ValueError, UnicodeError, SyntaxError):
                return value[1:-1]
        return value

    for line in raw.splitlines():
        if line.startswith("--- "):
            name = header_path(line[4:])
            if name == "/dev/null":
                current = None
            else:
                if name.startswith("a/"):
                    name = name[2:]
                current = by_path.get(name) or old_paths.get(name)
            continue
        if line.startswith("+++ "):
            name = header_path(line[4:])
            if name == "/dev/null":
                # 纯删除文件保留 --- a/path 对应的行，删除鉴权/加密实现同样属于高风险变更。
                pass
            else:
                if name.startswith("b/"):
                    name = name[2:]
                current = by_path.get(name) or old_paths.get(name)
            continue
        if line.startswith("@@") and current is not None:
            parts = line.split("@@", 2)
            current["hunks"].append(("@@" + parts[1] + "@@") if len(parts) >= 2 else "@@")
            continue
        if current is None or not line or line[0] not in "+-":
            continue
        content = line[1:]
        if ROUTE_AUTH_RE.search(content) and "route_or_auth" not in current["signals"]:
            current["signals"].append("route_or_auth")
        if CRYPTO_AUTH_RE.search(content) and "crypto_or_token" not in current["signals"]:
            current["signals"].append("crypto_or_token")
    return True


def collect_changes(root, base, target="HEAD", out_dir=None):
    """返回 base..target 的变更集；要求 base 是 target 的祖先。"""
    root = repository_root(root)
    base = resolve_commit(root, base)
    target = resolve_commit(root, target or "HEAD")
    if not is_ancestor(root, base, target):
        raise GitChangeError("基线 commit 不是目标 commit 的祖先，不能用连续增量覆盖分支切换或变基")
    rows = _name_status(root, base, target)
    _merge_numstat(root, base, target, rows)
    signals_complete = _patch_signals(root, base, target, rows) if base != target else True
    for row in rows:
        name = os.path.basename(row["path"]).lower()
        if name in DEPENDENCY_NAMES:
            row["signals"].append("dependency")
        if GLOBAL_CONFIG_RE.search(row["path"]):
            row["signals"].append("global_config")
        if SECURITY_FILE_RE.search(name):
            if re.search(r"(Token|Sign|Crypto|Cipher)", name, re.I):
                row["signals"].append("crypto_or_token")
            else:
                row["signals"].append("route_or_auth")
        row["signals"] = sorted(set(row["signals"]))
    excludes = []
    if out_dir:
        out_abs = os.path.abspath(out_dir)
        try:
            rel = os.path.relpath(out_abs, root).replace(os.sep, "/")
            if rel != "." and not rel.startswith("../"):
                excludes.append(rel)
        except ValueError:
            pass
    clean = tracked_worktree_clean(root)
    untracked = untracked_files(root, excludes)
    commits = _commits(root, base, target)
    doc = {
        "schema": "code-audit/changes/v1",
        "generated_at": utcnow(),
        "repository_root": root,
        "base_commit": base,
        "target_commit": target,
        "commits": commits,
        "files": rows,
        "summary": {
            "commits": len(commits),
            "files": len(rows),
            "added": sum(1 for r in rows if r["status"] == "A"),
            "modified": sum(1 for r in rows if r["status"] == "M"),
            "deleted": sum(1 for r in rows if r["status"] == "D"),
            "renamed": sum(1 for r in rows if r["status"] == "R"),
            "binary": sum(1 for r in rows if r["binary"]),
        },
        "tracked_worktree_clean": clean,
        "untracked_files": untracked,
        "signals_analysis_complete": signals_complete,
        "not_reviewed": [
            {"path": p, "reason": "未跟踪文件不属于目标 commit；本次增量不扫描"}
            for p in untracked
        ] + [
            {"path": r["path"], "reason": "二进制或删除文件不能作为当前源码重扫，需按变更记录人工确认"}
            for r in rows if r["binary"]
        ],
    }
    return doc


def build_md(doc):
    lines = [
        "# Git 变更集", "",
        "- 基线：`%s`" % doc["base_commit"],
        "- 目标：`%s`" % doc["target_commit"],
        "- 提交：%d 个 ｜ 文件：%d 个" % (doc["summary"]["commits"], doc["summary"]["files"]),
        "- 工作区已提交内容无改动：%s" % ("是" if doc["tracked_worktree_clean"] else "否"),
        "", "> 本清单只记录变更元数据与风险信号，不保存原始补丁内容。", "",
        "| 状态 | 文件 | 原路径 | +行 | -行 | 风险信号 |", "|---|---|---|---:|---:|---|",
    ]
    for row in doc["files"]:
        lines.append("| %s | `%s` | `%s` | %d | %d | %s |" % (
            row["status_detail"], row["path"], row.get("old_path") or "—",
            row["added_lines"], row["deleted_lines"], "、".join(row["signals"]) or "—"))
    if doc.get("commits"):
        lines += ["", "## 提交清单", "", "| Commit | 作者 | 时间 | 标题 |", "|---|---|---|---|"]
        for c in doc["commits"]:
            lines.append("| `%s` | %s | %s | %s |" % (
                c["commit"][:12], c["author"], c["date"], c["subject"].replace("|", "/")))
    if doc.get("not_reviewed"):
        lines += ["", "## 未纳入增量扫描", ""]
        for row in doc["not_reviewed"]:
            lines.append("- `%s`：%s" % (row["path"], row["reason"]))
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="采集连续 commit 范围内的 Git 变更集")
    ap.add_argument("root", help="Git 项目根目录")
    ap.add_argument("--base", required=True, help="已审计基线 commit")
    ap.add_argument("--target", default="HEAD", help="目标 commit，默认 HEAD")
    ap.add_argument("--out-dir", help="审计输出目录，用于从未跟踪清单排除")
    ap.add_argument("--json", dest="json_out", required=True)
    ap.add_argument("--md", dest="md_out")
    args = ap.parse_args()
    try:
        doc = collect_changes(args.root, args.base, args.target, args.out_dir)
    except (GitChangeError, subprocess.SubprocessError) as exc:
        print("变更集采集失败：%s" % exc, file=sys.stderr)
        return 1
    write_json(args.json_out, doc)
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(build_md(doc))
    print("变更集：%d commits / %d files" % (doc["summary"]["commits"], doc["summary"]["files"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
