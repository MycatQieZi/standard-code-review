#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段1/2回归：不可变快照、Git增量、历史问题关闭与复发、全量回退。"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
SCRIPTS = os.path.join(SKILL, "scripts")
FIXTURE = os.path.join(HERE, "fixtures", "legacy_demo")
sys.path.insert(0, SCRIPTS)

from audit_snapshot import apply_issue_reviews, apply_recheck, collect_current_issues, make_issue, merge_issue_history, write_json  # noqa: E402
from git_changes import GitChangeError, collect_changes, verify_scanned_file_hashes  # noqa: E402
from incremental_planner import plan_incremental  # noqa: E402
from incremental_pipeline import merge_findings  # noqa: E402
from summary_report import attach_issue_identity, collect as collect_summary  # noqa: E402
import audit_pipeline as pipeline_module  # noqa: E402


def load(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


class IncrementalAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="code-audit-incremental-test-")
        self.repo = os.path.join(self.tmp, "repo")
        self.audit = os.path.join(self.tmp, "audit")
        shutil.copytree(FIXTURE, self.repo)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "tester")
        self.git("add", ".")
        self.git("commit", "-qm", "baseline")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def git(self, *args):
        return subprocess.run(["git", "-C", self.repo] + list(args), capture_output=True, text=True, check=True).stdout.strip()

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def script(self, name, args, check=True):
        proc = subprocess.run([sys.executable, os.path.join(SCRIPTS, name)] + args,
                              capture_output=True, text=True)
        if check and proc.returncode != 0:
            self.fail("%s failed: %s%s" % (name, proc.stdout, proc.stderr))
        return proc

    def pipeline(self, mode="auto", extra=None, check=True):
        args = [self.repo, "--out", self.audit, "--project", "fixture", "--mode", mode,
                "--skip-vulns", "--quiet"] + (extra or [])
        return self.script("audit_pipeline.py", args, check)

    def bug_file(self):
        return os.path.join(self.repo, "src/main/java/demo/BugPatterns.java")

    def replace_bug(self, old, new):
        path = self.bug_file()
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn(old, text)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace(old, new))

    def current(self, name):
        return load(os.path.join(self.audit, name))

    def test_exact_empty_file_list_does_not_scan_all(self):
        plan = os.path.join(self.tmp, "empty.json")
        with open(plan, "w", encoding="utf-8") as fh:
            json.dump({"scan_files": []}, fh)
        out = os.path.join(self.tmp, "findings.json")
        self.script("audit_engine.py", [FIXTURE, "--files-from", plan, "--json", out, "--quiet"])
        doc = load(out)
        self.assertEqual(doc["meta"]["files_scanned"], 0)
        self.assertEqual(doc["meta"]["scope"], "partial")
        self.assertFalse([f for f in doc["findings"] if f["status"] == "detected"])

    def test_git_rename_and_non_ancestor_are_explicit(self):
        path = os.path.join(self.repo, "rename.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("one\n")
        base = self.commit("rename base")
        os.rename(path, os.path.join(self.repo, "renamed.txt"))
        target = self.commit("rename target")
        doc = collect_changes(self.repo, base, target)
        row = next(r for r in doc["files"] if r["path"] == "renamed.txt")
        self.assertEqual(row["status"], "R")
        self.git("checkout", "-qb", "side", base)
        with self.assertRaises(GitChangeError):
            collect_changes(self.repo, target, "HEAD")

    def test_unicode_and_space_paths_keep_risk_signals(self):
        paths = [os.path.join(self.repo, "目录", "鉴权.py"), os.path.join(self.repo, "path with space", "Route.py")]
        for path in paths:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('@GetMapping("/old")\n')
        base = self.commit("unicode routes")
        for path in paths:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('@GetMapping("/new")\n')
        target = self.commit("change unicode routes")
        doc = collect_changes(self.repo, base, target)
        for row in doc["files"]:
            self.assertIn("route_or_auth", row["signals"], row["path"])

    def test_copy_env_and_actually_skipped_files(self):
        env = os.path.join(self.repo, ".env")
        with open(env, "w", encoding="utf-8") as fh:
            fh.write("password=SuperSecret123\n")
        changes = {"repository_root": self.repo, "base_commit": "a", "target_commit": "b",
                   "tracked_worktree_clean": True, "signals_analysis_complete": True,
                   "files": [{"status": "A", "path": ".env", "old_path": "", "binary": False, "signals": []}],
                   "not_reviewed": [], "untracked_files": []}
        plan = plan_incremental(self.repo, changes, [], {"source_files": []})
        self.assertIn(".env", plan["scan_files"])

        copied = os.path.join(self.repo, "src/main/java/demo/Copied.java")
        with open(copied, "w", encoding="utf-8") as fh:
            fh.write("class Copied {}\n")
        changes["files"] = [{"status": "C", "path": "src/main/java/demo/Copied.java",
                             "old_path": "src/main/java/demo/BugPatterns.java", "binary": False, "signals": []}]
        plan = plan_incremental(self.repo, changes, [], {"source_files": ["src/main/java/demo/BugPatterns.java"]})
        self.assertNotIn("src/main/java/demo/BugPatterns.java", plan["removed_files"])
        self.assertIn("src/main/java/demo/BugPatterns.java", plan["inherited_files"])

        baseline = {"meta": {"files": ["big.py"]}, "findings": [
            {"rule_id": "R-X", "status": "detected", "location": {"file": "big.py", "line": 1}}
        ]}
        merged = merge_findings(baseline, {"meta": {"files": []}, "findings": []},
                                {"scan_files": ["big.py"], "removed_files": [], "base_commit": "a", "target_commit": "b"})
        self.assertEqual(merged["meta"]["files_scanned"], 0)
        self.assertEqual(merged["findings"][0]["status"], "detected")

    def test_deleted_auth_file_forces_full_review(self):
        os.remove(os.path.join(self.repo, "src/main/java/demo/AuthService.java"))
        target = self.commit("delete auth implementation")
        doc = collect_changes(self.repo, "HEAD~1", target)
        row = next(r for r in doc["files"] if r["path"].endswith("AuthService.java"))
        self.assertTrue(set(row["signals"]) & {"route_or_auth", "crypto_or_token"})
        plan = plan_incremental(self.repo, doc, [], {"source_files": []})
        self.assertTrue(plan["requires_full"])

    def test_close_requires_review_evidence(self):
        issue = make_issue("代码级 Bug", "BUG-1", "demo", "high")
        issue["issue_id"] = "I-test"
        issue["status"] = "fixed_pending"
        path = os.path.join(self.tmp, "reviews.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"reviews": [{"issue_id": "I-test", "status": "fixed", "evidence": "retest"}]}, fh)
        issues, warnings = apply_issue_reviews([issue], path, "abc")
        self.assertEqual(issues[0]["status"], "fixed_pending")
        self.assertTrue(warnings)
        active = make_issue("代码级 Bug", "BUG-2", "still active", "high")
        active["issue_id"] = "I-active"
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"reviews": [{"issue_id": "I-active", "status": "fixed", "evidence": "口头说明",
                                      "reviewer": "tester"}]}, fh)
        active_rows, warnings = apply_issue_reviews([active], path, "abc")
        self.assertEqual(active_rows[0]["status"], "new")
        self.assertTrue(warnings)

    def test_inherited_artifacts_do_not_reopen_closed_or_waived_issues(self):
        previous = make_issue("规范不符合项", "R-SEC-2.6.2", "credential", "high")
        previous["status"] = "fixed"
        current = make_issue("规范不符合项", "R-SEC-2.6.2", "credential", "high")
        merged = merge_issue_history([current], [previous], "new-commit", mode="incremental")
        self.assertEqual(merged[0]["status"], "fixed")

        previous["status"] = "waived"
        merged = merge_issue_history([make_issue("规范不符合项", "R-SEC-2.6.2", "credential", "high")],
                                     [previous], "new-commit", mode="incremental")
        self.assertEqual(merged[0]["status"], "waived")

        fresh = make_issue("规范不符合项", "R-SEC-2.6.2", "credential", "high")
        fresh["fresh_evidence"] = True
        previous["status"] = "fixed"
        merged = merge_issue_history([fresh], [previous], "new-commit", mode="incremental")
        self.assertEqual(merged[0]["status"], "reopened")
        rechecks = [{"issue_id": merged[0]["issue_id"], "status": "fixed_pending", "target_commit": "new-commit"}]
        merged = apply_recheck(merged, rechecks)
        self.assertEqual(merged[0]["status"], "reopened")

    def test_partial_not_found_preserves_global_evidence_and_mode(self):
        baseline = {"meta": {"files": ["A.java"]}, "findings": [
            {"rule_id": "R-X", "status": "detected", "evidence": "A.java 中存在全局配置", "fingerprint": "old"}
        ]}
        delta = {"findings": [{"rule_id": "R-X", "status": "not_found", "evidence": "B.java 未命中"}]}
        merged = merge_findings(baseline, delta, {"scan_files": ["B.java"], "removed_files": [],
                                                  "base_commit": "a", "target_commit": "b"})
        self.assertTrue(any(f["status"] == "detected" and "A.java" in f["evidence"] for f in merged["findings"]))
        noop = merge_findings(baseline, {"findings": []}, {"scan_files": [], "removed_files": [],
                                                           "base_commit": "a", "target_commit": "b"})
        self.assertEqual(noop["meta"]["audit_mode"], "incremental")
        self.assertEqual(noop["meta"]["target_commit"], "b")

    def test_redline_cannot_be_waived_through_issue_reviews(self):
        issue = make_issue("规范不符合项", "R-SEC-2.6.2", "redline", "high", redline=True)
        path = os.path.join(self.tmp, "waiver.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"reviews": [{"issue_id": issue["issue_id"], "status": "waived", "evidence": "风险接受记录",
                                      "reviewer": "tester", "waiver_ref": "W-1"}]}, fh)
        rows, warnings = apply_issue_reviews([issue], path, "abc")
        self.assertEqual(rows[0]["status"], "new")
        self.assertTrue(warnings)

    def test_ignored_untracked_file_prevents_commit_binding(self):
        with open(os.path.join(self.repo, ".gitignore"), "w", encoding="utf-8") as fh:
            fh.write(".env\n")
        self.commit("ignore local env")
        with open(os.path.join(self.repo, ".env"), "w", encoding="utf-8") as fh:
            fh.write("password=SuperSecret123\n")
        self.pipeline("full")
        self.assertFalse(self.current("manifest.json")["commit_bound"])
        self.assertIn(".env", self.current("manifest.json")["untracked_files"])

    def test_repository_subdirectory_uses_audit_root_paths(self):
        sub = os.path.join(self.repo, "sub")
        os.makedirs(sub)
        for name in list(os.listdir(self.repo)):
            if name not in (".git", "sub"):
                os.rename(os.path.join(self.repo, name), os.path.join(sub, name))
        self.commit("nest audited project")
        nested_repo = self.repo
        self.repo = sub
        self.pipeline("full")
        self.replace_bug("\n}", '\n    public String nestedEcho(String value) { return value; }\n}')
        self.commit("nested local change")
        self.pipeline()
        self.assertEqual(self.current("manifest.json")["audit_mode"], "incremental")
        plan = self.current("review_plan.json")
        self.assertIn("src/main/java/demo/BugPatterns.java", plan["scan_files"])
        self.repo = nested_repo

    def test_full_reads_legacy_root_default_inputs(self):
        os.makedirs(self.audit)
        overrides = {
            "R-SEC-2.6.2": {"verdict": "不符合", "severity": "high", "reason": "确认硬编码密钥",
                            "evidence": "src/main/java/demo/CryptoUtil.java:9"},
            "_review": {"reviewed_files": ["src/main/java/demo/CryptoUtil.java"]},
        }
        attack = {"paths": [], "bugs": [{
            "id": "BUG-01", "type": "异常吞噬", "title": "demo", "file": "src/main/java/demo/AuthService.java",
            "line": 6, "why": "w", "trigger": "t", "fix": "f", "rule_refs": ["2.8.3"],
            "confidence": "已证实", "severity": "high",
        }]}
        with open(os.path.join(self.audit, "overrides.json"), "w", encoding="utf-8") as fh:
            json.dump(overrides, fh)
        with open(os.path.join(self.audit, "attack_paths.json"), "w", encoding="utf-8") as fh:
            json.dump(attack, fh)
        self.pipeline("full")
        run_dir = os.path.join(self.audit, self.current("latest.json")["run_dir"])
        self.assertTrue(os.path.isfile(os.path.join(run_dir, "overrides.json")))
        self.assertTrue(os.path.isfile(os.path.join(run_dir, "attack_paths.json")))
        self.assertEqual(len(load(os.path.join(run_dir, "redteam.json"))["bugs"]), 1)
        jd = load(os.path.join(run_dir, "judgment.json"))
        self.assertEqual(jd["meta"]["review_scope"]["reviewed_files"], ["src/main/java/demo/CryptoUtil.java"])
        summary = load(os.path.join(run_dir, "summary_report.json"))
        self.assertTrue(any(item.get("issue_id") for item in summary["items"]))

    def test_supply_chain_matching_and_redteam_list_evidence(self):
        out = os.path.join(self.tmp, "matching")
        os.makedirs(out)
        long_title = "长标题" * 100
        write_json(os.path.join(out, "vulns.json"), {"components": [{
            "name": "demo", "version": "1", "purl": "pkg:maven/demo@1",
            "vulns": [{"id": "GHSA-x", "cve": ["CVE-x"], "summary": long_title, "severity": "HIGH"}],
        }]})
        write_json(os.path.join(out, "license_check.json"), {"findings": [{
            "name": "demo", "version": "1", "purl": "pkg:maven/demo@1", "type": "license",
            "risk": "high_risk", "detail": "d", "action": "a",
        }]})
        issues = collect_current_issues(out, self.repo, "abc")
        write_json(os.path.join(out, "issues.json"), {"issues": issues})
        items, _, _ = collect_summary(out, os.path.join(SKILL, "rules", "rules.json"))
        items = attach_issue_identity(items, out, os.path.join(SKILL, "rules", "rules.json"))
        self.assertEqual(len(items), 2)
        self.assertTrue(all(item.get("issue_id") for item in items))

        write_json(os.path.join(out, "redteam.json"), {"paths": [{
            "id": "ATK-1", "title": "list evidence", "confidence": "已证实", "impact_level": "高",
            "steps": [{"evidence": [{"file": "src/main/java/demo/AuthService.java", "line": 6}]}],
        }], "bugs": []})
        issue = next(i for i in collect_current_issues(out, self.repo, "abc") if i["kind"] == "攻击链")
        self.assertEqual(issue["evidence"]["file"], "src/main/java/demo/AuthService.java")
        self.assertEqual(issue["evidence"]["line"], 6)
        self.assertTrue(issue["evidence"]["raw_line_hash"])

    def test_dirty_bytes_cannot_bind_even_after_worktree_restore(self):
        rel = "src/main/java/demo/BugPatterns.java"
        path = os.path.join(self.repo, rel)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write('\n// String password = "SuperSecret123";\n')
        plan = os.path.join(self.tmp, "scan.json")
        write_json(plan, {"scan_files": [rel]})
        findings = os.path.join(self.tmp, "dirty-findings.json")
        self.script("audit_engine.py", [self.repo, "--files-from", plan, "--json", findings, "--quiet"])
        self.git("checkout", "--", rel)  # 模拟扫描后恢复，单靠 git status 已无法发现。
        hashes = load(findings)["meta"]["file_hashes"]
        errors = verify_scanned_file_hashes(self.repo, self.git("rev-parse", "HEAD"), hashes)
        self.assertTrue(errors)
        self.assertEqual(errors[0]["file"], rel)

    def test_full_other_detectors_use_commit_snapshot_during_transient_dirty(self):
        controller = os.path.join(self.repo, "src/main/java/demo/DemoController.java")
        with open(controller, "r", encoding="utf-8") as fh:
            committed = fh.read()
        original_run_step = pipeline_module.run_step

        def injecting_run_step(script, args, timeout=900):
            if script == "auth_coverage.py":
                with open(controller, "w", encoding="utf-8") as fh:
                    fh.write("class DemoController {}\n")
                try:
                    return original_run_step(script, args, timeout)
                finally:
                    with open(controller, "w", encoding="utf-8") as fh:
                        fh.write(committed)
            return original_run_step(script, args, timeout)

        argv = ["audit_pipeline.py", self.repo, "--out", self.audit, "--project", "fixture",
                "--mode", "full", "--skip-vulns", "--quiet"]
        with mock.patch.object(pipeline_module, "run_step", new=injecting_run_step), \
                mock.patch.object(sys, "argv", argv):
            self.assertEqual(pipeline_module.main(), 0)
        auth = self.current("auth_coverage.json")
        self.assertGreaterEqual(auth["stats"]["anonymous_forward"], 1)
        manifest = self.current("manifest.json")
        self.assertEqual(manifest["scan_mode"], "commit_snapshot")
        self.assertTrue(manifest["commit_bound"])

    def test_full_incremental_lifecycle_and_safe_fallback(self):
        self.pipeline("full")
        manifest = self.current("manifest.json")
        self.assertEqual(manifest["audit_mode"], "full")
        self.assertTrue(manifest["commit_bound"])
        self.assertTrue(os.path.isfile(os.path.join(self.audit, "issues.json")))
        self.assertTrue(os.path.isdir(os.path.join(self.audit, "runs")))
        first_commit = self.git("rev-parse", "HEAD")

        self.replace_bug("\n}", '\n    public String unchangedEcho(String value) { return value; }\n}')
        second_commit = self.commit("local incremental change")
        self.pipeline()
        manifest = self.current("manifest.json")
        delta = self.current("delta_report.json")
        self.assertEqual(manifest["audit_mode"], "incremental")
        self.assertEqual(manifest["baseline_commit"], first_commit)
        self.assertEqual(delta["target_commit"], second_commit)
        self.assertEqual(len(delta["scope"]["scan_files"]), 1)

        credential = '    public String secondCredential() { String apiKey = "1234567890abcdef"; return apiKey; }\n'
        self.replace_bug("\n}", "\n" + credential + "}")
        self.commit("add credential")
        self.pipeline()
        delta = self.current("delta_report.json")
        candidates = [i for i in delta["items"] if i["kind"] == "新增初筛候选" and i["status"] == "new"]
        self.assertEqual(len(candidates), 1)
        issue_id = candidates[0]["issue_id"]
        self.assertIn("待人工确认", delta["conclusion"])

        # 行号移动仍匹配同一个问题，不产生新 ID。
        self.replace_bug("package demo;\n", "package demo;\n\n\n")
        self.commit("shift credential line")
        self.pipeline()
        shifted = [i for i in self.current("issues.json")["issues"] if i["issue_id"] == issue_id]
        self.assertEqual(len(shifted), 1)
        self.assertEqual(shifted[0]["status"], "open")

        self.replace_bug(credential, "")
        self.commit("remove credential")
        self.pipeline()
        pending = [i for i in self.current("issues.json")["issues"] if i["issue_id"] == issue_id]
        self.assertEqual(pending[0]["status"], "fixed_pending")

        invalid = os.path.join(self.tmp, "invalid-review.json")
        with open(invalid, "w", encoding="utf-8") as fh:
            json.dump({"reviews": [{"issue_id": issue_id, "status": "fixed", "evidence": "复扫未命中"}]}, fh)
        self.pipeline(extra=["--issue-reviews", invalid])
        self.assertEqual(self.current("issues.json")["issues"][[i["issue_id"] for i in self.current("issues.json")["issues"]].index(issue_id)]["status"], "fixed_pending")

        review = os.path.join(self.tmp, "review.json")
        with open(review, "w", encoding="utf-8") as fh:
            json.dump({"reviews": [{"issue_id": issue_id, "status": "fixed", "evidence": "复扫未命中且方法已删除",
                                      "reviewer": "tester"}]}, fh)
        self.pipeline(extra=["--issue-reviews", review])
        fixed = [i for i in self.current("issues.json")["issues"] if i["issue_id"] == issue_id][0]
        self.assertEqual(fixed["status"], "fixed")

        self.replace_bug("\n}", "\n" + credential + "}")
        self.commit("reintroduce credential")
        self.pipeline()
        reopened = [i for i in self.current("issues.json")["issues"] if i["issue_id"] == issue_id][0]
        self.assertEqual(reopened["status"], "reopened")

        # 路由边界变化不允许走局部扫描，auto 必须回退全量。
        controller = os.path.join(self.repo, "src/main/java/demo/DemoController.java")
        with open(controller, "r", encoding="utf-8") as fh:
            text = fh.read()
        with open(controller, "w", encoding="utf-8") as fh:
            fh.write(text.replace('/api/profile', '/api/profile-v2'))
        self.commit("change route boundary")
        self.pipeline()
        self.assertEqual(self.current("manifest.json")["audit_mode"], "full")

        # 旧版 JSON 产物必须显式绑定 commit 才能导入。
        legacy_out = os.path.join(self.tmp, "legacy-audit")
        run_dir = os.path.join(self.audit, self.current("latest.json")["run_dir"])
        self.script("audit_snapshot.py", ["import-legacy", run_dir, "--root", self.repo, "--out", legacy_out,
                                          "--base-commit", "HEAD", "--project", "fixture"])
        self.assertEqual(load(os.path.join(legacy_out, "manifest.json"))["audit_mode"], "full")
        self.assertTrue(load(os.path.join(legacy_out, "manifest.json"))["legacy_import"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
