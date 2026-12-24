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

from audit_snapshot import apply_issue_reviews, apply_recheck, collect_current_issues, make_issue, merge_issue_history, write_issues, write_json  # noqa: E402
from git_changes import GitChangeError, collect_changes, verify_scanned_file_hashes  # noqa: E402
from incremental_planner import plan_incremental, recheck_previous_issues  # noqa: E402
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

    def redteam_run(self, doc, name, extra=None):
        source = os.path.join(self.tmp, name + "-input.json")
        output = os.path.join(self.tmp, name + ".json")
        write_json(source, doc)
        args = ["--root", self.repo, "--paths", source, "--out", os.path.join(self.tmp, name + ".md"),
                "--json", output, "--quiet"] + (extra or [])
        self.script("redteam.py", args)
        return load(output)

    def attack_doc(self, commit, snippet='            return "ok";'):
        return {
            "schema": "code-audit/attack-paths/v2",
            "meta": {"target_commit": commit, "reviewer": "tester", "reviewed_at": "2026-12-24T00:00:00+08:00"},
            "paths": [], "bugs": [{
                "id": "BUG-01", "type": "异常吞噬", "title": "demo", "file": "src/main/java/demo/AuthService.java",
                "line": 6, "snippet": snippet, "why": "w", "trigger": "t", "fix": "f",
                "rule_refs": ["2.8.3"], "confidence": "已证实", "severity": "high",
            }],
        }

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

    def test_full_auto_discovered_attack_input_requires_review(self):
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
        rt = load(os.path.join(run_dir, "redteam.json"))
        self.assertEqual(len(rt["bugs"]), 1)
        self.assertEqual(rt["bugs"][0]["freshness"], "stale")
        self.assertEqual(rt["bugs"][0]["_status"], "待复核")
        self.assertEqual(rt["meta"]["current_bugs"], 0)
        self.assertEqual(rt["meta"]["review_required_bugs"], 1)
        jd = load(os.path.join(run_dir, "judgment.json"))
        self.assertEqual(jd["meta"]["review_scope"]["reviewed_files"], ["src/main/java/demo/CryptoUtil.java"])
        summary = load(os.path.join(run_dir, "summary_report.json"))
        self.assertTrue(any(item.get("issue_id") for item in summary["items"]))
        bug_item = next(item for item in summary["items"] if item.get("id") == "BUG-01")
        self.assertEqual(bug_item["severity"], "pending")
        self.assertEqual(bug_item["issue_status"], "stale")

    def test_redteam_version_evidence_and_consistency_gates(self):
        target = self.git("rev-parse", "HEAD")
        current = self.redteam_run(self.attack_doc(target), "rt-current", ["--target-commit", target])
        self.assertEqual(current["meta"]["current_bugs"], 1)
        self.assertEqual(current["bugs"][0]["verification"]["static"], "verified")
        self.assertEqual(current["bugs"][0]["verification"]["dynamic"], "not_executed")

        reviewed_doc = self.attack_doc(target)
        reviewed_doc["bugs"][0]["review"] = {"chain_hash": current["bugs"][0]["chain_hash"]}
        reviewed = self.redteam_run(reviewed_doc, "rt-reviewed-hash", ["--target-commit", target])
        self.assertEqual(reviewed["meta"]["current_bugs"], 1)
        tampered_doc = self.attack_doc(target)
        tampered_doc["bugs"][0]["why"] = "semantic text changed after review"
        tampered_doc["bugs"][0]["review"] = {"chain_hash": current["bugs"][0]["chain_hash"]}
        tampered = self.redteam_run(tampered_doc, "rt-tampered-hash", ["--target-commit", target])
        self.assertEqual(tampered["bugs"][0]["freshness"], "needs_review")
        self.assertIn("chain_hash", "；".join(tampered["bugs"][0]["_review_reasons"]))

        unbound = self.redteam_run(self.attack_doc(target), "rt-unbound")
        self.assertEqual(unbound["bugs"][0]["freshness"], "unbound")
        self.assertEqual(unbound["meta"]["current_bugs"], 0)
        tree_doc = self.attack_doc(target)
        tree_doc["meta"].pop("target_commit")
        tree_doc["meta"]["source_tree_hash"] = "tree-v1"
        tree_bound = self.redteam_run(tree_doc, "rt-tree-bound", ["--source-tree-hash", "tree-v1"])
        self.assertEqual(tree_bound["meta"]["current_bugs"], 1)
        conflicting_tree = self.attack_doc(target)
        conflicting_tree["meta"]["source_tree_hash"] = "old-tree"
        conflict = self.redteam_run(conflicting_tree, "rt-conflicting-tree", [
            "--target-commit", target, "--source-tree-hash", "new-tree"])
        self.assertEqual(conflict["bugs"][0]["freshness"], "stale")

        stale = self.redteam_run(self.attack_doc("old-commit"), "rt-stale", ["--target-commit", target])
        self.assertEqual(stale["meta"]["current_bugs"], 0)
        self.assertEqual(stale["bugs"][0]["freshness"], "stale")
        self.assertEqual(stale["bugs"][0]["verification"]["static"], "pending")

        changed = self.redteam_run(self.attack_doc(target, 'return "changed";'), "rt-changed",
                                   ["--target-commit", target])
        self.assertEqual(changed["bugs"][0]["freshness"], "needs_review")
        self.assertIn("证据片段已变化", "；".join(changed["bugs"][0]["_review_reasons"]))

        chain_doc = self.attack_doc(target)
        chain_doc["bugs"] = []
        chain_doc["paths"] = [{
            "id": "ATK-CHAIN", "title": "multi evidence", "goal": "g", "prerequisites": [],
            "steps": [
                {"action": "first remains", "evidence": {
                    "file": "src/main/java/demo/AuthService.java", "line": 5,
                    "snippet": '        if ("88888888".equals(mobile)) {'}},
                {"action": "second changed", "evidence": {
                    "file": "src/main/java/demo/AuthService.java", "line": 6,
                    "snippet": 'return "vulnerable";'}},
            ],
            "impact": "i", "difficulty": "低", "impact_level": "高", "confidence": "已证实",
            "rule_refs": ["2.5.1"], "fix": "f", "verify": "v",
        }]
        chain = self.redteam_run(chain_doc, "rt-chain-changed", ["--target-commit", target])
        self.assertEqual(chain["meta"]["current_paths"], 0)
        self.assertEqual(chain["paths"][0]["freshness"], "needs_review")
        self.assertEqual(len(chain["paths"][0]["steps"]), 2)

        relocated_doc = self.attack_doc(target)
        relocated_doc["bugs"][0]["line"] = 5
        relocated_doc["bugs"][0]["review"] = {"chain_hash": current["bugs"][0]["chain_hash"]}
        relocated = self.redteam_run(relocated_doc, "rt-relocated", ["--target-commit", target])
        self.assertEqual(relocated["meta"]["current_bugs"], 1)
        self.assertEqual(relocated["bugs"][0]["line"], 6)
        self.assertTrue(relocated["bugs"][0]["anchor_relocated"])

        auth_path = os.path.join(self.tmp, "auth-coverage.json")
        self.script("auth_coverage.py", [self.repo, "--json", auth_path, "--quiet"])
        conflict_doc = self.attack_doc(target)
        conflict_doc["bugs"] = []
        conflict_doc["paths"] = [{
            "id": "ATK-01", "title": "anonymous secure", "goal": "g", "prerequisites": [],
            "claims": [{"type": "endpoint_auth", "endpoint": "ANY /api/secure", "expected": "anonymous"}],
            "steps": [{"action": "call", "evidence": {
                "file": "src/main/java/demo/DemoController.java", "line": 25, "snippet": '        return "ok";'}}],
            "impact": "i", "difficulty": "低", "impact_level": "高", "confidence": "已证实",
            "rule_refs": ["2.5.1"], "fix": "f", "verify": "v",
        }]
        conflict = self.redteam_run(conflict_doc, "rt-conflict", [
            "--target-commit", target, "--auth-coverage", auth_path])
        self.assertEqual(conflict["meta"]["current_paths"], 0)
        self.assertEqual(conflict["paths"][0]["freshness"], "conflicted")
        self.assertIn("与匿名前提冲突", "；".join(conflict["paths"][0]["_review_reasons"]))

    def test_incremental_redteam_is_inherited_not_reverified(self):
        target = self.git("rev-parse", "HEAD")
        attack = os.path.join(self.tmp, "current-attack.json")
        write_json(attack, self.attack_doc(target))
        self.pipeline("full", extra=["--attack-paths", attack])
        rt = self.current("redteam.json")
        self.assertEqual(rt["meta"]["current_bugs"], 1)
        issue = next(i for i in self.current("issues.json")["issues"] if i["kind"] == "代码级 Bug")
        self.assertEqual(issue["verification"], "verified")

        self.replace_bug("\n}", '\n    public String unrelatedChange(String value) { return value; }\n}')
        self.commit("unrelated incremental change")
        self.pipeline()
        self.assertEqual(self.current("manifest.json")["audit_mode"], "incremental")
        rt = self.current("redteam.json")
        self.assertEqual(rt["meta"]["current_bugs"], 0)
        self.assertEqual(rt["bugs"][0]["freshness"], "inherited")
        issue = next(i for i in self.current("issues.json")["issues"] if i["kind"] == "代码级 Bug")
        self.assertEqual(issue["verification"], "pending")
        self.assertEqual(issue["status"], "open")
        summary = self.current("summary_report.json")
        bug_item = next(item for item in summary["items"] if item.get("id") == "BUG-01")
        self.assertEqual(bug_item["severity"], "pending")
        self.assertEqual(bug_item["issue_status"], "inherited")

    def test_stale_redteam_does_not_reopen_closed_issue(self):
        previous = make_issue("代码级 Bug", "BUG-1", "demo", "high")
        previous["status"] = "fixed"
        current = make_issue("代码级 Bug", "BUG-1", "demo", "high", verification="pending")
        current["freshness"] = "stale"
        current["source_refs"] = [{"artifact": "redteam.json", "source_id": "BUG-1"}]
        merged = merge_issue_history([current], [previous], "new-commit", mode="full")
        self.assertEqual(merged[0]["status"], "fixed")

        previous["status"] = "fixed_pending"
        merged = merge_issue_history([current], [previous], "new-commit", mode="full")
        self.assertEqual(merged[0]["status"], "fixed_pending")

    def test_dirty_worktree_requires_source_tree_binding(self):
        target = self.git("rev-parse", "HEAD")
        attack = os.path.join(self.tmp, "dirty-attack.json")
        write_json(attack, self.attack_doc(target))
        with open(self.bug_file(), "a", encoding="utf-8") as fh:
            fh.write("\n// uncommitted content\n")
        self.pipeline("full", extra=["--attack-paths", attack])
        self.assertFalse(self.current("manifest.json")["commit_bound"])
        rt = self.current("redteam.json")
        self.assertEqual(rt["meta"]["current_bugs"], 0)
        self.assertEqual(rt["bugs"][0]["freshness"], "stale")
        self.assertIn("源码树指纹", "；".join(rt["bugs"][0]["_review_reasons"]))

    def test_bug_confidence_aliases_cannot_bypass_review_gate(self):
        target = self.git("rev-parse", "HEAD")
        doc = self.attack_doc(target)
        doc["meta"].pop("reviewer")
        doc["meta"].pop("reviewed_at")
        doc["bugs"][0]["confidence"] = "verified"
        doc["bugs"][0]["snippet"] = ""
        result = self.redteam_run(doc, "rt-bug-alias", ["--target-commit", target])
        self.assertEqual(result["bugs"][0]["confidence"], "已证实")
        self.assertEqual(result["bugs"][0]["_status"], "待复核")
        self.assertEqual(result["meta"]["current_bugs"], 0)
        reasons = "；".join(result["bugs"][0]["_review_reasons"])
        self.assertIn("snippet", reasons)
        self.assertIn("复核人", reasons)

        doc["bugs"][0]["confidence"] = "not-a-confidence"
        invalid = self.redteam_run(doc, "rt-bug-invalid-confidence", ["--target-commit", target])
        self.assertEqual(len(invalid["bugs"]), 0)
        self.assertEqual(len(invalid["rejected_bugs"]), 1)

    def test_recheck_missing_hash_preserves_fixed_pending(self):
        issue = make_issue("代码级 Bug", "BUG-legacy", "legacy", "high", verification="pending")
        issue["status"] = "fixed_pending"
        issue["source_refs"] = [{"artifact": "redteam.json", "source_id": "BUG-legacy"}]
        issue["evidence"] = {"file": "src/main/java/demo/AuthService.java", "line": 6, "raw_line_hash": ""}
        changes = {"target_commit": "new-commit", "files": [{
            "path": "src/main/java/demo/AuthService.java", "status": "M", "old_path": "",
        }]}
        rows = recheck_previous_issues(self.repo, [issue], changes, {"renames": {}})
        self.assertEqual(rows[0]["status"], "fixed_pending")
        self.assertEqual(rows[0]["verification"], "pending")
        self.assertEqual(rows[0]["freshness"], "stale")

    def test_closed_stale_item_cannot_revive_through_metadata_drift(self):
        out = os.path.join(self.tmp, "closed-redteam-consistency")
        os.makedirs(out)
        rt = {"meta": {"generated_at": "one"}, "paths": [], "bugs": [{
            "id": "BUG-1", "type": "异常吞噬", "title": "old bug", "file": "src/main/java/demo/AuthService.java",
            "line": 6, "why": "old", "fix": "f", "confidence": "已证实", "severity": "high",
            "freshness": "stale", "_status": "待复核", "_review_reasons": ["old input"],
        }]}
        write_json(os.path.join(out, "redteam.json"), rt)
        issues = collect_current_issues(out, self.repo, "abc")
        issues[0]["status"] = "fixed"
        write_issues(out, issues, "abc")
        items, _, _ = collect_summary(out, os.path.join(SKILL, "rules", "rules.json"))
        self.assertEqual(attach_issue_identity(items, out, os.path.join(SKILL, "rules", "rules.json")), [])
        self.assertNotIn("BUG-1", "\n".join(pipeline_module.sec_redteam(out)))

        rt["meta"]["generated_at"] = "two"  # 仅元数据漂移，旧 Bug 内容不变。
        write_json(os.path.join(out, "redteam.json"), rt)
        items, _, _ = collect_summary(out, os.path.join(SKILL, "rules", "rules.json"))
        self.assertEqual(attach_issue_identity(items, out, os.path.join(SKILL, "rules", "rules.json")), [])
        self.assertNotIn("BUG-1", "\n".join(pipeline_module.sec_redteam(out)))
        write_json(os.path.join(out, "judgment.json"), {"matrix": [], "verdict_counts": {}})
        self.assertNotIn("BUG-1", "\n".join(pipeline_module.sec_actions(out)))

        issues[0]["status"] = "fixed_pending"
        write_issues(out, issues, "abc")
        items, _, _ = collect_summary(out, os.path.join(SKILL, "rules", "rules.json"))
        items = attach_issue_identity(items, out, os.path.join(SKILL, "rules", "rules.json"))
        bug = next(item for item in items if item.get("id") == "BUG-1")
        self.assertEqual(bug["issue_status"], "fixed_pending")
        self.assertIn("fixed_pending", "\n".join(pipeline_module.sec_redteam(out)))

        issues[0]["status"] = "fixed"
        rt["bugs"][0]["freshness"] = "current"
        rt["bugs"][0]["_status"] = "采信"
        write_json(os.path.join(out, "redteam.json"), rt)
        write_issues(out, issues, "abc")
        self.assertNotIn("BUG-1", "\n".join(pipeline_module.sec_redteam(out)))
        rt["meta"]["generated_at"] = "three"
        write_json(os.path.join(out, "redteam.json"), rt)
        self.assertIn("BUG-1", "\n".join(pipeline_module.sec_redteam(out)))
        items, _, _ = collect_summary(out, os.path.join(SKILL, "rules", "rules.json"))
        items = attach_issue_identity(items, out, os.path.join(SKILL, "rules", "rules.json"))
        bug = next(item for item in items if item.get("id") == "BUG-1")
        self.assertEqual(bug["issue_status"], "current")

    def test_snippet_hash_preserves_literal_and_python_whitespace(self):
        java_rel = "src/main/java/demo/Whitespace.java"
        python_rel = "whitespace_demo.py"
        with open(os.path.join(self.repo, java_rel), "w", encoding="utf-8") as fh:
            fh.write('class Whitespace {\n    String value = "a  b";\n}\n')
        with open(os.path.join(self.repo, python_rel), "w", encoding="utf-8") as fh:
            fh.write('def f():\n    return "x"\n')
        target = self.commit("whitespace evidence")

        java_doc = self.attack_doc(target)
        java_doc["bugs"][0].update({"file": java_rel, "line": 2, "snippet": '    String value = "a b";'})
        changed = self.redteam_run(java_doc, "rt-literal-changed", ["--target-commit", target])
        self.assertEqual(changed["bugs"][0]["freshness"], "needs_review")
        java_doc["bugs"][0]["snippet"] = '    String value = "a  b";'
        exact = self.redteam_run(java_doc, "rt-literal-exact", ["--target-commit", target])
        self.assertEqual(exact["meta"]["current_bugs"], 1)

        python_doc = self.attack_doc(target)
        python_doc["bugs"][0].update({"file": python_rel, "line": 2, "snippet": 'return "x"'})
        changed = self.redteam_run(python_doc, "rt-python-indent", ["--target-commit", target])
        self.assertEqual(changed["bugs"][0]["freshness"], "needs_review")
        python_doc["bugs"][0]["snippet"] = '    return "x"'
        exact = self.redteam_run(python_doc, "rt-python-exact", ["--target-commit", target])
        self.assertEqual(exact["meta"]["current_bugs"], 1)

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
            "steps": [{"evidence": [{"file": "src/main/java/demo/AuthService.java", "line": 6},
                                     {"file": "src/main/java/demo/AuthService.java", "line": 5}]}],
        }], "bugs": []})
        issue = next(i for i in collect_current_issues(out, self.repo, "abc") if i["kind"] == "攻击链")
        self.assertEqual(issue["evidence"]["file"], "src/main/java/demo/AuthService.java")
        self.assertEqual(issue["evidence"]["line"], 6)
        self.assertTrue(issue["evidence"]["raw_line_hash"])
        self.assertEqual(len(issue["evidence_chain"]), 2)

    def test_summary_closed_filter_requires_current_judgment_provenance(self):
        out = os.path.join(self.tmp, "closed-summary")
        os.makedirs(out)
        write_json(os.path.join(out, "judgment.json"), {
            "meta": {"rules_version": "1.0.0"},
            "conclusion": {"verdict": "不通过"},
            "matrix": [{
                "rule_id": "R-SEC-2.6.2", "clause": "2.6.2", "title": "密钥与凭据", "verdict": "不符合",
                "severity_final": "high", "severity_base": "high", "waivable": False, "reason": "已确认",
                "level": "L1", "automation": "AUTO", "source_ref": [],
            }],
        })
        issues = collect_current_issues(out, self.repo, "abc")
        self.assertEqual(len(issues), 1)
        issues[0]["status"] = "fixed"
        write_json(os.path.join(out, "issues.json"), {"issues": issues})
        items, sources, missing = collect_summary(out, os.path.join(SKILL, "rules", "rules.json"))
        items = attach_issue_identity(items, out, os.path.join(SKILL, "rules", "rules.json"))
        # 旧关闭台账不能覆盖人工刚更新的活跃判定。
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["issue_status"], "current")
        # 只有 issues 明确记录对应当前 judgment 的 hash 时，才过滤同步关闭项。
        write_issues(out, issues, "abc")
        items, sources, missing = collect_summary(out, os.path.join(SKILL, "rules", "rules.json"))
        items = attach_issue_identity(items, out, os.path.join(SKILL, "rules", "rules.json"))
        self.assertEqual(items, [])
        self.assertIn("license_check.json", missing)
        self.assertIn("endpoint_disposition.json", missing)
        sources.append("问题生命周期台账 %d 条" % len(issues))
        self.assertTrue(any("问题生命周期台账" in source for source in sources))

    def test_summary_closed_filter_checks_each_source_provenance(self):
        out = os.path.join(self.tmp, "source-provenance")
        os.makedirs(out)
        write_json(os.path.join(out, "judgment.json"), {"meta": {"rules_version": "1"}, "matrix": []})
        vulns = {"components": [{
            "name": "demo", "version": "1.0.0", "purl": "pkg:pypi/demo@1.0.0",
            "vulns": [{"id": "GHSA-demo", "cve": [], "summary": "active vulnerability", "severity": "HIGH"}],
        }]}
        write_json(os.path.join(out, "vulns.json"), vulns)
        issues = collect_current_issues(out, self.repo, "abc")
        self.assertEqual(len(issues), 1)
        issues[0]["status"] = "fixed"
        write_issues(out, issues, "abc")
        # judgment 未变，但漏洞来源独立更新：不能用 judgment hash 隐藏新漏洞。
        vulns["components"][0]["vulns"][0]["summary"] = "newly refreshed vulnerability"
        write_json(os.path.join(out, "vulns.json"), vulns)
        items, _, _ = collect_summary(out, os.path.join(SKILL, "rules", "rules.json"))
        items = attach_issue_identity(items, out, os.path.join(SKILL, "rules", "rules.json"))
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["issue_status"], "current")
        # 回到台账对应的同一来源内容时，才允许过滤已关闭项。
        vulns["components"][0]["vulns"][0]["summary"] = "active vulnerability"
        write_json(os.path.join(out, "vulns.json"), vulns)
        items, _, _ = collect_summary(out, os.path.join(SKILL, "rules", "rules.json"))
        items = attach_issue_identity(items, out, os.path.join(SKILL, "rules", "rules.json"))
        self.assertEqual(items, [])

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
        self.assertIn("manifest.json", manifest["artifacts"])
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
        empty_delta = self.current("delta_findings.json")
        self.assertEqual(empty_delta["meta"]["files_scanned"], 0)
        self.assertEqual(empty_delta["meta"]["file_hashes"], {})
        self.assertIn("rules_version", empty_delta["meta"])
        pipeline = self.current("pipeline.json")
        self.assertLessEqual(pipeline["meta"]["started_at"], pipeline["meta"]["finished_at"])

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
