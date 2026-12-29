import contextlib
import io
import json
import os
import struct
import tempfile
import unittest
import sys
from pathlib import Path
from unittest.mock import patch

import agentproof


def tiny_png(width: int, height: int) -> bytes:
    return b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + struct.pack(">II", width, height) + b"\x08\x02\x00\x00\x00"


class AgentProofTests(unittest.TestCase):
    def test_verify_scans_changes_after_commands_finish(self):
        for action in ("create", "modify", "delete"):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                project = root / "project"
                project.mkdir()
                target = project / "private.txt"
                if action != "create":
                    target.write_text("before")
                baseline = root / "snapshot"
                agentproof.snapshot_project(project, baseline, sensitive_patterns=["private.txt"])
                operation = "p.unlink()" if action == "delete" else "p.write_text('changed')"
                config = root / "checks.json"
                config.write_text(json.dumps({"commands": [{"argv": [sys.executable, "-c",
                    "from pathlib import Path; p=Path('private.txt'); " + operation]}]}))
                report = agentproof.verify_project(project, baseline, config, root / "report")
                self.assertFalse(report["passed"])
                self.assertEqual(report["sensitive_changes"], ["private.txt"])
                self.assertTrue(report["commands"][0]["passed"])

    def test_snapshot_rejects_output_that_would_scan_itself(self):
        with tempfile.TemporaryDirectory() as temp:
            project = Path(temp)
            output = project / "snapshots" / "new"
            with self.assertRaises(agentproof.AgentProofError):
                agentproof.snapshot_project(project, output)
            self.assertFalse(output.exists())
            manifest = agentproof.snapshot_project(project, project / ".agentproof" / "snapshot")
            self.assertEqual(json.loads(manifest.read_text())["entries"], {})

    def test_scan_errors_cannot_produce_partial_snapshot(self):
        for failure in ("walk", "stat", "hash"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                project = root / "project"
                project.mkdir()
                (project / "data.txt").write_text("data")
                def failed_walk(*args, **kwargs):
                    kwargs["onerror"](PermissionError("walk denied"))
                    return iter(())
                if failure == "walk":
                    mocked = patch.object(agentproof.os, "walk", side_effect=failed_walk)
                elif failure == "stat":
                    mocked = patch.object(agentproof.Path, "lstat", side_effect=PermissionError("stat denied"))
                else:
                    mocked = patch.object(agentproof, "sha256_file", side_effect=PermissionError("hash denied"))
                with mocked, self.assertRaises(agentproof.AgentProofError):
                    agentproof.snapshot_project(project, root / "snapshot")
                self.assertFalse((root / "snapshot/manifest.json").exists())

    def test_verify_rejects_missing_project_before_running_commands(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            baseline = root / "snapshot"
            agentproof.snapshot_project(project, baseline)
            project.rmdir()
            config = root / "checks.json"
            config.write_text('{}')
            with patch.object(agentproof, "run_command_check", side_effect=AssertionError("must not run")):
                with self.assertRaises(agentproof.AgentProofError):
                    agentproof.verify_project(project, baseline, config, root / "report")

    def test_report_writes_do_not_follow_symlinks_or_hardlinks(self):
        for link_type in ("symlink", "hardlink"):
            with self.subTest(link_type=link_type), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                project = root / "project"
                project.mkdir()
                baseline = root / "snapshot"
                agentproof.snapshot_project(project, baseline)
                config = root / "checks.json"
                config.write_text('{}')
                report_dir = root / "report"
                report_dir.mkdir()
                victim = root / "unrelated.txt"
                victim.write_text("must survive")
                for name in ("report.json", "report.html"):
                    if link_type == "symlink":
                        (report_dir / name).symlink_to(victim)
                    else:
                        os.link(victim, report_dir / name)
                report = agentproof.verify_project(project, baseline, config, report_dir, allow_empty_checks=True)
                self.assertTrue(report["passed"])
                self.assertEqual(victim.read_text(), "must survive")
                self.assertFalse((report_dir / "report.json").is_symlink())

    def test_config_rejects_invalid_check_fields_before_execution(self):
        invalid_commands = [{"argv": ["echo", "\x00"]}, {"argv": "echo ok"},
                            {"argv": [""]}, {"argv": ["echo"], "timeout": "bad"},
                            {"argv": ["echo"], "timeout": False},
                            {"argv": ["echo"], "cwd": []}]
        invalid_artifacts = [{"path": "data.txt", "min_bytes": "bad"}, {"path": 42},
                             {"path": "data.txt", "image": []},
                             {"path": "data.txt", "image": {"min_width": -1}},
                             {"path": "data.txt", "sha256": 42}]
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "checks.json"
            for field, checks in (("commands", invalid_commands), ("artifacts", invalid_artifacts)):
                for check in checks:
                    with self.subTest(field=field, check=check):
                        config.write_text(json.dumps({field: [check]}))
                        with self.assertRaises(agentproof.AgentProofError):
                            agentproof.load_config(config)

    def test_invalid_utf8_config_has_controlled_error(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "checks.json"
            config.write_bytes(b"\xff")
            with self.assertRaises(agentproof.AgentProofError):
                agentproof.load_config(config)

    def test_command_evidence_redacts_arguments_in_all_exit_paths(self):
        token = "sk-" + "synthetic-test-value"
        for outcome in ("success", "timeout", "error"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as temp:
                argv = [sys.executable, "-c", "pass", token]
                if outcome == "success":
                    result = agentproof.run_command_check(Path(temp), {"name": token, "argv": argv})
                    self.assertTrue(result["passed"])
                else:
                    failure = (agentproof.subprocess.TimeoutExpired(argv, 1) if outcome == "timeout"
                               else OSError("cannot start " + token))
                    with patch.object(agentproof.subprocess, "run", side_effect=failure) as run:
                        result = agentproof.run_command_check(Path(temp), {"name": token, "argv": argv})
                    self.assertEqual(run.call_args.args[0], argv)
                    self.assertFalse(result["passed"])
                self.assertNotIn(token, json.dumps(result))
                self.assertEqual(result["argv"][-1], "[REDACTED]")

    def restore_fixture(self, root):
        project = root / "project"
        project.mkdir()
        (project / "a.txt").write_text("baseline a")
        (project / "b.txt").write_text("baseline b")
        baseline = root / "snapshot"
        manifest_path = agentproof.snapshot_project(project, baseline)
        for name in ("a.txt", "b.txt"):
            (project / name).write_text("keep current")
        return project, baseline, manifest_path

    def test_restore_rejects_backup_path_substitution_before_reading(self):
        for backup in ("../outside.txt", "/outside.txt", "files/b.txt", "files/../outside.txt"):
            with self.subTest(backup=backup), tempfile.TemporaryDirectory() as temp:
                project, baseline, manifest_path = self.restore_fixture(Path(temp))
                manifest = json.loads(manifest_path.read_text())
                manifest["entries"]["a.txt"]["backup"] = backup
                manifest_path.write_text(json.dumps(manifest))
                with patch.object(agentproof, "sha256_file", side_effect=AssertionError("must not read")), \
                     patch.object(agentproof.shutil, "copy2", side_effect=AssertionError("must not copy")):
                    with self.assertRaises(agentproof.AgentProofError):
                        agentproof.restore_snapshot(project, baseline, selected=["a.txt"], yes=True)
                self.assertEqual((project / "a.txt").read_text(), "keep current")

    def test_restore_rejects_bad_digest_in_preview_and_apply(self):
        for digest in (None, "bad", "0" * 64):
            for yes in (False, True):
                with self.subTest(digest=digest, yes=yes), tempfile.TemporaryDirectory() as temp:
                    project, baseline, manifest_path = self.restore_fixture(Path(temp))
                    manifest = json.loads(manifest_path.read_text())
                    manifest["entries"]["a.txt"]["sha256"] = digest
                    manifest_path.write_text(json.dumps(manifest))
                    with self.assertRaises(agentproof.AgentProofError):
                        agentproof.restore_snapshot(project, baseline, yes=yes)
                    self.assertEqual((project / "a.txt").read_text(), "keep current")

    def test_restore_preflights_all_backups_before_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            project, baseline, _ = self.restore_fixture(Path(temp))
            (baseline / "files/b.txt").write_text("tampered b")
            with self.assertRaises(agentproof.AgentProofError):
                agentproof.restore_snapshot(project, baseline, yes=True)
            for name in ("a.txt", "b.txt"):
                self.assertEqual((project / name).read_text(), "keep current")

    def test_restore_rejects_symlinked_backup_file_and_directory(self):
        for directory in (False, True):
            with self.subTest(directory=directory), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                project, baseline, _ = self.restore_fixture(root)
                if directory:
                    (baseline / "files").rename(root / "other-files")
                    (baseline / "files").symlink_to(root / "other-files", target_is_directory=True)
                else:
                    (baseline / "files/a.txt").unlink()
                    (baseline / "files/a.txt").symlink_to(baseline / "files/b.txt")
                with self.assertRaises(agentproof.AgentProofError):
                    agentproof.restore_snapshot(project, baseline, selected=["a.txt"], yes=True)

    def test_restore_rejects_symlinked_destination_even_inside_project(self):
        with tempfile.TemporaryDirectory() as temp:
            project, baseline, _ = self.restore_fixture(Path(temp))
            (project / "a.txt").unlink()
            (project / "a.txt").symlink_to(project / "b.txt")
            with self.assertRaises(agentproof.AgentProofError):
                agentproof.restore_snapshot(project, baseline, selected=["a.txt"], yes=True)
            self.assertEqual((project / "b.txt").read_text(), "keep current")

    def test_restore_replaces_hardlink_without_overwriting_other_file(self):
        with tempfile.TemporaryDirectory() as temp:
            project, baseline, _ = self.restore_fixture(Path(temp))
            (project / "a.txt").unlink()
            os.link(project / "b.txt", project / "a.txt")  # Path.hardlink_to needs Python 3.10+
            agentproof.restore_snapshot(project, baseline, selected=["a.txt"], yes=True)
            self.assertEqual((project / "a.txt").read_text(), "baseline a")
            self.assertEqual((project / "b.txt").read_text(), "keep current")

    def test_restore_recreates_missing_nested_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            (project / "nested").mkdir(parents=True)
            target = project / "nested/file.txt"
            target.write_text("original")
            baseline = root / "snapshot"
            agentproof.snapshot_project(project, baseline)
            target.unlink()
            target.parent.rmdir()
            result = agentproof.restore_snapshot(project, baseline, yes=True)
            self.assertEqual(result["plan"], [{"path": "nested/file.txt", "action": "recreate"}])
            self.assertEqual(target.read_text(), "original")

    def test_restore_failure_leaves_target_and_cleans_own_tempfile(self):
        with tempfile.TemporaryDirectory() as temp:
            project, baseline, _ = self.restore_fixture(Path(temp))
            with patch.object(agentproof.shutil, "copy2", side_effect=OSError("fixture copy failure")):
                with self.assertRaises(agentproof.AgentProofError):
                    agentproof.restore_snapshot(project, baseline, selected=["a.txt"], yes=True)
            self.assertEqual((project / "a.txt").read_text(), "keep current")
            self.assertEqual(list(project.glob(".agentproof-*")), [])

    def test_restore_rejects_unknown_selection(self):
        with tempfile.TemporaryDirectory() as temp:
            project, baseline, _ = self.restore_fixture(Path(temp))
            with self.assertRaises(agentproof.AgentProofError):
                agentproof.restore_snapshot(project, baseline, selected=["typo.txt"], yes=True)

    def test_restore_refuses_backup_changed_after_preflight(self):
        with tempfile.TemporaryDirectory() as temp:
            project, baseline, _ = self.restore_fixture(Path(temp))
            original_copy = agentproof.shutil.copy2
            def changed_copy(source, target):
                source.write_text("changed after preflight")
                return original_copy(source, target)
            with patch.object(agentproof.shutil, "copy2", side_effect=changed_copy):
                with self.assertRaises(agentproof.AgentProofError):
                    agentproof.restore_snapshot(project, baseline, selected=["a.txt"], yes=True)
            self.assertEqual((project / "a.txt").read_text(), "keep current")
            self.assertEqual(list(project.glob(".agentproof-*")), [])

    def test_restore_does_not_trust_sensitive_flag_from_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            project, baseline, manifest_path = self.restore_fixture(Path(temp))
            manifest = json.loads(manifest_path.read_text())
            entry = manifest["entries"].pop("a.txt")
            entry["backup"] = "files/.env"
            manifest["entries"][".env"] = entry
            manifest["sensitive_patterns"] = []
            manifest_path.write_text(json.dumps(manifest))
            with patch.object(agentproof, "sha256_file", side_effect=AssertionError("must not read")):
                result = agentproof.restore_snapshot(project, baseline, selected=[".env"], yes=True)
            self.assertEqual(result["plan"][0]["action"], "skip")
            self.assertFalse((project / ".env").exists())

    def test_manifest_rejects_invalid_shapes_and_entry_paths(self):
        invalid = [[], None, {"schema_version": 1, "entries": {"ok.txt": None}}]
        for path in ("../escape.txt", "/outside.txt", "./file.txt", ".", "a/../file.txt"):
            invalid.append({"schema_version": 1, "entries": {path: {}}})
        invalid.append({"schema_version": 1, "entries": {}, "sensitive_patterns": "*.txt"})
        with tempfile.TemporaryDirectory() as temp:
            manifest = Path(temp) / "manifest.json"
            for data in invalid:
                with self.subTest(data=data):
                    manifest.write_text(json.dumps(data))
                    with self.assertRaises(agentproof.AgentProofError):
                        agentproof.load_manifest(manifest)

    def test_sensitive_artifact_checks_do_not_open_content(self):
        paths = (".env", "nested/.env.local", "nested/.ssh/config", "nested/.aws/credentials",
                 "credentials", "nested/secrets", ".npmrc", "auth.json", ".ENV.local", "nested/.SSH/config")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for relative in paths:
                with self.subTest(path=relative):
                    path = root / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text("fixture only")
                    with patch.object(agentproof, "sha256_file", side_effect=AssertionError("must not hash")), \
                         patch.object(agentproof, "image_dimensions", side_effect=AssertionError("must not open")):
                        result = agentproof.check_artifact(root, {"path": relative, "sha256": "0" * 64, "image": {}})
                    self.assertFalse(result["passed"])
                    self.assertIn("sensitive", result["problems"][0])

    def test_sensitive_artifact_symlink_alias_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".env").write_text("fixture only")
            (root / "alias.txt").symlink_to(root / ".env")
            with patch.object(agentproof, "sha256_file", side_effect=AssertionError("must not hash")):
                result = agentproof.check_artifact(root, {"path": "alias.txt", "sha256": "0" * 64})
            self.assertFalse(result["passed"])

    def test_sensitive_word_prefix_documents_are_tracked_normally(self):
        for relative in ("docs/secrets-guide.md", "docs/credentials-guide.md"):
            with self.subTest(path=relative), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                project = root / "project"
                document = project / relative
                document.parent.mkdir(parents=True)
                document.write_text("original guide")
                baseline = root / "snapshot"
                manifest_path = agentproof.snapshot_project(project, baseline)
                entry = json.loads(manifest_path.read_text())["entries"][relative]
                self.assertFalse(entry["sensitive"])
                self.assertEqual(entry["sha256"], agentproof.sha256_file(document))
                self.assertEqual(entry["backup"], f"files/{relative}")
                self.assertEqual((baseline / entry["backup"]).read_text(), "original guide")

                document.write_text("updated guide with more detail")
                config = root / "config.json"
                config.write_text(json.dumps({"artifacts": [{"path": relative}]}))
                report = agentproof.verify_project(project, baseline, config, root / "report")
                self.assertTrue(report["passed"])
                self.assertEqual(report["changes"]["modified"], [relative])
                self.assertEqual(report["sensitive_changes"], [])

    def test_sensitive_exact_names_and_extensions_remain_metadata_only(self):
        paths = ("secrets", "credentials", "secrets.json", "credentials.yaml",
                 "nested/SECRETS.JSON", "nested/CREDENTIALS.YAML",
                 "nested/secrets/config.txt", "nested/credentials/config.txt",
                 "secrets_prod.json", "secrets-dev.yaml", "credentials_backup.json",
                 "nested/credentials-prod.json")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            for relative in paths:
                path = project / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("fixture only")
            with patch.object(agentproof, "sha256_file", side_effect=AssertionError("must not hash")), \
                 patch.object(agentproof.shutil, "copy2", side_effect=AssertionError("must not copy")):
                manifest_path = agentproof.snapshot_project(project, root / "snapshot")
            entries = json.loads(manifest_path.read_text())["entries"]
            self.assertEqual(set(entries), set(paths))
            for relative in paths:
                with self.subTest(path=relative):
                    self.assertTrue(entries[relative]["sensitive"])
                    self.assertIsNone(entries[relative]["sha256"])
                    self.assertIsNone(entries[relative]["backup"])

    def test_custom_patterns_extend_default_sensitive_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            (project / "nested/.ssh").mkdir(parents=True)
            for relative in (".env", "custom.txt", "nested/.ssh/config"):
                (project / relative).write_text("fixture only")
            with patch.object(agentproof, "sha256_file", side_effect=AssertionError("must not hash")):
                path = agentproof.snapshot_project(project, root / "snapshot", sensitive_patterns=["custom.txt"])
            manifest = json.loads(path.read_text())
            self.assertTrue(all(entry["sensitive"] for entry in manifest["entries"].values()))
            self.assertTrue(all(entry["backup"] is None for entry in manifest["entries"].values()))

    def test_snapshot_does_not_open_named_pipes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            os.mkfifo(project / "pipe")
            with patch.object(agentproof, "sha256_file", side_effect=AssertionError("must not open FIFO")):
                path = agentproof.snapshot_project(project, root / "snapshot")
            entry = json.loads(path.read_text())["entries"]["pipe"]
            self.assertEqual(entry["type"], "special")
            self.assertIsNone(entry["backup"])

    def test_sensitive_permission_change_fails_verification_without_reading(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            target = project / ".env"
            target.write_text("fixture only")
            target.chmod(0o600)
            baseline = root / "snapshot"
            agentproof.snapshot_project(project, baseline)
            target.chmod(0o644)
            config = root / "config.json"
            config.write_text("{}")
            with patch.object(agentproof, "sha256_file", side_effect=AssertionError("must not hash")):
                report = agentproof.verify_project(project, baseline, config, root / "report", allow_empty_checks=True)
            self.assertFalse(report["passed"])
            self.assertEqual(report["sensitive_changes"], [".env"])

    def test_verify_applies_custom_sensitive_patterns_to_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            (project / "private.txt").write_text("fixture only")
            baseline = root / "snapshot"
            agentproof.snapshot_project(project, baseline, sensitive_patterns=["private.txt"])
            config = root / "config.json"
            config.write_text(json.dumps({"artifacts": [{"path": "private.txt", "sha256": "0" * 64}]}))
            with patch.object(agentproof, "sha256_file", side_effect=AssertionError("must not hash")):
                report = agentproof.verify_project(project, baseline, config, root / "report", allow_empty_checks=True)
            self.assertFalse(report["passed"])
            self.assertIn("sensitive", report["artifacts"][0]["problems"][0])

    def test_timeout_with_partial_output_returns_failed_check(self):
        with tempfile.TemporaryDirectory() as temp:
            result = agentproof.run_command_check(Path(temp), {
                "argv": [sys.executable, "-c",
                         "import time; print('partial output', flush=True); time.sleep(5)"],
                "timeout": 1,
            })
            self.assertFalse(result["passed"])
            self.assertIn("timed out", result["error"])
            self.assertIn("partial output", result["stdout_tail"])

    def test_non_utf8_output_is_reported_without_crashing(self):
        with tempfile.TemporaryDirectory() as temp:
            result = agentproof.run_command_check(Path(temp), {
                "argv": [sys.executable, "-c", "import os; os.write(1, b'hello\\xff')"],
            })
            self.assertTrue(result["passed"])
            self.assertIn("hello", result["stdout_tail"])

    def test_config_rejects_non_object_checks(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "config.json"
            for field in ("commands", "artifacts"):
                for entry in (None, 42, "echo hello", []):
                    with self.subTest(field=field, entry=entry):
                        config.write_text(json.dumps({field: [entry]}))
                        with self.assertRaises(agentproof.AgentProofError):
                            agentproof.load_config(config)

    def test_snapshot_verify_detects_changes_and_passes_checks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            (project / "keep.txt").write_text("before", encoding="utf-8")
            (project / "delete.txt").write_text("delete me", encoding="utf-8")
            (project / "artifact.png").write_bytes(tiny_png(1242, 2600))
            baseline = root / "snapshot"
            agentproof.snapshot_project(project, baseline)

            (project / "keep.txt").write_text("after", encoding="utf-8")
            (project / "delete.txt").unlink()
            (project / "added.txt").write_text("new", encoding="utf-8")
            config = root / "config.json"
            config.write_text(
                json.dumps(
                    {
                        "commands": [{"name": "python", "argv": ["python3", "-c", "print('ok')"]}],
                        "artifacts": [
                            {
                                "name": "image",
                                "path": "artifact.png",
                                "min_bytes": 20,
                                "image": {"min_width": 1200, "min_height": 2000},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            report = agentproof.verify_project(project, baseline, config, root / "report")
            self.assertTrue(report["passed"])
            self.assertEqual(report["changes"]["modified"], ["keep.txt"])
            self.assertEqual(report["changes"]["deleted"], ["delete.txt"])
            self.assertEqual(report["changes"]["added"], ["added.txt"])
            self.assertTrue((root / "report" / "report.html").is_file())

    def test_sensitive_file_is_metadata_only(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            (project / ".env").write_text("API_KEY=dummy-test-only", encoding="utf-8")
            manifest_path = agentproof.snapshot_project(project, root / "snapshot")
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            entry = manifest["entries"][".env"]
            self.assertTrue(entry["sensitive"])
            self.assertIsNone(entry["sha256"])
            self.assertIsNone(entry["backup"])

    def test_restore_requires_explicit_yes_and_never_deletes_added_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            tracked = project / "tracked.txt"
            tracked.write_text("safe baseline", encoding="utf-8")
            baseline = root / "snapshot"
            agentproof.snapshot_project(project, baseline)
            tracked.write_text("broken", encoding="utf-8")
            added = project / "added.txt"
            added.write_text("keep me", encoding="utf-8")

            preview = agentproof.restore_snapshot(project, baseline, selected=["tracked.txt"])
            self.assertEqual(preview["mode"], "preview")
            self.assertEqual(tracked.read_text(encoding="utf-8"), "broken")
            applied = agentproof.restore_snapshot(project, baseline, selected=["tracked.txt"], yes=True)
            self.assertEqual(applied["mode"], "applied")
            self.assertEqual(tracked.read_text(encoding="utf-8"), "safe baseline")
            self.assertEqual(added.read_text(encoding="utf-8"), "keep me")

    def test_sensitive_change_fails_verification(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            secret = project / ".env"
            secret.write_text("A=one", encoding="utf-8")
            baseline = root / "snapshot"
            agentproof.snapshot_project(project, baseline)
            secret.write_text("A=two", encoding="utf-8")
            config = root / "config.json"
            config.write_text('{"commands": [], "artifacts": []}', encoding="utf-8")
            report = agentproof.verify_project(project, baseline, config, root / "report", allow_empty_checks=True)
            self.assertFalse(report["passed"])
            self.assertEqual(report["sensitive_changes"], [".env"])

    def test_failed_command_and_missing_artifact_fail_report(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            (project / "source.txt").write_text("baseline", encoding="utf-8")
            baseline = root / "snapshot"
            agentproof.snapshot_project(project, baseline)
            config = root / "config.json"
            config.write_text(
                json.dumps(
                    {
                        "commands": [
                            {"name": "intentional failure", "argv": ["python3", "-c", "raise SystemExit(7)"]}
                        ],
                        "artifacts": [{"name": "missing output", "path": "missing.html"}],
                    }
                ),
                encoding="utf-8",
            )
            report = agentproof.verify_project(project, baseline, config, root / "report")
            self.assertFalse(report["passed"])
            self.assertEqual(report["commands"][0]["exit_code"], 7)
            self.assertEqual(report["artifacts"][0]["problems"], ["file does not exist"])

    def test_artifact_path_cannot_escape_project(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            result = agentproof.check_artifact(project, {"name": "escape", "path": "../outside.txt"})
            self.assertFalse(result["passed"])
            self.assertIn("escapes project", result["problems"][0])

    def test_expanded_sensitive_paths_all_return_true(self):
        sensitive_paths = (
            "prod.env",
            "app.env",
            "gcp-credentials.json",
            "app_secrets.json",
            "id_ed25519",
            "id_ecdsa",
            "cert.p12",
            "oauth_creds.json",
            ".netrc",
            ".pypirc",
            "service-account.json",
            "secret.json",
            "app_secret.json",
            "my-secret.json",
            "credential.yaml",
            "gcp-credential.json",
            "nested/cert.pfx",
            "keys/store.jks",
            "keys/app.keystore",
            "config/mcp_oauth_tokens.json",
            "deploy/my-service-account-prod.json",
        )
        for rel in sensitive_paths:
            with self.subTest(path=rel):
                self.assertTrue(agentproof.path_is_sensitive(rel, agentproof.DEFAULT_SENSITIVE_PATTERNS))
        for safe in ("docs/secrets-guide.md", "docs/credentials-guide.md", "src/env_loader.py", "README.md"):
            with self.subTest(safe=safe):
                self.assertFalse(agentproof.path_is_sensitive(safe, agentproof.DEFAULT_SENSITIVE_PATTERNS))

    def test_expanded_secret_redactor_covers_all_token_classes(self):
        samples = [
            ("gho", "gho_" + "A1b2C3d4E5f6G7h8I9j0"),
            ("ghu", "ghu_" + "Z9y8X7w6V5u4T3s2R1q0"),
            ("ghs", "ghs_" + "M1n2O3p4Q5r6S7t8U9v0"),
            ("ghr", "ghr_" + "K1l2M3n4O5p6Q7r8S9t0"),
            ("github_pat", "github_pat_" + "11AABBCCDD0123456789abcdef"),
            ("google_api", "AIzaSy" + "DummyKeyValue0123456789xyz"),
            ("aws_akia", "AKIA" + "IOSFODNN7EXAMPLE"),
            ("bearer", "Bearer " + "eySampleTokenValue123456"),
            ("jwt", ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"])),
            ("stripe_live", "sk_live_" + "51SyntheticTestToken123456"),
            ("stripe_live_dash", "sk_live_" + "51Synth_Test-Token_123456"),
            ("stripe_test", "sk_test_" + "51SyntheticTestToken654321"),
            ("stripe_test_dash", "sk_test_" + "51Synth-Test_Token-654321"),
            ("webhook", "whsec_" + "SyntheticWebhookSecret12345"),
            ("webhook_dash", "whsec_" + "Synth_Webhook-Secret_12345"),
            ("pem_rsa", "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEfakebody==\n-----END " + "RSA PRIVATE KEY-----"),
            ("pem_pkcs8", "-----BEGIN " + "PRIVATE KEY-----\nMIIEvDummyPKCS8Body==\n-----END " + "PRIVATE KEY-----"),
            ("pem_openssh", "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END " + "OPENSSH PRIVATE KEY-----"),
            ("pem_encrypted", "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----\nMIIFDjBABgkqhkiG9w0=\n-----END " + "ENCRYPTED PRIVATE KEY-----"),
            ("pem_truncated_body", "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEvTruncatedBodyLine1==\nMIIEvTruncatedBodyLine2=="),
            ("pem_pkcs8_truncated", "-----BEGIN " + "PRIVATE KEY-----\nMIIEvTruncatedPKCS8=="),
            ("pem_truncated", "-----BEGIN " + "EC PRIVATE KEY-----"),
            ("url_creds", "https://" + "deployuser" + ":" + "supersecret99" + "@git.example.com/org/repo.git"),
        ]
        for label, secret in samples:
            with self.subTest(label=label):
                redacted = agentproof.redact(f"prefix {secret} suffix")
                self.assertIn("[REDACTED]", redacted)
                self.assertNotIn(secret, redacted)
                if label == "url_creds":
                    self.assertNotIn("supersecret99", redacted)
                    self.assertNotIn("deployuser", redacted)
                if label.startswith("pem_"):
                    self.assertNotIn("MIIE", redacted)
                    self.assertNotIn("b3BlbnNza", redacted)
                    self.assertNotIn("MIIFDj", redacted)
        # Complete PEM block preserves text after END marker
        pem_with_tail = "before\n-----BEGIN " + "PRIVATE KEY-----\nMIIEvDummy==\n-----END " + "PRIVATE KEY-----\nafter-ok"
        self.assertEqual(agentproof.redact(pem_with_tail), "before\n[REDACTED]\nafter-ok")
        clean_url = "https://example.com:8443/docs?contact=tony@zturnsgo.com"
        self.assertEqual(agentproof.redact(clean_url), clean_url)

    def test_subprocess_env_scrubs_secrets_and_supports_pass_env(self):
        fake_env = {
            "OPENAI_API_KEY": "sk-synthetic-openai-123456",
            "ANTHROPIC_API_KEY": "sk-ant-synthetic-123456",
            "GEMINI_API_KEY": "AIzaSySyntheticGeminiKey123456",
            "AWS_SECRET_ACCESS_KEY": "aws-secret-value",
            "GITHUB_TOKEN": "ghp_synthetic1234567890",
            "STRIPE_SECRET_KEY": "sk_test_synthetic1234567890",
            "WAFFO_SECRET": "waffo-secret-value",
            "DB_PASSWORD": "db-pass-value",
            "CUSTOM_AUTH_HEADER": "auth-value",
            "SERVICE_CREDENTIAL": "cred-value",
            "AGENTPROOF_SAFE_MARKER": "keep-this-value",
        }
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, fake_env, clear=False):
            script = "import json, os; print(json.dumps({k: os.environ.get(k) for k in " + repr(list(fake_env)) + "}))"
            res_default = agentproof.run_command_check(Path(temp), {"name": "env check", "argv": [sys.executable, "-c", script]})
            self.assertTrue(res_default["passed"])
            observed = json.loads(res_default["stdout_tail"])
            for k in fake_env:
                if k == "AGENTPROOF_SAFE_MARKER":
                    self.assertEqual(observed[k], "keep-this-value")
                else:
                    self.assertIsNone(observed[k], f"{k} must be scrubbed by default")

            res_optin = agentproof.run_command_check(
                Path(temp),
                {"name": "env optin", "argv": [sys.executable, "-c", script]},
                pass_env=["AGENTPROOF_SAFE_MARKER", "WAFFO_SECRET"],
            )
            self.assertTrue(res_optin["passed"])
            observed_optin = json.loads(res_optin["stdout_tail"])
            self.assertEqual(observed_optin["WAFFO_SECRET"], "waffo-secret-value")
            self.assertIsNone(observed_optin["OPENAI_API_KEY"])

    def test_config_fails_closed_on_unknown_keys_and_empty_checks(self):
        with tempfile.TemporaryDirectory() as temp:
            cfg = Path(temp) / "checks.json"
            for bad in (
                {"command": [{"argv": ["echo", "hi"]}]},
                {"commands": [{"argv": ["echo", "hi"]}], "extra_key": True},
                {"commands": [{"argv": ["echo", "hi"], "timout": 10}]},
                {"artifacts": [{"path": "a.txt", "min_size": 10}]},
                {},
                {"commands": [], "artifacts": []},
            ):
                with self.subTest(bad=bad):
                    cfg.write_text(json.dumps(bad), encoding="utf-8")
                    with self.assertRaises(agentproof.AgentProofError):
                        agentproof.load_config(cfg)

            cfg.write_text("{}", encoding="utf-8")
            loaded = agentproof.load_config(cfg, allow_empty_checks=True)
            self.assertEqual(loaded, {})

            cfg.write_text(json.dumps({"command": []}), encoding="utf-8")
            with self.assertRaises(agentproof.AgentProofError):
                agentproof.load_config(cfg, allow_empty_checks=True)

    def test_git_context_degrades_gracefully_when_git_missing_or_times_out(self):
        with tempfile.TemporaryDirectory() as temp:
            project = Path(temp)
            with patch.object(agentproof.subprocess, "run", side_effect=FileNotFoundError("git not found")):
                ctx = agentproof.git_context(project)
            self.assertEqual(ctx["is_git"], False)
            self.assertEqual(ctx["error"], "FileNotFoundError")

            with patch.object(agentproof.subprocess, "run", side_effect=agentproof.subprocess.TimeoutExpired(["git"], 10)):
                ctx = agentproof.git_context(project)
            self.assertEqual(ctx["is_git"], False)
            self.assertEqual(ctx["error"], "TimeoutExpired")

    def test_atomic_snapshot_staging_leaves_zero_orphan_dirs_on_error(self):
        for failure in ("walk", "stat", "hash"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                project = root / "project"
                project.mkdir()
                (project / "data.txt").write_text("data", encoding="utf-8")
                def failed_walk(*args, **kwargs):
                    kwargs["onerror"](PermissionError("walk denied"))
                    return iter(())
                if failure == "walk":
                    mocked = patch.object(agentproof.os, "walk", side_effect=failed_walk)
                elif failure == "stat":
                    mocked = patch.object(agentproof.Path, "lstat", side_effect=PermissionError("stat denied"))
                else:
                    mocked = patch.object(agentproof, "sha256_file", side_effect=PermissionError("hash denied"))
                with mocked, self.assertRaises(agentproof.AgentProofError):
                    agentproof.snapshot_project(project, root / "snapshot")
                self.assertFalse((root / "snapshot").exists())
                self.assertEqual([p.name for p in root.iterdir()], ["project"])

    def test_single_pass_stream_copy_and_hash_eliminates_toctou(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            src = root / "sample.bin"
            payload = b"streamed-payload-data-" * 1024
            src.write_bytes(payload)
            dst = root / "backup" / "sample.bin"
            digest = agentproof.sha256_file(src, copy_to=dst)
            self.assertEqual(dst.read_bytes(), payload)
            self.assertEqual(digest, agentproof.sha256_file(dst))

    def test_negative_limit_flags_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            with self.assertRaises(agentproof.AgentProofError):
                agentproof.snapshot_project(project, root / "s1", max_hash_bytes=-1)
            with self.assertRaises(agentproof.AgentProofError):
                agentproof.snapshot_project(project, root / "s2", max_copy_bytes=-1)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(agentproof.main(["snapshot", "--project", str(project), "--output", str(root / "s3"), "--max-hash-mb", "-1"]), 1)
                self.assertEqual(agentproof.main(["snapshot", "--project", str(project), "--output", str(root / "s4"), "--max-copy-mb", "-2"]), 1)

    def test_default_snapshot_dir_is_unique_across_rapid_calls(self):
        project = Path("/tmp/example-project")
        paths = [agentproof.default_snapshot_dir(project) for _ in range(50)]
        self.assertEqual(len(set(paths)), 50)

    def test_cli_sensitive_pattern_and_exclude_flags(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            (project / "vault").mkdir(parents=True)
            (project / "scratch_cache").mkdir(parents=True)
            (project / "vault/token.txt").write_text("top-secret", encoding="utf-8")
            (project / "scratch_cache/temp.bin").write_bytes(b"ignore me")
            (project / "app.py").write_text("print('ok')\n", encoding="utf-8")
            baseline = root / "snapshot"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = agentproof.main([
                    "snapshot",
                    "--project", str(project),
                    "--output", str(baseline),
                    "--sensitive-pattern", "vault/**",
                    "--exclude", "scratch_cache",
                ])
            self.assertEqual(rc, 0)
            manifest = json.loads((baseline / "manifest.json").read_text(encoding="utf-8"))
            self.assertNotIn("scratch_cache/temp.bin", manifest["entries"])
            self.assertTrue(manifest["entries"]["vault/token.txt"]["sensitive"])
            self.assertIsNone(manifest["entries"]["vault/token.txt"]["backup"])

            # Mutating excluded directory must not show up in verify
            (project / "scratch_cache/new.bin").write_bytes(b"still ignored")
            cfg = root / "checks.json"
            cfg.write_text(json.dumps({"artifacts": [{"path": "app.py"}]}), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                rc_verify = agentproof.main([
                    "verify",
                    "--project", str(project),
                    "--baseline", str(baseline),
                    "--config", str(cfg),
                    "--output-dir", str(root / "report"),
                ])
            self.assertEqual(rc_verify, 0)
            report = json.loads((root / "report/report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["changes"]["added"], [])

    def test_webp_and_hardened_jpeg_image_dimensions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            # VP8 lossy WebP: 640x480
            vp8 = b"RIFF\x20\x00\x00\x00WEBPVP8 \x14\x00\x00\x00\x00\x00\x00\x9d\x01\x2a" + struct.pack("<HH", 640, 480)
            p_vp8 = root / "lossy.webp"
            p_vp8.write_bytes(vp8)
            self.assertEqual(agentproof.image_dimensions(p_vp8), (640, 480))

            # VP8L lossless WebP: 800x600
            bits = ((800 - 1) & 0x3FFF) | (((600 - 1) & 0x3FFF) << 14)
            vp8l = b"RIFF\x18\x00\x00\x00WEBPVP8L\x0c\x00\x00\x00\x2f" + struct.pack("<I", bits) + b"\x00\x00\x00"
            p_vp8l = root / "lossless.webp"
            p_vp8l.write_bytes(vp8l)
            self.assertEqual(agentproof.image_dimensions(p_vp8l), (800, 600))

            # VP8X extended WebP: 1920x1080
            vp8x = (
                b"RIFF\x1e\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00"
                + (1920 - 1).to_bytes(3, "little")
                + (1080 - 1).to_bytes(3, "little")
            )
            p_vp8x = root / "extended.webp"
            p_vp8x.write_bytes(vp8x)
            self.assertEqual(agentproof.image_dimensions(p_vp8x), (1920, 1080))

            # JPEG with standalone markers (0x00, 0xD0, 0xD8) before SOF0 (320x240)
            valid_jpeg = (
                b"\xff\xd8"
                b"\xff\x00\xff\xd0\xff\xd8"
                b"\xff\xe0\x00\x04\x00\x00"
                b"\xff\xc0\x00\x0b\x08" + struct.pack(">HH", 240, 320) + b"\x01\x01\x11\x00"
                b"\xff\xd9"
            )
            p_jpg = root / "valid.jpg"
            p_jpg.write_bytes(valid_jpeg)
            self.assertEqual(agentproof.image_dimensions(p_jpg), (320, 240))

            # Malformed JPEGs: length < 2, EOI before SOF, truncated
            for name, raw in (
                ("len_zero.jpg", b"\xff\xd8\xff\xe0\x00\x00\xff\xc0\x00\x0b\x08\x00\x10\x00\x10"),
                ("len_one.jpg", b"\xff\xd8\xff\xe0\x00\x01\xff\xc0\x00\x0b\x08\x00\x10\x00\x10"),
                ("eoi_only.jpg", b"\xff\xd8\xff\xd9"),
                ("truncated_webp.webp", b"RIFF\x04\x00\x00\x00WEBP"),
            ):
                with self.subTest(name=name):
                    bad_file = root / name
                    bad_file.write_bytes(raw)
                    self.assertIsNone(agentproof.image_dimensions(bad_file))

    def test_redact_paths_prevents_host_path_leaks_in_manifest_and_reports(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "demo-project"
            project.mkdir()
            (project / "hello.txt").write_text("hi", encoding="utf-8")
            (project / "link.txt").symlink_to(project / "hello.txt")
            baseline = root / "baseline-snap"
            manifest_path = agentproof.snapshot_project(project, baseline, redact_paths=True)
            manifest_raw = manifest_path.read_text(encoding="utf-8")
            manifest = json.loads(manifest_raw)
            self.assertTrue(manifest["paths_redacted"])
            self.assertEqual(manifest["project"], "demo-project")
            self.assertNotIn(str(project.resolve()), manifest_raw)

            cfg = root / "checks.json"
            cfg.write_text(json.dumps({
                "commands": [{
                    "name": "echo path",
                    "argv": [sys.executable, "-c", f"print({str(project.resolve())!r})"],
                }],
                "artifacts": [{"path": "hello.txt"}],
            }), encoding="utf-8")
            report_dir = root / "report"
            report = agentproof.verify_project(project, baseline, cfg, report_dir, redact_paths=True)
            self.assertTrue(report["passed"])
            self.assertEqual(report["changes"]["modified"], [])
            report_json_raw = (report_dir / "report.json").read_text(encoding="utf-8")
            report_html_raw = (report_dir / "report.html").read_text(encoding="utf-8")
            self.assertNotIn(str(project.resolve()), report_json_raw)
            self.assertNotIn(str(baseline.resolve()), report_json_raw)
            self.assertNotIn(str(project.resolve()), report_html_raw)
            self.assertNotIn(str(baseline.resolve()), report_html_raw)

    def test_redact_paths_redacts_absolute_artifact_path_and_name(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "demo-project"
            project.mkdir()
            (project / "ok.txt").write_text("ok", encoding="utf-8")
            baseline = root / "baseline-snap"
            agentproof.snapshot_project(project, baseline, redact_paths=True)

            home_abs = str(Path.home().resolve() / "private-dir" / "secret-note.txt")
            outside_abs = str((root / "outside-dir" / "leak.txt").resolve())
            cfg = root / "checks.json"
            cfg.write_text(json.dumps({
                "artifacts": [
                    {"name": f"home ref {home_abs}", "path": home_abs},
                    {"path": outside_abs},
                ],
            }), encoding="utf-8")
            report_dir = root / "report"
            report = agentproof.verify_project(project, baseline, cfg, report_dir, redact_paths=True)
            self.assertFalse(report["passed"])
            report_json_raw = (report_dir / "report.json").read_text(encoding="utf-8")
            report_html_raw = (report_dir / "report.html").read_text(encoding="utf-8")
            home_str = str(Path.home().resolve())
            root_str = str(root.resolve())
            for label, payload in (("report.json", report_json_raw), ("report.html", report_html_raw)):
                with self.subTest(label=label):
                    self.assertNotIn(home_str, payload)
                    self.assertNotIn(root_str, payload)
                    self.assertNotIn(home_abs, payload)
                    self.assertNotIn(outside_abs, payload)
            self.assertEqual(report["artifacts"][0]["path"], "~/private-dir/secret-note.txt")
            self.assertEqual(report["artifacts"][1]["path"], "<redacted-path>/leak.txt")
            self.assertEqual(report["artifacts"][1]["name"], "<redacted-path>/leak.txt")

    def test_html_report_renders_command_details_sensitive_list_and_a11y_hooks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            (project / "ok.txt").write_text("ok", encoding="utf-8")
            (project / ".env").write_text("KEY=1", encoding="utf-8")
            baseline = root / "snapshot"
            agentproof.snapshot_project(project, baseline)
            (project / ".env").write_text("KEY=2", encoding="utf-8")
            (project / "prod.env").write_text("KEY=3", encoding="utf-8")

            secret = "ghp_" + "SyntheticSecretToken987654321"
            cfg = root / "checks.json"
            cfg.write_text(json.dumps({
                "commands": [
                    {
                        "name": "failing check",
                        "argv": [sys.executable, "-c", f"import sys; print('out {secret}'); print('err detail', file=sys.stderr); raise SystemExit(5)"],
                    },
                    {
                        "name": "passing check",
                        "argv": [sys.executable, "-c", "print('all green')"],
                    },
                ],
                "artifacts": [{"path": "ok.txt"}],
            }), encoding="utf-8")
            report_dir = root / "report"
            report = agentproof.verify_project(project, baseline, cfg, report_dir)
            self.assertFalse(report["passed"])
            html_doc = (report_dir / "report.html").read_text(encoding="utf-8")
            self.assertIn('<html lang="en">', html_doc)
            self.assertIn("<details", html_doc)
            self.assertIn("Exit code", html_doc)
            self.assertIn("err detail", html_doc)
            self.assertIn("all green", html_doc)
            self.assertIn("[REDACTED]", html_doc)
            self.assertNotIn(secret, html_doc)
            self.assertIn(".env", html_doc)
            self.assertIn("prod.env", html_doc)
            self.assertIn('class="table-wrap" role="region"', html_doc)
            self.assertIn('tabindex="0"', html_doc)
            self.assertIn("overflow-wrap:anywhere", html_doc.replace(" ", ""))
            self.assertIn("@media print", html_doc)
            self.assertIn("prefers-reduced-motion: reduce", html_doc)
            self.assertIn(":focus-visible", html_doc)
            self.assertNotIn("table{font-size:12px;display:block", html_doc)

    def test_html_report_caps_and_expands_many_sensitive_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            project.mkdir()
            (project / "keep.txt").write_text("ok", encoding="utf-8")
            baseline = root / "snapshot"
            agentproof.snapshot_project(project, baseline)
            for idx in range(25):
                (project / f"s{idx:02d}.env").write_text("X=1", encoding="utf-8")
            cfg = root / "checks.json"
            cfg.write_text(json.dumps({"artifacts": [{"path": "keep.txt"}]}), encoding="utf-8")
            report_dir = root / "report"
            report = agentproof.verify_project(project, baseline, cfg, report_dir)
            self.assertFalse(report["passed"])
            self.assertEqual(len(report["sensitive_changes"]), 25)
            html_doc = (report_dir / "report.html").read_text(encoding="utf-8")
            self.assertIn("Show 5 more sensitive paths (25 total)", html_doc)
            self.assertIn("s24.env", html_doc)

    def test_cli_pass_env_allow_empty_checks_and_redact_paths_flags(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(
            os.environ, {"WAFFO_CUSTOM_TOKEN": "allow-value", "OPENAI_API_KEY": "sk-scrub-me-123456"}, clear=False
        ):
            root = Path(temp)
            project = root / "proj"
            project.mkdir()
            (project / "ok.txt").write_text("ok", encoding="utf-8")
            baseline = root / "base"
            out_snap = io.StringIO()
            with contextlib.redirect_stdout(out_snap):
                self.assertEqual(agentproof.main(["snapshot", "--project", str(project), "--output", str(baseline), "--redact-paths"]), 0)
            self.assertNotIn(str(root.resolve()), out_snap.getvalue())

            empty_cfg = root / "empty.json"
            empty_cfg.write_text("{}", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(agentproof.main([
                    "verify", "--project", str(project), "--baseline", str(baseline),
                    "--config", str(empty_cfg), "--output-dir", str(root / "r1"),
                ]), 1)

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(agentproof.main([
                    "verify", "--project", str(project), "--baseline", str(baseline),
                    "--config", str(empty_cfg), "--output-dir", str(root / "r2"),
                    "--allow-empty-checks", "--redact-paths",
                ]), 0)

            env_cfg = root / "env.json"
            env_cfg.write_text(json.dumps({
                "commands": [{
                    "name": "verify pass-env",
                    "argv": [sys.executable, "-c", "import os; assert os.environ.get('WAFFO_CUSTOM_TOKEN') == 'allow-value'; assert 'OPENAI_API_KEY' not in os.environ"],
                }],
            }), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(agentproof.main([
                    "verify", "--project", str(project), "--baseline", str(baseline),
                    "--config", str(env_cfg), "--output-dir", str(root / "r3"),
                    "--pass-env", "WAFFO_CUSTOM_TOKEN", "--redact-paths",
                ]), 0)

            out_restore = io.StringIO()
            with contextlib.redirect_stdout(out_restore):
                self.assertEqual(agentproof.main([
                    "restore", "--project", str(project), "--baseline", str(baseline),
                    "--path", "ok.txt", "--redact-paths",
                ]), 0)
            self.assertNotIn(str(root.resolve()), out_restore.getvalue())


if __name__ == "__main__":
    unittest.main()
