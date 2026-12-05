import importlib.util
import hashlib
from importlib.machinery import SourceFileLoader
import json
import os
import pathlib
import stat
import tempfile
import threading
import time
import unittest
import sys
from types import SimpleNamespace
from unittest.mock import patch


ROOT = pathlib.Path(__file__).resolve().parents[1]
HELPER_PATH = ROOT / "deploy" / "fibermap-worker-activation"
sys.path.insert(0, str(ROOT / "deploy"))
import fibermap_compose_context as COMPOSE_CONTEXT

LOADER = SourceFileLoader("fibermap_worker_activation", str(HELPER_PATH))
SPEC = importlib.util.spec_from_loader("fibermap_worker_activation", LOADER)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

ActivationController = MODULE.ActivationController
ActivationError = MODULE.ActivationError
HostPaths = MODULE.HostPaths
read_activation = MODULE.read_activation
verify_release = MODULE.verify_release
verify_pinned_signing_identity = MODULE.verify_pinned_signing_identity
verify_trusted_directory_chain = MODULE._verify_trusted_directory_chain
verify_release_path_chains = MODULE._verify_release_path_chains
deployment_file_entries = MODULE._deployment_file_entries
verify_compose_release_contract = MODULE._verify_compose_release_contract
ComposeContextError = COMPOSE_CONTEXT.ComposeContextError
write_journal_record = MODULE.write_journal_record
write_activation = MODULE.write_activation
authorize_operator = MODULE.authorize_operator


class FakeRunner:
    def __init__(self, fail_when=None, before=None):
        self.commands = []
        self.fail_when = fail_when
        self.before = before

    def __call__(self, command):
        command = list(command)
        self.commands.append(command)
        if self.before:
            self.before(command)
        if self.fail_when and self.fail_when(command):
            raise RuntimeError("injected service-manager failure")
        return ""


class WorkerActivationHostTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        self.etc = self.root / "etc" / "fibermap"
        self.log_dir = self.root / "var" / "log" / "fibermap"
        self.compose_root = self.root / "opt" / "fibermap"
        for directory in (self.etc, self.log_dir, self.compose_root):
            directory.mkdir(parents=True, mode=0o750)
            os.chmod(directory, 0o750)
        self.paths = HostPaths(
            etc_dir=self.etc,
            compose_root=self.compose_root,
            log_dir=self.log_dir,
            activation_file=self.etc / "worker-activation.env",
            compose_env=self.etc / "compose.env",
            release_manifest=self.etc / "release-manifest.json",
            release_key=self.etc / "release.pub",
            release_manifest_sig=self.etc / "release-manifest.json.sig",
            oci_digest_file=self.etc / "oci-manifest-digest.txt",
            oci_digest_sig=self.etc / "oci-manifest-digest.txt.sig",
            sbom=self.etc / "sbom.spdx.json",
            sbom_sig=self.etc / "sbom.spdx.json.sig",
            provenance=self.etc / "build-provenance.json",
            provenance_sig=self.etc / "build-provenance.json.sig",
            offline_bundle=self.root / "offline" / "offline-bundle.tar",
            offline_checksums=self.root / "offline" / "SHA256SUMS",
            offline_bundle_sig=self.etc / "offline-bundle.tar.sig",
            offline_checksums_sig=self.etc / "offline-SHA256SUMS.sig",
            compose_file=self.compose_root / "docker-compose.yml",
            activation_template=self.compose_root / "worker-activation.env",
            installer_file=self.compose_root / "install-worker-activation.sh",
            unit_file=self.etc / "fibermap-worker.service",
            helper_file=self.root / "usr" / "local" / "sbin" / "fibermap-worker-activation",
            sudoers_file=self.etc / "sudoers.d" / "fibermap-worker-activation",
            action_log=self.log_dir / "worker-activation.jsonl",
            lock_file=self.root / "run" / "fibermap-worker-activation.lock",
        )
        self.paths.lock_file.parent.mkdir(mode=0o755)
        self.runner = FakeRunner()
        self.audit_gid = os.getgid()
        self.release = lambda: {"releaseIdentity": {"ociManifestDigest": "sha256:" + "a" * 64}}
        self.controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            operator_group="activation-operators",
            audit_gid=self.audit_gid,
            runner=self.runner,
            release_verifier=self.release,
            quiescence_verifier=lambda: None,
            schema_verifier=lambda _manifest: None,
        )
        write_activation(
            self.paths.activation_file,
            False,
            owner_uid=os.getuid(),
            owner_gid=os.getgid(),
        )

    def tearDown(self):
        self.temp.cleanup()

    def operator_groups(self):
        return {"activation-operators"}

    def test_activation_config_is_strict_atomic_and_owner_only(self):
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        write_activation(self.paths.activation_file, True, owner_uid=os.getuid(), owner_gid=os.getgid())
        self.assertTrue(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertEqual(stat.S_IMODE(self.paths.activation_file.stat().st_mode), 0o600)
        self.paths.activation_file.write_text("FIM_OUTBOX_DELIVERY_ENABLED=yes\n")
        os.chmod(self.paths.activation_file, 0o600)
        with self.assertRaises(ActivationError):
            read_activation(self.paths.activation_file, owner_uid=os.getuid())

    def test_atomic_config_failure_preserves_previous_state_and_removes_temp(self):
        with patch.object(MODULE.os, "replace", side_effect=OSError("injected rename interruption")):
            with self.assertRaises(OSError):
                write_activation(self.paths.activation_file, True, owner_uid=os.getuid(), owner_gid=os.getgid())
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertEqual(list(self.etc.glob("*.tmp")), [])

    def test_symlinked_activation_config_fails_closed(self):
        self.paths.activation_file.unlink()
        target = self.root / "target"
        target.write_text("FIM_OUTBOX_DELIVERY_ENABLED=true\n")
        self.paths.activation_file.symlink_to(target)
        with self.assertRaises(ActivationError):
            read_activation(self.paths.activation_file, owner_uid=os.getuid())

    def test_tenant_admin_or_privileged_host_group_cannot_activate(self):
        with self.assertRaises(PermissionError):
            self.controller.enable("tenant-admin", 1200, {"users"}, "CHG-1234")
        with self.assertRaises(PermissionError):
            self.controller.enable("docker-operator", 1201, {"activation-operators", "docker"}, "CHG-1234")
        with self.assertRaises(PermissionError):
            authorize_operator(1202, {"users"})
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertEqual(self.runner.commands, [])
        self.assertFalse(self.paths.action_log.exists())

    def test_enable_is_serialized_logged_and_persists_only_explicit_true(self):
        self.controller.enable("alice", 1201, self.operator_groups(), "CHG-1234")
        self.assertTrue(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertEqual(
            self.runner.commands,
            [["/usr/bin/systemctl", "enable", "--now", "fibermap-worker.service"]],
        )
        entries = [json.loads(line) for line in self.paths.action_log.read_text().splitlines()]
        self.assertEqual([entry["result"] for entry in entries], ["requested", "completed"])
        self.assertEqual(entries[0]["change_id"], "CHG-1234")
        self.assertEqual(entries[-1]["release_oci_digest"], "sha256:" + "a" * 64)
        self.assertEqual(stat.S_IMODE(self.paths.action_log.stat().st_mode), 0o640)

    def test_enable_also_records_structured_journal_entry_before_state_change(self):
        journal = []
        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            operator_group="activation-operators",
            audit_gid=self.audit_gid,
            runner=self.runner,
            journal_writer=lambda event: journal.append(dict(event)),
            release_verifier=self.release,
            quiescence_verifier=lambda: None,
            schema_verifier=lambda _manifest: None,
        )
        controller.enable("alice", 1201, self.operator_groups(), "CHG-1234")
        self.assertEqual([entry["result"] for entry in journal], ["requested", "completed"])
        self.assertEqual(journal[0]["actor_uid"], 1201)

    def test_journal_failure_blocks_enable_but_disable_still_stops(self):
        journal_failure = lambda _event: (_ for _ in ()).throw(RuntimeError("journal unavailable"))
        blocked = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            operator_group="activation-operators",
            audit_gid=self.audit_gid,
            runner=self.runner,
            journal_writer=journal_failure,
            release_verifier=self.release,
            quiescence_verifier=lambda: None,
            schema_verifier=lambda _manifest: None,
        )
        with self.assertRaises(ActivationError):
            blocked.enable("alice", 1201, self.operator_groups(), "CHG-1235")
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertEqual(self.runner.commands, [])
        write_activation(self.paths.activation_file, True, owner_uid=os.getuid(), owner_gid=os.getgid())
        with patch.object(MODULE, "verify_docker_endpoint", return_value={}):
            with self.assertRaises(ActivationError):
                blocked.disable("alice", 1201, self.operator_groups(), "CHG-1236")
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertIn(["/usr/bin/systemctl", "disable", "--now", "fibermap-worker.service"], self.runner.commands)

    def test_b1_preflight_failure_never_starts_worker_and_rolls_back_state(self):
        blocked = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            operator_group="activation-operators",
            audit_gid=self.audit_gid,
            runner=self.runner,
            release_verifier=lambda: (_ for _ in ()).throw(ActivationError("B1 signature missing")),
            quiescence_verifier=lambda: None,
            schema_verifier=lambda _manifest: None,
        )
        with self.assertRaises(ActivationError):
            blocked.enable("alice", 1201, self.operator_groups(), "CHG-1235")
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertNotIn(
            ["/usr/bin/systemctl", "enable", "--now", "fibermap-worker.service"],
            self.runner.commands,
        )
        self.assertIn(
            ["/usr/bin/systemctl", "disable", "--now", "fibermap-worker.service"],
            self.runner.commands,
        )

    def test_systemd_start_failure_rolls_back_and_disables_service(self):
        runner = FakeRunner(fail_when=lambda cmd: cmd[:3] == ["/usr/bin/systemctl", "enable", "--now"])
        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            operator_group="activation-operators",
            audit_gid=self.audit_gid,
            runner=runner,
            release_verifier=lambda: {"releaseIdentity": {"ociManifestDigest": "sha256:" + "b" * 64}},
            quiescence_verifier=lambda: None,
            schema_verifier=lambda _manifest: None,
        )
        with self.assertRaises(ActivationError):
            controller.enable("alice", 1201, self.operator_groups(), "CHG-1236")
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertIn(["/usr/bin/systemctl", "disable", "--now", "fibermap-worker.service"], runner.commands)
        entries = [json.loads(line) for line in self.paths.action_log.read_text().splitlines()]
        self.assertEqual(entries[-1]["result"], "failed")

    def test_concurrent_enable_disable_transitions_are_serialized(self):
        start_entered = threading.Event()
        release_start = threading.Event()
        commands = []
        failures = []

        def runner(command):
            command = list(command)
            commands.append(command)
            if command[:3] == ["/usr/bin/systemctl", "enable", "--now"]:
                start_entered.set()
                if not release_start.wait(5):
                    raise RuntimeError("test did not release start barrier")
            return ""

        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            operator_group="activation-operators",
            audit_gid=self.audit_gid,
            runner=runner,
            release_verifier=self.release,
            quiescence_verifier=lambda: None,
            schema_verifier=lambda _manifest: None,
        )

        def enable():
            try:
                controller.enable("alice", 1201, self.operator_groups(), "CHG-1240")
            except Exception as error:  # surfaced in the main test thread
                failures.append(error)

        def disable():
            try:
                controller.disable("alice", 1201, self.operator_groups(), "CHG-1241")
            except Exception as error:
                failures.append(error)

        enable_thread = threading.Thread(target=enable)
        disable_thread = threading.Thread(target=disable)
        with patch.object(MODULE, "verify_docker_endpoint", return_value={}):
            enable_thread.start()
            self.assertTrue(start_entered.wait(5))
            disable_thread.start()
            time.sleep(0.1)
            # Disable cannot persist false while the enable transition owns the lock.
            self.assertTrue(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
            release_start.set()
            enable_thread.join(5)
            disable_thread.join(5)
        self.assertFalse(enable_thread.is_alive() or disable_thread.is_alive())
        self.assertEqual(failures, [])
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertEqual(commands[0], ["/usr/bin/systemctl", "enable", "--now", "fibermap-worker.service"])
        self.assertEqual(commands[1], ["/usr/bin/systemctl", "disable", "--now", "fibermap-worker.service"])
        self.assertEqual(commands[2][0:4], ["/usr/bin/docker", "--host", "unix:///run/docker.sock", "compose"])

    def test_lock_contention_blocks_second_transition_until_first_releases(self):
        first_entered = threading.Event()
        release_first = threading.Event()
        second_entered = threading.Event()
        failures = []

        def first_holder():
            try:
                with self.controller._serialized():
                    first_entered.set()
                    if not release_first.wait(5):
                        raise RuntimeError("test did not release first lock holder")
            except Exception as error:
                failures.append(error)

        def second_holder():
            try:
                with self.controller._serialized():
                    second_entered.set()
            except Exception as error:
                failures.append(error)

        first = threading.Thread(target=first_holder)
        second = threading.Thread(target=second_holder)
        first.start()
        self.assertTrue(first_entered.wait(5))
        second.start()
        time.sleep(0.1)
        self.assertFalse(second_entered.is_set())
        release_first.set()
        first.join(5)
        second.join(5)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertEqual(failures, [])
        self.assertTrue(second_entered.is_set())
        self.assertEqual(stat.S_IMODE(self.paths.lock_file.stat().st_mode), 0o600)
        self.assertEqual(self.paths.lock_file.stat().st_uid, os.getuid())

    def test_lock_rejects_symlinked_or_writable_parent_directory(self):
        lock_parent = self.paths.lock_file.parent
        real_parent = self.root / "run-real"
        lock_parent.rename(real_parent)
        lock_parent.symlink_to(real_parent, target_is_directory=True)
        with self.assertRaises(ActivationError):
            with self.controller._serialized():
                self.fail("symlinked lock parent must not be followed")
        lock_parent.unlink()
        real_parent.rename(lock_parent)

        os.chmod(lock_parent, 0o777)
        with self.assertRaises(ActivationError):
            with self.controller._serialized():
                self.fail("writable lock parent must be rejected")

    def test_lock_rejects_parent_directory_with_wrong_owner(self):
        if os.geteuid() != 0:
            self.skipTest("changing lock directory ownership requires root in this isolated unit-test environment")
        os.chown(self.paths.lock_file.parent, 65534, -1)
        with self.assertRaises(ActivationError):
            with self.controller._serialized():
                self.fail("lock parent not owned by the expected host account must be rejected")

    def test_lock_rejects_symlink_hardlink_or_unsafe_mode(self):
        lock_path = self.paths.lock_file
        target = self.root / "lock-target"
        target.write_text("not a lock\n")
        lock_path.symlink_to(target)
        with self.assertRaises(ActivationError):
            with self.controller._serialized():
                self.fail("symlink lock must not be followed")
        lock_path.unlink()

        lock_path.write_text("")
        os.chmod(lock_path, 0o600)
        second_link = self.root / "second-lock-link"
        os.link(lock_path, second_link)
        with self.assertRaises(ActivationError):
            with self.controller._serialized():
                self.fail("hard-linked lock must be rejected")
        second_link.unlink()
        os.chmod(lock_path, 0o640)
        with self.assertRaises(ActivationError):
            with self.controller._serialized():
                self.fail("non-private lock mode must be rejected")

    def test_lock_rejects_wrong_owner(self):
        if os.geteuid() != 0:
            self.skipTest("changing lock ownership requires root in this isolated unit-test environment")
        lock_path = self.paths.lock_file
        lock_path.touch(mode=0o600)
        os.chmod(lock_path, 0o600)
        os.chown(lock_path, 65534, -1)
        with self.assertRaises(ActivationError):
            with self.controller._serialized():
                self.fail("lock not owned by the expected host account must be rejected")

    def test_interruption_releases_lock_for_following_transition(self):
        with self.assertRaises(KeyboardInterrupt):
            with self.controller._serialized():
                raise KeyboardInterrupt()
        acquired = threading.Event()
        with self.controller._serialized():
            acquired.set()
        self.assertTrue(acquired.is_set())

    def test_failed_audit_intent_releases_lock_without_enabling(self):
        journal_failure = lambda _event: (_ for _ in ()).throw(RuntimeError("journal unavailable"))
        blocked = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            operator_group="activation-operators",
            audit_gid=self.audit_gid,
            runner=self.runner,
            journal_writer=journal_failure,
            release_verifier=self.release,
            schema_verifier=lambda _manifest: None,
        )
        with self.assertRaises(ActivationError):
            blocked.enable("alice", 1201, self.operator_groups(), "CHG-1242")
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))

        self.controller.enable("alice", 1201, self.operator_groups(), "CHG-1243")
        self.assertTrue(read_activation(self.paths.activation_file, owner_uid=os.getuid()))

    def test_helper_has_only_one_serialization_definition(self):
        import ast

        source = HELPER_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        controller = next(
            node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ActivationController"
        )
        methods = [
            node
            for node in controller.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "_serialized"
        ]
        self.assertEqual(len(methods), 1)

    def test_disable_persists_false_before_stopping_and_checks_drain(self):
        write_activation(self.paths.activation_file, True, owner_uid=os.getuid(), owner_gid=os.getgid())
        observed = []

        def runner(command):
            command = list(command)
            if command[:3] == ["/usr/bin/systemctl", "disable", "--now"]:
                observed.append(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
            self.runner.commands.append(command)
            return ""

        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            operator_group="activation-operators",
            audit_gid=self.audit_gid,
            runner=runner,
            release_verifier=lambda: {},
            quiescence_verifier=lambda: self.controller_check_quiescence(),
            schema_verifier=lambda _manifest: None,
        )
        with patch.object(MODULE, "verify_docker_endpoint", return_value={}):
            controller.disable("alice", 1201, self.operator_groups(), "CHG-1237")
        self.assertEqual(observed, [False])
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        entries = [json.loads(line) for line in self.paths.action_log.read_text().splitlines()]
        self.assertEqual(entries[-1]["result"], "completed")

    def controller_check_quiescence(self):
        self.quiescence_checked = True

    def test_disable_still_stops_when_action_log_is_unavailable(self):
        write_activation(self.paths.activation_file, True, owner_uid=os.getuid(), owner_gid=os.getgid())
        self.paths.action_log.write_text("tampered\n")
        os.chmod(self.paths.action_log, 0o666)
        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            operator_group="activation-operators",
            audit_gid=self.audit_gid,
            runner=self.runner,
            release_verifier=lambda: {},
            quiescence_verifier=self.controller_check_quiescence,
            schema_verifier=lambda _manifest: None,
        )
        with patch.object(MODULE, "verify_docker_endpoint", return_value={}):
            with self.assertRaises(ActivationError):
                controller.disable("alice", 1201, self.operator_groups(), "CHG-1238")
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertIn(["/usr/bin/systemctl", "disable", "--now", "fibermap-worker.service"], self.runner.commands)
        self.assertTrue(getattr(self, "quiescence_checked", False))

    def test_disable_fails_closed_without_compose_fallback_on_endpoint_mismatch(self):
        write_activation(self.paths.activation_file, True, owner_uid=os.getuid(), owner_gid=os.getgid())
        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            operator_group="activation-operators",
            audit_gid=self.audit_gid,
            runner=self.runner,
            release_verifier=lambda: {},
            quiescence_verifier=self.controller_check_quiescence,
            schema_verifier=lambda _manifest: None,
        )
        with patch.object(MODULE, "verify_docker_endpoint", side_effect=ActivationError("daemon mismatch")):
            with self.assertRaises(ActivationError):
                controller.disable("alice", 1201, self.operator_groups(), "CHG-DOCKER-MISMATCH")
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertIn(["/usr/bin/systemctl", "disable", "--now", "fibermap-worker.service"], self.runner.commands)
        self.assertFalse(any(command[0:2] == ["/usr/bin/docker", "--host"] for command in self.runner.commands))
        self.assertFalse(getattr(self, "quiescence_checked", False))
        entries = [json.loads(line) for line in self.paths.action_log.read_text().splitlines()]
        self.assertEqual(entries[-1]["result"], "incomplete")

    def test_production_preflight_rejects_current_unsigned_candidate(self):
        # Keep this negative-preflight fixture self-contained: the local incomplete
        # candidate manifest is ignored build evidence and is intentionally absent
        # from deterministic source snapshots.
        candidate = {"releaseIdentity": {"supported": False}}
        manifest_path = self.root / "candidate-release-manifest.json"
        manifest_path.write_text(json.dumps(candidate))
        os.chmod(manifest_path, 0o644)
        compose_env = self.etc / "compose.env"
        compose_env.write_text("\n")
        os.chmod(compose_env, 0o600)
        paths = HostPaths(
            compose_env=compose_env,
            release_manifest=manifest_path,
            release_key=self.paths.release_key,
            release_manifest_sig=self.paths.release_manifest_sig,
        )
        with self.assertRaises(ActivationError):
            verify_release(paths)

    def test_trusted_directory_chain_accepts_rooted_nonwritable_tree(self):
        anchor = self.root / "trusted-package"
        leaf = anchor / "opt" / "fibermap" / "db" / "bootstrap"
        leaf.mkdir(parents=True, mode=0o755)
        for directory in (anchor, anchor / "opt", anchor / "opt" / "fibermap", anchor / "opt" / "fibermap" / "db", leaf):
            os.chmod(directory, 0o755)
        verify_trusted_directory_chain(leaf, owner_uid=os.getuid(), anchor=anchor)

    def test_compose_inputs_are_path_checked_and_signed_in_deployment_manifest(self):
        paths = HostPaths()
        checked_parents = []
        with patch.object(
            MODULE,
            "_verify_trusted_directory_chain",
            side_effect=lambda directory, *, owner_uid: checked_parents.append((directory, owner_uid)),
        ):
            verify_release_path_chains(paths, owner_uid=0)

        entries = dict(deployment_file_entries(paths))
        expected = {
            "compose": paths.compose_file,
            "dbBootstrapScript": paths.compose_db_bootstrap,
            "dbPhase01Roles": paths.compose_phase01_roles,
            "dbPhase02Roles": paths.compose_phase02_roles,
            "keycloakRealm": paths.compose_keycloak_realm,
        }
        for key, path in expected.items():
            self.assertEqual(entries[key], path)
            self.assertIn((path.parent, 0), checked_parents)

    def test_compose_secret_env_rejects_release_and_daemon_overrides(self):
        allowed = self.etc / "compose-allowed.env"
        allowed.write_text("POSTGRES_ADMIN_PASSWORD=secret-value\nFIM_MIGRATION_DATABASE_URL=postgres://migrator@db/fibermap\n")
        os.chmod(allowed, 0o600)
        COMPOSE_CONTEXT.validate_compose_env_file(allowed)

        for key in ("FIM_WORKER_IMAGE", "DOCKER_HOST", "DOCKER_CONTEXT", "COMPOSE_FILE", "COMPOSE_PROFILES"):
            blocked = self.etc / f"compose-{key}.env"
            blocked.write_text(f"{key}=attacker-controlled\n")
            os.chmod(blocked, 0o600)
            with self.subTest(key=key), self.assertRaises(ComposeContextError):
                COMPOSE_CONTEXT.validate_compose_env_file(blocked)

    def test_compose_child_environment_is_clean_and_daemon_is_fixed(self):
        environment = COMPOSE_CONTEXT.execution_environment(self.paths)
        self.assertEqual(environment["DOCKER_CONFIG"], str(COMPOSE_CONTEXT.DOCKER_CONFIG_DIR))
        for forbidden in ("DOCKER_HOST", "DOCKER_CONTEXT", "COMPOSE_FILE", "COMPOSE_PROFILES", "FIM_WORKER_IMAGE"):
            self.assertNotIn(forbidden, environment)
        command = COMPOSE_CONTEXT.compose_argv(self.paths, ["config", "--quiet"])
        self.assertEqual(command[:4], ["/usr/bin/docker", "--host", "unix:///run/docker.sock", "compose"])
        self.assertEqual(command[-4:], ["-f", str(self.paths.compose_file), "config", "--quiet"])
        self.assertIn(str(self.paths.compose_env), command)
        self.assertIn(str(self.paths.worker_release_env), command)
        self.assertIn(str(self.paths.activation_file), command)

    def test_local_docker_endpoint_identity_is_pinned_and_mismatch_fails_closed(self):
        if os.geteuid() != 0:
            self.skipTest("endpoint ownership validation requires root in this isolated unit-test environment")
        import socket

        socket_path = self.root / "docker.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(socket_path))
        os.chmod(socket_path, 0o660)
        config_dir = self.root / "docker-cli"
        config_dir.mkdir(mode=0o700)
        endpoint = "unix:///run/docker.sock"
        identity = {
            "endpoint": endpoint,
            "daemonId": "daemon-id-test",
            "dockerRootDir": "/var/lib/docker",
            "serverVersion": "29.0.0",
            "socketGid": socket_path.stat().st_gid,
            "dockerClientVersion": "29.0.0",
            "composeVersion": "v5.6.1",
        }
        identity_path = self.etc / "docker-daemon.json"
        identity_path.write_text(json.dumps(identity))
        os.chmod(identity_path, 0o600)
        paths = HostPaths(docker_socket=socket_path, docker_daemon_identity=identity_path, docker_config=config_dir)
        runner = FakeRunner(before=lambda command: None)
        with (
            patch.object(COMPOSE_CONTEXT, "DOCKER_ENDPOINT", endpoint),
            patch.object(COMPOSE_CONTEXT, "DOCKER_SOCKET", socket_path),
            patch.object(COMPOSE_CONTEXT, "DOCKER_IDENTITY_FILE", identity_path),
            patch.object(COMPOSE_CONTEXT, "DOCKER_CONFIG_DIR", config_dir),
            patch.object(COMPOSE_CONTEXT.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=socket_path.stat().st_gid)),
        ):
            def runner(command):
                if command[-2:] == ["--format", "{{.ID}}|{{.DockerRootDir}}|{{.ServerVersion}}"]:
                    return "daemon-id-test|/var/lib/docker|29.0.0"
                if command[-2:] == ["--format", "{{.Client.Version}}"]:
                    return "29.0.0"
                if command[-2:] == ["version", "--short"]:
                    return "v5.6.1"
                raise AssertionError(f"unexpected Docker context verification command: {command}")
            self.assertEqual(COMPOSE_CONTEXT.verify_docker_endpoint(paths, runner), identity)
            with self.assertRaises(ComposeContextError):
                COMPOSE_CONTEXT.verify_docker_endpoint(paths, lambda command: "different-daemon|/var/lib/docker|29.0.0")
        listener.close()

    def test_compose_release_contract_rejects_mutable_migrator_image(self):
        paths = HostPaths()
        expected = "fibermap:worker-baseline-0.1.0"
        worker_config = {
            "services": {
                "worker": {"image": expected, "profiles": ["delivery-worker"], "depends_on": {"db": {}}}
            }
        }
        migration_config = {
            "services": {
                "migrate": {"image": "fibermap:local", "profiles": ["migration"], "depends_on": {"db": {}}}
            }
        }
        calls = iter([json.dumps(worker_config), json.dumps(migration_config)])
        with self.assertRaises(ActivationError):
            verify_compose_release_contract(paths, expected, lambda _command: next(calls))

    def test_compose_release_contract_rejects_buildable_migrator(self):
        paths = HostPaths()
        expected = "fibermap:worker-baseline-0.1.0"
        worker_config = {
            "services": {
                "worker": {"image": expected, "profiles": ["delivery-worker"], "depends_on": {"db": {}}}
            }
        }
        migration_config = {
            "services": {
                "migrate": {
                    "image": expected,
                    "build": {"context": "."},
                    "profiles": ["migration"],
                    "depends_on": {"db": {}},
                }
            }
        }
        calls = iter([json.dumps(worker_config), json.dumps(migration_config)])
        with self.assertRaises(ActivationError):
            verify_compose_release_contract(paths, expected, lambda _command: next(calls))

    def test_compose_release_contract_requires_migration_not_be_worker_dependency(self):
        paths = HostPaths()
        expected = "fibermap:worker-baseline-0.1.0"
        worker_config = {
            "services": {
                "worker": {
                    "image": expected,
                    "profiles": ["delivery-worker"],
                    "depends_on": {"db": {}, "migrate": {}},
                }
            }
        }
        migration_config = {
            "services": {
                "migrate": {"image": expected, "profiles": ["migration"], "depends_on": {"db": {}}}
            }
        }
        calls = iter([json.dumps(worker_config), json.dumps(migration_config)])
        with self.assertRaises(ActivationError):
            verify_compose_release_contract(paths, expected, lambda _command: next(calls))

    def test_schema_readiness_is_read_only_and_checks_journal_and_function_contracts(self):
        manifest = {
            "migrationIdentity": {
                "requiredMigrations": ["013-worker-outbox-inbox", "041-phase-02-recovery-generation-escalation"],
                "requiredSchemaContracts": MODULE.REQUIRED_WORKER_SCHEMA_CONTRACTS,
            }
        }
        commands = []

        def runner(command):
            command = list(command)
            commands.append(command)
            if "SELECT name FROM infra.schema_migrations" in command[-1]:
                return "013-worker-outbox-inbox\n041-phase-02-recovery-generation-escalation\n"
            return json.dumps(MODULE.REQUIRED_WORKER_SCHEMA_CONTRACTS)

        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            audit_gid=self.audit_gid,
            runner=runner,
            release_verifier=lambda: manifest,
        )
        controller.verify_schema_ready(manifest)
        self.assertEqual(len(commands), 2)
        self.assertTrue(all(any("SELECT" in argument for argument in command) for command in commands))
        self.assertTrue(all(not any(word in " ".join(command).upper() for word in ("UPDATE", "DELETE", "CREATE", "MIGRATE UP")) for command in commands))

    def test_schema_mismatch_blocks_activation_before_true_is_persisted(self):
        manifest = {
            "releaseIdentity": {"ociManifestDigest": "sha256:" + "a" * 64},
            "migrationIdentity": {
                "requiredMigrations": ["041-phase-02-recovery-generation-escalation"],
                "requiredSchemaContracts": MODULE.REQUIRED_WORKER_SCHEMA_CONTRACTS,
            },
        }
        runner = FakeRunner()
        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            operator_group="activation-operators",
            audit_gid=self.audit_gid,
            runner=runner,
            release_verifier=lambda: manifest,
        )
        with self.assertRaises(ActivationError):
            controller.enable("alice", 1201, self.operator_groups(), "CHG-DB-READY")
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        self.assertNotIn(["/usr/bin/systemctl", "enable", "--now", "fibermap-worker.service"], runner.commands)

    def test_worker_run_command_never_invokes_migration_service(self):
        write_activation(self.paths.activation_file, True, owner_uid=os.getuid(), owner_gid=os.getgid())
        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            audit_gid=self.audit_gid,
            runner=self.runner,
            release_verifier=lambda: {},
            schema_verifier=lambda _manifest: None,
        )
        with patch.object(MODULE, "verify_docker_endpoint", return_value={}), patch.object(
            MODULE.os, "execve", side_effect=RuntimeError("exec captured")
        ) as execve:
            for _ in range(2):
                with self.assertRaises(RuntimeError):
                    controller.run_worker()
        self.assertEqual(execve.call_count, 2)
        for invocation in execve.call_args_list:
            command = invocation.args[1]
            self.assertEqual(command[-5:], ["up", "--no-build", "--pull", "never", "worker"])
            self.assertNotIn("migrate", command)
            environment = invocation.args[2]
            self.assertNotIn("FIM_WORKER_IMAGE", environment)
            self.assertNotIn("DOCKER_HOST", environment)
            self.assertNotIn("DOCKER_CONTEXT", environment)

    def test_worker_start_rejects_docker_endpoint_mismatch_before_exec(self):
        write_activation(self.paths.activation_file, True, owner_uid=os.getuid(), owner_gid=os.getgid())
        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            audit_gid=self.audit_gid,
            runner=self.runner,
            release_verifier=lambda: {},
            schema_verifier=lambda _manifest: None,
        )
        with patch.object(MODULE, "verify_docker_endpoint", side_effect=ActivationError("daemon mismatch")):
            with patch.object(MODULE.os, "execve") as execve:
                with self.assertRaises(ActivationError):
                    controller.run_worker()
        execve.assert_not_called()

    def test_activation_operator_cannot_invoke_root_migration_operation(self):
        with self.assertRaises(PermissionError):
            self.controller.run_migration("alice", 1201, "CHG-MIG-UNAUTHORIZED")
        self.assertEqual(self.runner.commands, [])
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))

    def test_activation_sudoers_does_not_grant_migration_or_compose_wrapper(self):
        policy = (ROOT / "deploy/sudoers/fibermap-worker-activation").read_text(encoding="utf-8")
        self.assertIn("fibermap-worker-activation enable", policy)
        self.assertIn("fibermap-worker-activation disable", policy)
        self.assertIn("fibermap-worker-activation status", policy)
        for blocked in ("run-migrate", "run-worker", "stop-worker", "docker", "systemctl", "*="):
            self.assertNotIn(blocked, policy)

    def test_api_migration_order_is_preserved_while_worker_profile_is_independent(self):
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        api = compose.split("  api:\n", 1)[1].split("  worker:\n", 1)[0]
        worker = compose.split("  worker:\n", 1)[1].split("volumes:\n", 1)[0]
        migrate = compose.split("  migrate:\n", 1)[1].split("  keycloak:\n", 1)[0]
        self.assertIn("migrate:\n        condition: service_completed_successfully", api)
        self.assertNotIn("migrate:", worker)
        self.assertIn("profiles: [dev, self-hosted-test, integration, migration]", migrate)
        self.assertNotIn("build:", migrate)
        self.assertIn("image: ${FIM_WORKER_IMAGE:-fibermap:local}", migrate)

    def test_migration_execution_is_explicit_one_shot_and_audited(self):
        manifest = {"releaseIdentity": {"ociManifestDigest": "sha256:" + "a" * 64}}
        runner = FakeRunner()

        def deployment_runner(command):
            command = list(command)
            runner.commands.append(command)
            return "0|0" if command and "pg_stat_activity" in command[-1] else ""

        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            audit_gid=self.audit_gid,
            runner=deployment_runner,
            release_verifier=lambda: manifest,
            schema_verifier=lambda _manifest: None,
        )
        with patch.object(MODULE, "verify_docker_endpoint", return_value={}):
            controller.run_migration("root", 0, "CHG-MIG-001")
        migration_calls = [command for command in runner.commands if "run" in command]
        self.assertEqual(len(migration_calls), 1)
        command = migration_calls[0]
        self.assertIn("migration", command)
        self.assertEqual(command[-4:], ["run", "--pull", "never", "--rm", "migrate"][-4:])
        self.assertIn("--no-deps", command)
        self.assertNotIn("worker", command)
        self.assertTrue(any(command[-1:] == ["db"] for command in runner.commands))
        self.assertTrue(any("pg_isready" in command for command in runner.commands))
        self.assertTrue(any("pg_stat_activity" in command[-1] for command in runner.commands))
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        entries = [json.loads(line) for line in self.paths.action_log.read_text().splitlines()]
        self.assertEqual([entry["result"] for entry in entries], ["requested", "completed"])
        self.assertTrue(all(entry["change_id"] == "CHG-MIG-001" for entry in entries))

    def test_failed_explicit_migration_stays_disabled_and_audits_failure(self):
        manifest = {"releaseIdentity": {"ociManifestDigest": "sha256:" + "a" * 64}}
        runner = FakeRunner()

        def fail_migration(command):
            command = list(command)
            runner.commands.append(command)
            if command[-1:] == ["migrate"]:
                raise RuntimeError("injected migrator failure")
            return "0|0" if command and "pg_stat_activity" in command[-1] else ""

        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            audit_gid=self.audit_gid,
            runner=fail_migration,
            release_verifier=lambda: manifest,
            schema_verifier=lambda _manifest: None,
        )
        with patch.object(MODULE, "verify_docker_endpoint", return_value={}):
            with self.assertRaises(ActivationError):
                controller.run_migration("root", 0, "CHG-MIG-FAIL")
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))
        entries = [json.loads(line) for line in self.paths.action_log.read_text().splitlines()]
        self.assertEqual([entry["result"] for entry in entries], ["requested", "failed"])
        self.assertFalse(any(command[:3] == ["/usr/bin/systemctl", "enable", "--now"] for command in runner.commands))

    def test_migration_context_mismatch_fails_before_starting_migrator(self):
        manifest = {"releaseIdentity": {"ociManifestDigest": "sha256:" + "a" * 64}}
        runner = FakeRunner()
        controller = ActivationController(
            self.paths,
            expected_uid=os.getuid(),
            audit_gid=self.audit_gid,
            runner=runner,
            release_verifier=lambda: manifest,
            schema_verifier=lambda _manifest: None,
        )
        with patch.object(MODULE, "verify_docker_endpoint", side_effect=ActivationError("daemon mismatch")):
            with self.assertRaises(ActivationError):
                controller.run_migration("root", 0, "CHG-MIG-ENDPOINT")
        self.assertFalse(any(command[-1:] == ["migrate"] for command in runner.commands))
        self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))

    def test_migration_is_blocked_by_running_worker_or_unexpired_lease(self):
        manifest = {"releaseIdentity": {"ociManifestDigest": "sha256:" + "a" * 64}}
        for blocker in ("worker-container", "0|1"):
            with self.subTest(blocker=blocker):
                runner = FakeRunner()

                def deployment_runner(command):
                    command = list(command)
                    runner.commands.append(command)
                    if command[-1:] == ["worker"] and "--status" in command:
                        return blocker if blocker == "worker-container" else ""
                    if command and "pg_stat_activity" in command[-1]:
                        return blocker
                    return ""

                controller = ActivationController(
                    self.paths,
                    expected_uid=os.getuid(),
                    audit_gid=self.audit_gid,
                    runner=deployment_runner,
                    release_verifier=lambda: manifest,
                    schema_verifier=lambda _manifest: None,
                )
                with patch.object(MODULE, "verify_docker_endpoint", return_value={}):
                    with self.assertRaises(ActivationError):
                        controller.run_migration("root", 0, "CHG-MIG-BLOCK")
                self.assertFalse(any(command[-1:] == ["migrate"] for command in runner.commands))
                self.assertFalse(read_activation(self.paths.activation_file, owner_uid=os.getuid()))

    def test_systemd_unit_uses_helper_and_has_no_environment_file_inheritance(self):
        unit = (ROOT / "deploy/systemd/fibermap-worker.service").read_text(encoding="utf-8")
        self.assertNotIn("EnvironmentFile=", unit)
        self.assertIn("ExecStart=/usr/local/sbin/fibermap-worker-activation run-worker", unit)
        self.assertIn("ExecStop=/usr/local/sbin/fibermap-worker-activation stop-worker", unit)

    def test_updated_systemd_unit_syntax_in_isolated_stub_root(self):
        import shutil
        import subprocess

        analyzer = shutil.which("systemd-analyze")
        if analyzer is None:
            self.skipTest("systemd-analyze is not installed")
        stub = self.root / "systemd-root"
        unit_dir = stub / "etc/systemd/system"
        helper_dir = stub / "usr/local/sbin"
        executable_dir = stub / "usr/bin"
        working_dir = stub / "opt/fibermap"
        system_units = stub / "usr/lib/systemd/system"
        for directory in (unit_dir, helper_dir, executable_dir, working_dir, system_units):
            directory.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "deploy/systemd/fibermap-worker.service", unit_dir / "fibermap-worker.service")
        for executable in (helper_dir / "fibermap-worker-activation", executable_dir / "docker"):
            executable.write_text("stub\n", encoding="utf-8")
            os.chmod(executable, 0o755)
        for name in ("sysinit", "basic", "multi-user"):
            (system_units / f"{name}.target").write_text(f"[Unit]\nDescription={name}\n", encoding="utf-8")
        (system_units / "docker.service").write_text("[Unit]\nDescription=Docker\n[Service]\nType=oneshot\nExecStart=/usr/bin/docker\n", encoding="utf-8")
        (unit_dir / "default.target").symlink_to(system_units / "multi-user.target")
        command = [analyzer, "verify", "--root", str(stub), "/etc/systemd/system/fibermap-worker.service"]
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout)


    def test_trusted_directory_chain_rejects_writable_and_group_writable_ancestors(self):
        anchor = self.root / "trusted-writable"
        leaf = anchor / "opt" / "fibermap" / "deploy"
        leaf.mkdir(parents=True, mode=0o755)
        for directory in (anchor, anchor / "opt", anchor / "opt" / "fibermap", leaf):
            os.chmod(directory, 0o755)

        os.chmod(anchor / "opt", 0o777)
        with self.assertRaises(ActivationError):
            verify_trusted_directory_chain(leaf, owner_uid=os.getuid(), anchor=anchor)
        os.chmod(anchor / "opt", 0o755)

        os.chmod(anchor / "opt" / "fibermap", 0o775)
        with self.assertRaises(ActivationError):
            verify_trusted_directory_chain(leaf, owner_uid=os.getuid(), anchor=anchor)

    def test_trusted_directory_chain_rejects_symlinked_parent(self):
        anchor = self.root / "trusted-symlink"
        real = anchor / "real"
        (real / "deploy").mkdir(parents=True, mode=0o755)
        link = anchor / "opt"
        link.symlink_to(real, target_is_directory=True)
        os.chmod(anchor, 0o755)
        os.chmod(real, 0o755)
        os.chmod(real / "deploy", 0o755)
        with self.assertRaises(ActivationError):
            verify_trusted_directory_chain(link / "deploy", owner_uid=os.getuid(), anchor=anchor)

    def test_trusted_directory_chain_rejects_wrong_owner(self):
        if os.geteuid() != 0:
            self.skipTest("changing directory ownership requires root in this isolated unit-test environment")
        anchor = self.root / "trusted-owner"
        leaf = anchor / "opt" / "fibermap"
        leaf.mkdir(parents=True, mode=0o755)
        os.chmod(anchor, 0o755)
        os.chmod(anchor / "opt", 0o755)
        os.chmod(leaf, 0o755)
        os.chown(anchor / "opt", 65534, -1)
        with self.assertRaises(ActivationError):
            verify_trusted_directory_chain(leaf, owner_uid=0, anchor=anchor)

    def test_unprivileged_replacement_fails_between_preflight_and_compose_use(self):
        if os.geteuid() != 0 or not hasattr(os, "fork"):
            self.skipTest("race test requires Linux root to drop to an unprivileged UID")
        anchor = self.root / "trusted-race"
        deployment = anchor / "opt" / "fibermap"
        deployment.mkdir(parents=True, mode=0o755)
        os.chmod(anchor, 0o755)
        os.chmod(anchor / "opt", 0o755)
        os.chmod(deployment, 0o755)
        compose = deployment / "docker-compose.yml"
        compose.write_text("services:\n  worker:\n    image: approved\n")
        os.chmod(compose, 0o644)

        attack_dir = self.root / "attacker-drop"
        attack_dir.mkdir(mode=0o777)
        os.chmod(attack_dir, 0o777)
        os.chmod(self.root, 0o755)
        verify_trusted_directory_chain(deployment, owner_uid=0, anchor=anchor)
        approved_bytes = compose.read_bytes()

        pid = os.fork()
        if pid == 0:
            try:
                os.setgid(65534)
                os.setuid(65534)
                replacement = attack_dir / "replacement.yml"
                replacement.write_text("services:\n  worker:\n    privileged: true\n")
                os.replace(replacement, compose)
            except PermissionError:
                os._exit(0)
            except BaseException:
                os._exit(2)
            os._exit(1)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status), 0, "unprivileged deployment replacement unexpectedly succeeded")
        self.assertEqual(compose.read_bytes(), approved_bytes, "Compose input changed after preflight validation")

    def test_release_key_fingerprint_is_pinned_and_manifest_bound(self):
        key = self.etc / "release.pub"
        fingerprint_file = self.etc / "release-key.sha256"
        key.write_text("test approved public key\n")
        os.chmod(key, 0o644)
        fingerprint = hashlib.sha256(key.read_bytes()).hexdigest()
        fingerprint_file.write_text(fingerprint + "\n")
        os.chmod(fingerprint_file, 0o644)
        self.assertEqual(
            verify_pinned_signing_identity(
                key,
                fingerprint_file,
                {"publicKeySha256": fingerprint},
                owner_uid=os.getuid(),
            ),
            fingerprint,
        )
        with self.assertRaises(ActivationError):
            verify_pinned_signing_identity(
                key,
                fingerprint_file,
                {"publicKeySha256": "0" * 64},
                owner_uid=os.getuid(),
            )

    def test_journal_writer_uses_fixed_systemd_identifier_and_structured_data(self):
        with patch.object(MODULE.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            write_journal_record({"action": "enable", "change_id": "CHG-1234"})
        args, kwargs = run.call_args
        self.assertEqual(
            args[0],
            ["/usr/bin/systemd-cat", "--identifier=fibermap-worker-activation", "--priority=info"],
        )
        self.assertIn('"action":"enable"', kwargs["input"])


if __name__ == "__main__":
    unittest.main()
