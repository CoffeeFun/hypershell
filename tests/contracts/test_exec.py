"""Execution contracts for the native v1/proto=3 runtime."""

import base64
import fcntl
import json
import os
from pathlib import Path
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from hypershell._platform import TARGET
from hypershell.client import Client, MAX_FRAME_BYTES, PROTOCOL_VERSION, _RESPONSE_TYPES
from hypershell.errors import HypershellError

ROOT = Path(__file__).resolve().parents[2]
MAC = sys.platform == "darwin"
RUNTIME = ROOT / "target" / TARGET / "release/hypershell"
PYTHON = "/usr/bin/python3"
WORKER_METHODS = {"pool.ensure", "pool.drop"}
POLICY_FIELDS = ("instance_id", "generation", "document_hash", "policy_hash")
LONG_COMMAND = ["/bin/sh", "-c", ": > ready; exec /bin/sleep 30"]


class ExecContracts(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hypershell-contract-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.workspace = self.root / "workspace"
        self.managed = self.root / "managed"
        self.workspace.mkdir()
        self.managed.mkdir()
        profile = ROOT / ("tests/macos/private-views.toml" if MAC else "profiles/python-code.toml")
        self.source = profile.read_text()

    def client(self):
        with patch.dict(os.environ, {"TMPDIR": str(self.managed)}):
            client = Client(RUNTIME)
        self.addCleanup(client.close)
        return client

    def require_execution(self, client):
        if MAC:
            self.skipTest("the macOS backend cannot meet the v1 execution profile")
        probe = client.handshake["probe"]
        probe = probe.get("details", probe)
        available = os.geteuid() != 0 and all(probe.get(key) is True for key in (
            "namespace_ok", "nnp_ok", "seccomp_ok", "cgroup_writable",
        ))
        if not available:
            reason = f"requires ordinary-user Linux isolation and delegated cgroup: {probe}"
            if os.environ.get("HYPERSHELL_REQUIRE_EXEC_CONTRACTS"):
                self.fail(reason)
            self.skipTest(reason)

    def cli_args(self, argv, *, source=None):
        profile = self.root / "policy.toml"
        profile.write_text(self.source if source is None else source, encoding="utf-8")
        return [
            str(RUNTIME), "run", "--profile", str(profile),
            "--workspace", str(self.workspace), "--", *argv,
        ]

    def cli_env(self):
        return {**os.environ, "TMPDIR": str(self.managed)}

    def resource_source(self, *, scratch=True, **values):
        source = self.source
        if not scratch:
            source = source.replace('TMPDIR = "${SANDBOX_TMP}"\n', "")
            source = source.replace(', "${SANDBOX_TMP}"', "")
            self.assertNotIn("SANDBOX_TMP", source)
        for name, value in values.items():
            source, count = re.subn(rf"^{name} = .+$", f"{name} = {json.dumps(value)}", source,
                                    count=1, flags=re.MULTILINE)
            self.assertEqual(count, 1, name)
        return source

    @staticmethod
    def reference(policy):
        return {key: policy[key] for key in ("instance_id", "generation")}

    def assert_digest(self, actual):
        self.assertRegex(actual, r"^[0-9a-f]{64}$")

    def register(self, client, *, source=None):
        result = client.request(
            "policy.register", source=self.source if source is None else source,
            workspace=str(self.workspace),
        )
        self.assertEqual(result["type"], "policy_ok")
        self.assertTrue(result["instance_id"])
        self.assertGreater(result["generation"], 0)
        self.assert_digest(result["document_hash"])
        self.assertIsNone(result["policy_hash"])
        return result

    def start(self, client, policy, argv, **options):
        result = client.request("job.run", **self.reference(policy), argv=argv, **options)
        self.assertEqual(result["type"], "job.started")
        for key in ("instance_id", "generation", "document_hash"):
            self.assertEqual(result[key], policy[key], result)
        self.assert_digest(result["policy_hash"])
        self.assertIsInstance(result["enforcement"], dict)
        return result

    def done(self, client, started):
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            reply = client.request("job.wait", job_id=started["job_id"], timeout_ms=100)
            self.assertEqual(reply["job_id"], started["job_id"])
            if reply["type"] == "job.done":
                for key in POLICY_FIELDS:
                    self.assertEqual(reply[key], started[key], reply)
                data = reply["result"]
                self.assertEqual(data["generation"], started["generation"])
                self.assertEqual(data["profile_hash"], started["policy_hash"])
                self.assertEqual(data["cleanup"], {"scope": "process_tree", "completed": True})
                self.assertTrue(data["reaped"])
                for name in ("stdout", "stderr"):
                    self.assertIsInstance(data[name], str)
                    data[name] = base64.b64decode(data[name], validate=True)
                return data
        self.fail("job did not finish")

    def ready(self, marker="ready"):
        path = self.workspace / marker
        deadline = time.monotonic() + 5
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertTrue(path.exists(), "payload did not start")

    def assert_released(self):
        self.assertEqual(list(self.managed.iterdir()), [])

    def assert_rejected(self, expected_code, method, client, **fields):
        with self.assertRaises(HypershellError) as caught:
            client.request(method, **fields)
        self.assertEqual(caught.exception.code, expected_code, caught.exception.details)
        return caught.exception

    def test_removed_socket_cli_is_rejected(self):
        for args in [
            ("serve", "--socket", "control"), ("serve", "--stdio", "--socket", "control"),
            ("ps",), ("inspect", "job"), ("kill", "job"),
        ]:
            with self.subTest(args=args):
                result = subprocess.run([str(RUNTIME), *args], capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")

    def test_sdk_response_map_matches_live_runtime(self):
        client = self.client()
        self.require_execution(client)
        observed = {"hello": {client.handshake["type"]}}
        original = client.request

        def record(kind, **fields):
            response = original(kind, **fields)
            observed.setdefault(kind, set()).add(response["type"])
            return response

        client.request = record
        policy = self.register(client, source=self.resource_source(wall_time="unlimited"))
        stream = "job.output" in client.handshake["features"]
        started = self.start(client, policy, LONG_COMMAND, stream_output=stream)
        job = started["job_id"]
        self.ready()
        if stream:
            output = client.request("job.output", job_id=job, stdout_offset=0,
                                    stderr_offset=0, max_bytes=1024, timeout_ms=0)
            self.assertFalse(output["eof"])
        observed_pending = client.request("job.wait", job_id=job, timeout_ms=0)
        self.assertEqual(observed_pending["type"], "job.pending")
        client.request("job.inspect", job_id=job)
        client.request("job.list")
        client.request("job.kill", job_id=job)
        self.done(client, started)
        client.request("job.forget", job_id=job)
        client.request("policy.forget", **self.reference(policy))
        expected = {name: responses for name, responses in _RESPONSE_TYPES.items()
                    if name not in WORKER_METHODS and (name == "hello" or name in client.handshake["features"])}
        self.assertEqual(observed, expected)
        self.assert_released()

    def test_instance_generation_and_deferred_pool_are_explicit(self):
        first, second = self.client(), self.client()
        policy = self.register(first)
        repeated = self.register(first)
        other = self.register(second)
        self.assertGreater(repeated["generation"], policy["generation"])
        self.assertEqual(repeated["instance_id"], policy["instance_id"])
        self.assertEqual(repeated["document_hash"], policy["document_hash"])
        self.assertNotEqual(other["instance_id"], policy["instance_id"])
        self.assert_rejected("unknown_policy", "job.run", second, **self.reference(policy),
                             argv=["/bin/echo", "unused"])
        self.assert_rejected("unknown_policy", "policy.forget", second, **self.reference(policy))
        self.assert_rejected("policy_unsupported", "job.run", first, **self.reference(policy),
                             code="print('deferred')", pool="python-code")
        for method in WORKER_METHODS:
            self.assert_rejected("policy_unsupported", method, first)
        self.assertEqual(first.request("job.list")["jobs"], [])
        self.assert_released()

    def test_command_and_python_worker_install_the_same_capability_target(self):
        client = self.client()
        self.require_execution(client)
        source = self.source.replace(
            'drop = ["ALL"]\nadd = []',
            'drop = ["ALL"]\nadd = ["CAP_CHOWN"]',
            1,
        )
        self.assertNotEqual(source, self.source)
        policy = self.register(client, source=source)
        code = """
import ctypes

class Header(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint), ("pid", ctypes.c_int)]

class Sets(ctypes.Structure):
    _fields_ = [(key, ctypes.c_uint) for key in ("effective", "permitted", "inheritable")]

libc = ctypes.CDLL(None)
state = (Sets * 2)()
assert libc.capget(ctypes.byref(Header(0x20080522, 0)), state) == 0
print(state[0].effective, state[0].permitted, state[0].inheritable,
      state[1].effective, state[1].permitted, state[1].inheritable,
      libc.prctl(23, 0, 0, 0, 0), libc.prctl(47, 1, 0, 0, 0))
"""
        for drop, expected in (([], b"1 1 1 0 0 0 1 1\n"), (["ALL"], b"0 0 0 0 0 0 0 0\n")):
            with self.subTest(drop=drop):
                options = {"restrictions": {"capability_drop": drop}}
                command = self.start(client, policy, [PYTHON, "-I", "-S", "-c", code], **options)
                worker = client.request("job.run", **self.reference(policy), code=code, **options)
                for started in (command, worker):
                    result = self.done(client, started)
                    self.assertEqual(result["exit_code"], 0, result)
                    self.assertEqual(result["stdout"], expected)
                    self.assertEqual(
                        result["execution"]["capabilities_verified_before_exec"],
                        [] if drop else ["CAP_CHOWN"],
                    )
                    client.request("job.forget", job_id=started["job_id"])
        client.request("policy.forget", **self.reference(policy))
        self.assert_released()

    def test_schema_diagnostics_and_required_deferred_domain(self):
        client = self.client()
        error = self.assert_rejected("policy_invalid", "policy.register", client, source="version = 1")
        self.assertIsNone(error.details["document_hash"])
        self.assertTrue({"runtime", "identity"} <= {item["path"] for item in error.details["issues"]})
        source = self.source.replace('required_controls = [', 'required_controls = ["resources", ', 1)
        policy = self.register(client, source=source)
        error = self.assert_rejected("policy_unsupported", "job.run", client, **self.reference(policy),
                                     argv=["/bin/touch", str(self.workspace / "must-not-run")])
        self.assertEqual(error.details["document_hash"], policy["document_hash"])
        self.assertIsNone(error.details["policy_hash"])
        self.assertIn("disk_max", str(error))
        self.assertFalse((self.workspace / "must-not-run").exists())
        self.assert_released()

    def test_available_authority_differs_from_registered_policy_on_darwin(self):
        if not MAC:
            self.skipTest("requires native Darwin to check its installed backend")
        client = self.client()
        policy = self.register(client)
        self.assert_rejected("policy_unsupported", "job.run", client, **self.reference(policy),
                             argv=["/bin/echo", "unused"])
        self.assert_released()

    def test_cli_and_sdk_produce_equal_hashes_without_job_specific_bindings(self):
        client = self.client()
        self.require_execution(client)
        source = self.resource_source(scratch=False, wall_time="unlimited")
        command = ["/bin/echo", "same-policy"]
        audit_path = self.root / "audit.jsonl"
        args = self.cli_args(command, source=source)
        args[2:2] = ["--audit-log", str(audit_path)]
        cli = subprocess.run(args, env=self.cli_env(), capture_output=True, timeout=5, check=True)
        audit = [json.loads(line) for line in audit_path.read_text().splitlines()]
        applied = next(item for item in audit if item["event"] == "PolicyApplied")
        policy = self.register(client, source=source)
        started = self.start(client, policy, command)
        result = self.done(client, started)
        self.assertEqual(cli.stdout, result["stdout"])
        self.assertEqual(applied["document_hash"], started["document_hash"])
        self.assertEqual(applied["policy_hash"], started["policy_hash"])
        self.assert_released()

    def test_missing_deny_warns_without_changing_effective_policy(self):
        client = self.client()
        self.require_execution(client)
        source = self.source.replace('TMPDIR = "${SANDBOX_TMP}"\n', "")
        source = source.replace(', "${SANDBOX_TMP}"', "")
        missing = self.workspace / "missing-directory"
        declared = source.replace("deny = []", 'deny = ["${WORKSPACE}/missing-directory"]', 1)
        baseline = self.register(client, source=source)
        with_deny = self.register(client, source=declared)
        command = ["/bin/echo", "ok"]
        original = self.start(client, baseline, command)
        with_declared_deny = self.start(client, with_deny, command)
        with_job_deny = self.start(client, baseline, command, restrictions={
            "filesystem": {"deny": [str(missing)]},
        })
        self.assertNotEqual(with_deny["document_hash"], baseline["document_hash"])
        for started in (with_declared_deny, with_job_deny):
            self.assertEqual(started["policy_hash"], original["policy_hash"])
            result = self.done(client, started)
            report = result["enforcement"]["details"]["filesystem_deny"]
            self.assertEqual(report["masked"], [])
            self.assertEqual(report["ignored_missing"], [str(missing)])
            self.assertIn("ignored missing directory", report["warnings"][0])
        self.done(client, original)
        cli = subprocess.run(self.cli_args(command, source=declared), env=self.cli_env(),
                             capture_output=True, timeout=5, check=True)
        self.assertEqual(cli.stdout, b"ok\n")
        self.assertIn(b"WARNING: filesystem.deny: ignored missing directory", cli.stderr)
        self.assertIn(os.fsencode(missing), cli.stderr)
        self.assertFalse(missing.exists())
        self.assert_released()

    def test_same_registration_prepares_distinct_managed_job_paths(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client)
        first = self.start(client, policy, LONG_COMMAND)
        self.ready()
        first_paths = set(self.managed.iterdir())
        self.assertEqual(len(first_paths), 1)
        second = self.start(client, policy, ["/bin/echo", "cancelled"])
        self.assertNotEqual(first["policy_hash"], second["policy_hash"])
        self.assertEqual(len(list(self.managed.iterdir())), 2)
        client.request("job.kill", job_id=second["job_id"])
        client.request("job.kill", job_id=first["job_id"])
        self.done(client, first)
        result = self.done(client, second)
        self.assertEqual(result["reason"]["kind"], "killed")
        self.assertNotIn("running", result["state_history"])
        self.assertEqual(result["stdout"], b"")
        self.assert_released()

    def test_wait_repeats_and_forget_releases_references(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client)
        started = self.start(client, policy, ["/bin/sleep", ".2"])
        job = started["job_id"]
        self.assertEqual(client.request("job.wait", job_id=job, timeout_ms=0)["type"], "job.pending")
        self.assert_rejected("policy_in_use", "policy.forget", client, **self.reference(policy))
        result = self.done(client, started)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(self.done(client, started), result)
        acknowledgment = client.request("job.forget", job_id=job)
        self.assertEqual(acknowledgment["job_id"], job)
        forgotten = client.request("policy.forget", **self.reference(policy))
        self.assertEqual(self.reference(forgotten), self.reference(policy))
        self.assert_rejected("unknown_job", "job.inspect", client, job_id=job)
        self.assert_released()

    def test_policy_wall_time_applies_without_a_job_timeout_and_only_tightens(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client, source=self.resource_source(wall_time="1s"))
        for options in [
            {"timeout_ms": 0}, {"max_output_bytes": 1048577}, {"max_output_bytes": 0},
            {"timeout_ms": 1001},
        ]:
            with self.subTest(options=options), self.assertRaises(HypershellError) as caught:
                client.request("job.run", **self.reference(policy), argv=["/bin/touch", "too-wide"], **options)
            if options == {"timeout_ms": 1001}:
                self.assertIn("resources.wall_time", str(caught.exception))
        self.assertFalse((self.workspace / "too-wide").exists())
        self.assert_released()
        completed = self.start(client, policy, ["/bin/true"], timeout_ms=400)
        self.assertEqual(self.done(client, completed)["exit_code"], 0)
        payload = ["/bin/sh", "-c", "/bin/sleep .2; printf passed; exec /bin/sleep 30"]
        for options, retained in (({}, b"passed"), ({"timeout_ms": 80}, b"")):
            with self.subTest(options=options):
                timed = self.start(client, policy, payload, **options)
                result = self.done(client, timed)
                self.assertEqual((result["reason"]["kind"], result["exit_code"]), ("timeout", 124))
                self.assertEqual(result["stdout"], retained)
                self.assert_released()

        cli = subprocess.run(self.cli_args(["/bin/sleep", "30"],
                             source=self.resource_source(wall_time="300ms")),
                             env=self.cli_env(), capture_output=True, timeout=5)
        self.assertEqual(cli.returncode, 124, cli.stderr)
        self.assert_released()

    def test_auto_unlimited_wall_time_preserves_job_timeout(self):
        client = self.client()
        self.require_execution(client)
        source = self.resource_source(backend="auto", wall_time="unlimited")
        policy = self.register(client, source=source)
        started = self.start(client, policy, ["/bin/sleep", "30"], timeout_ms=300)
        self.assertIsNone(started["enforcement"]["details"]["resource_budget"]["wall_time_ms"])
        result = self.done(client, started)
        self.assertEqual((result["reason"]["kind"], result["exit_code"]), ("timeout", 124))
        self.assert_released()

    def test_required_unlimited_wall_time_preserves_job_timeout_and_output_caps(self):
        client = self.client()
        self.require_execution(client)
        source = self.resource_source(wall_time="unlimited", stdout_max="3B")
        policy = self.register(client, source=source)
        started = self.start(client, policy, ["/bin/sleep", "30"], timeout_ms=200)
        budget = started["enforcement"]["details"]["resource_budget"]
        self.assertIsNone(budget["wall_time_ms"])
        timed = self.done(client, started)
        self.assertEqual((timed["reason"]["kind"], timed["exit_code"]), ("timeout", 124))
        output = self.start(client, policy, ["/bin/echo", "abcd"])
        self.assertEqual(self.done(client, output)["reason"]["kind"], "output_limit")
        self.assert_released()

    def test_policy_output_caps_each_stream_and_job_can_add_a_combined_cap(self):
        client = self.client()
        self.require_execution(client)
        source = self.resource_source(stdout_max="13B", stderr_max="17B")
        policy = self.register(client, source=source)
        code = "import os; os.write(1, b'x' * 13); os.write(2, b'y' * 17)"
        at_limit = self.done(client, self.start(client, policy, [PYTHON, "-I", "-c", code]))
        self.assertEqual((at_limit["exit_code"], at_limit["stdout"], at_limit["stderr"]),
                         (0, b"x" * 13, b"y" * 17))
        budget = at_limit["enforcement"]["details"]["resource_budget"]
        self.assertEqual((budget["stdout_max"], budget["stderr_max"]), (13, 17))
        self.assertTrue(at_limit["execution"]["resource_limits_installed"])

        for fd, limit, stream, other in ((1, 13, "stdout", "stderr"), (2, 17, "stderr", "stdout")):
            with self.subTest(stream=stream):
                code = f"import os; os.write({fd}, b'a' * {limit + 1})"
                result = self.done(client, self.start(client, policy, [PYTHON, "-I", "-c", code]))
                self.assertEqual((result["reason"]["kind"], result["exit_code"]), ("output_limit", 125))
                self.assertEqual(result[stream], b"a" * limit)
                self.assertEqual(result[other], b"")

        code = "import os; os.write(1, b'x' * 3); os.write(2, b'y' * 3)"
        combined = self.done(client, self.start(client, policy, [PYTHON, "-I", "-c", code],
                                               max_output_bytes=5))
        self.assertEqual(combined["reason"]["kind"], "output_limit")
        self.assertEqual(len(combined["stdout"]) + len(combined["stderr"]), 5)
        cli = subprocess.run(self.cli_args([PYTHON, "-I", "-c", code], source=source),
                             env=self.cli_env(), capture_output=True, timeout=5)
        self.assertEqual((cli.returncode, cli.stdout), (0, b"x" * 3), cli.stderr)
        code = "import os; os.write(1, b'x' * 14)"
        cli = subprocess.run(self.cli_args([PYTHON, "-I", "-c", code], source=source),
                             env=self.cli_env(), capture_output=True, timeout=5)
        self.assertEqual((cli.returncode, cli.stdout), (125, b"x" * 13), cli.stderr)
        self.assert_released()

    @staticmethod
    def online_cpus():
        return len(re.findall(r"^cpu[0-9]+ ", Path("/proc/stat").read_text(), re.MULTILINE))

    @unittest.skipUnless(sys.platform == "linux", "Linux CPU affinity")
    def test_cpu_quota_ignores_caller_affinity(self):
        online = self.online_cpus()
        if online == 1:
            self.skipTest("requires multiple online CPUs")
        allowed = os.sched_getaffinity(0)
        try:
            os.sched_setaffinity(0, {min(allowed)})
            client = self.client()
        finally:
            os.sched_setaffinity(0, allowed)
        self.require_execution(client)
        # A 20% machine ceiling keeps the same three cases on any host.
        policy = self.register(client, source=self.resource_source(cpu_max=f"{online * 20}%"))
        argv = [PYTHON, "-I", "-S", "-c", "pass"]
        for options, percent in (({}, 20), ({"max_cpu_percent": 10}, 10)):
            with self.subTest(options=options):
                started = self.start(client, policy, argv, **options)
                self.assertEqual(self.done(client, started)["exit_code"], 0)
                limits = started["enforcement"]["details"]["cgroup_limits"]
                self.assertEqual(limits["cpu_quota_usec"], online * percent * 1000)
        with self.assertRaisesRegex(HypershellError, "max_cpu_percent"):
            self.start(client, policy, argv, max_cpu_percent=30)
        self.assert_released()

    def test_running_job_reads_back_real_cgroup_limits_and_removes_its_leaf(self):
        client = self.client()
        self.require_execution(client)
        online = self.online_cpus()
        source = self.resource_source(memory_max="128MiB", swap_max="0B", pids_max=32,
                                      cpu_max=f"{online * 20}%", wall_time="unlimited")
        policy = self.register(client, source=source)
        code = """import os, time
shm = os.statvfs('/dev/shm')
with open('size', 'w') as marker:
    marker.write(str(shm.f_frsize * shm.f_blocks))
os.rename('size', 'ready')
time.sleep(30)
"""
        started = self.start(client, policy, [PYTHON, "-I", "-S", "-c", code],
                             max_memory_bytes=48 * 1024 * 1024 + 1,
                             max_cpu_percent=10, max_processes=16)
        self.ready()
        self.assertEqual((self.workspace / "ready").read_text(), str(48 * 1024 * 1024))
        self.assertIsNone(started["enforcement"]["details"]["resource_budget"]["wall_time_ms"])
        deadline = time.monotonic() + 2
        pid = None
        while pid is None and time.monotonic() < deadline:
            pid = client.request("job.inspect", job_id=started["job_id"])["pid"]
            if pid is None:
                time.sleep(.01)
        self.assertIsInstance(pid, int)
        membership = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
        self.assertEqual(len(membership), 1, membership)
        self.assertTrue(membership[0].startswith("0::/"), membership)
        cgroup = Path("/sys/fs/cgroup") / membership[0].removeprefix("0::/")
        self.assertEqual((cgroup / "memory.max").read_text().strip(), str(48 * 1024 * 1024))
        self.assertEqual((cgroup / "memory.swap.max").read_text().strip(), "0")
        self.assertEqual((cgroup / "pids.max").read_text().strip(), "16")
        quota, period = map(int, (cgroup / "cpu.max").read_text().split())
        self.assertEqual(quota * 100, period * online * 10)
        limits = started["enforcement"]["details"]["cgroup_limits"]
        self.assertEqual(limits, {
            "memory_max": 48 * 1024 * 1024, "swap_max": 0, "pids_max": 16,
            "cpu_max": online * 10, "cpu_quota_usec": quota, "cpu_period_usec": period,
        })
        client.request("job.kill", job_id=started["job_id"])
        self.assertEqual(self.done(client, started)["reason"]["kind"], "killed")
        self.assertFalse(cgroup.exists())
        self.assert_released()

    @unittest.skipIf(MAC, "Linux external mode")
    def test_external_rejects_job_limits(self):
        source = re.sub(r"\[resources\].*?\[execution\]", """[resources]
mode = "external"
wall_time = "unlimited"
stdout_max = "1MiB"
stderr_max = "1MiB"
open_files_max = 256

[execution]""", self.source, flags=re.S)
        for option in ("--max-memory-bytes", "--max-cpu-percent", "--max-processes"):
            args = self.cli_args(["/usr/bin/touch", "unexpected"], source=source)
            args[args.index("--"):args.index("--")] = [option, "1"]
            result = subprocess.run(args, env=self.cli_env(), capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 126, result.stderr)
            self.assertIn(b"external resources", result.stderr)
            self.assertFalse((self.workspace / "unexpected").exists())

    def test_policy_fd_ceiling_applies_to_commands_and_python_workers(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client, source=self.resource_source(open_files_max=16))
        code = """import errno
import os
import resource

assert resource.getrlimit(resource.RLIMIT_NOFILE) == (16, 16)
held = []
try:
    for _ in range(16):
        held.append(os.open("fd-fixture", os.O_RDONLY))
except OSError as error:
    assert error.errno == errno.EMFILE, error
else:
    raise AssertionError("all opens succeeded above the descriptor ceiling")
finally:
    for fd in held:
        os.close(fd)
"""
        (self.workspace / "fd-fixture").write_bytes(b"owned fixture")
        command = self.start(client, policy, [PYTHON, "-I", "-c", code])
        worker = client.request("job.run", **self.reference(policy), code=code)
        for started in (command, worker):
            result = self.done(client, started)
            self.assertEqual(result["exit_code"], 0, result)
            self.assertEqual(result["enforcement"]["details"]["open_files_max"], 16)
        self.assert_released()

    def test_unrepresentable_finite_resource_limits_reject_before_user_code(self):
        client = self.client()
        self.require_execution(client)
        page = os.sysconf("SC_PAGESIZE")
        largest_aligned = ((1 << 64) - 1) // page * page
        marker = self.workspace / "must-not-run"
        for field, value, requested, error in (
            ("memory_max", f"{largest_aligned}B", {"max_memory_bytes": largest_aligned}, r"memory[_.]max"),
            ("pids_max", (1 << 63) - 1, {"max_processes": 2**32 - 1}, "max_processes"),
        ):
            with self.subTest(field=field):
                policy = self.register(client, source=self.resource_source(**{field: value}))
                with self.assertRaises(HypershellError) as caught:
                    client.request("job.run", **self.reference(policy), argv=["/bin/touch", str(marker)],
                                   **requested)
                self.assertRegex(str(caught.exception), error)
                self.assertEqual(caught.exception.details["document_hash"], policy["document_hash"])
                self.assertIsNone(caught.exception.details["policy_hash"])
                self.assertFalse(marker.exists())
                self.assert_released()
        self.assertEqual(client.request("job.list")["jobs"], [])

    def test_installed_resources_and_deferred_disk_have_distinct_hash_behavior(self):
        client = self.client()
        self.require_execution(client)
        policy_hashes = []
        document_hashes = []
        for fields in ({"stdout_max": "13B"}, {"stdout_max": "14B"},
                       {"stdout_max": "13B", "disk_max": "3GiB"}):
            policy = self.register(client, source=self.resource_source(scratch=False, **fields))
            started = self.start(client, policy, ["/bin/true"])
            result = self.done(client, started)
            self.assertEqual(result["exit_code"], 0, result)
            report = result["enforcement"]["details"]["disk_quota"]
            self.assertEqual(report["status"], "deferred")
            self.assertEqual(report["limit_bytes"], (3 if "disk_max" in fields else 2) * (1024 ** 3))
            policy_hashes.append(started["policy_hash"])
            document_hashes.append(started["document_hash"])
        self.assertEqual(len(set(document_hashes)), 3)
        self.assertNotEqual(policy_hashes[0], policy_hashes[1])
        self.assertEqual(policy_hashes[0], policy_hashes[2])
        self.assert_released()

    def test_protected_environment_and_declared_tmpdir(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client)
        with self.assertRaises(HypershellError):
            client.request("job.run", **self.reference(policy), argv=["/bin/true"], env={"TMPDIR": "/tmp"})
        self.assert_released()
        started = self.start(client, policy, [PYTHON, "-I", "-c",
            "import os,stat; print(os.environ['TMPDIR']); print(oct(stat.S_IMODE(os.stat(os.environ['TMPDIR']).st_mode))); "
            "print('TMP' in os.environ, 'TEMP' in os.environ)"])
        result = self.done(client, started)
        self.assertEqual(result["exit_code"], 0, result)
        path, mode, aliases = result["stdout"].splitlines()
        self.assertEqual(Path(os.fsdecode(path)).parent, self.managed)
        self.assertEqual((mode, aliases), (b"0o700", b"False False"))
        self.assert_released()

    def test_finite_binary_stdin_is_exact_and_readonly(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client)
        script = (
            "import os,sys\n"
            "try: os.write(0, b'overwrite')\n"
            "except OSError: pass\n"
            "else: raise RuntimeError('stdin is writable')\n"
            "sys.stdout.buffer.write(sys.stdin.buffer.read())\n"
        )
        for payload in (b"", bytes(range(256)) * 1024):
            with self.subTest(size=len(payload)):
                started = self.start(client, policy, [PYTHON, "-I", "-c", script],
                                     stdin=base64.b64encode(payload).decode("ascii"))
                result = self.done(client, started)
                self.assertEqual(result["exit_code"], 0, result)
                self.assertEqual(result["stdout"], payload)
                self.assertEqual(result["stderr"], b"")
        self.assert_released()

    def test_bare_command_uses_explicit_policy_path(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client)
        result = self.done(client, self.start(client, policy, ["echo", "policy-path"]))
        self.assertEqual(result["stdout"], b"policy-path\n")
        for path in ("relative", ":relative:"):
            with self.subTest(path=path):
                source = self.source.replace('PATH = "/usr/local/bin:/usr/bin:/bin"', f'PATH = "{path}"')
                invalid = self.register(client, source=source)
                with self.assertRaises(HypershellError):
                    client.request("job.run", **self.reference(invalid), argv=["echo", "unused"])
                self.assert_released()

    def test_combined_output_budget_preserves_binary_streams_and_closed_descriptors(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client)
        code = "import os; os.write(1,bytes([0,255,10])); os.write(2,bytes([254,0,10]))"
        result = self.done(client, self.start(client, policy, [PYTHON, "-I", "-c", code], max_output_bytes=6))
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual((result["stdout"], result["stderr"]), (b"\x00\xff\n", b"\xfe\x00\n"))
        code = "import os; os.close(1); os.write(2,b'x'*65536)"
        result = self.done(client, self.start(client, policy, [PYTHON, "-I", "-c", code], max_output_bytes=63))
        self.assertEqual(result["reason"]["kind"], "output_limit")
        self.assertEqual(len(result["stdout"]) + len(result["stderr"]), 63)
        self.assert_released()

    def test_invalid_task_input_does_not_prepare_or_launch(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client)
        for options in [
            {"argv": ["/bin/echo", "bad\0arg"]},
            {"argv": ["/bin/true"], "env": {"bad=key": "value"}},
            {"argv": ["/bin/true"], "env": {"bad": "value\0"}},
            {"argv": ["/bin/true"], "cwd": "relative"},
        ]:
            with self.subTest(options=options), self.assertRaises(HypershellError):
                client.request("job.run", **self.reference(policy), **options)
            self.assert_released()
        self.assertEqual(client.request("job.list")["jobs"], [])

    def test_missing_working_directory_cleans_setup_before_payload(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client)
        marker = self.workspace / "unexpected-output"
        started = self.start(client, policy, ["/bin/touch", str(marker)], cwd=str(self.workspace / "absent"))
        result = self.done(client, started)
        self.assertEqual(result["reason"]["kind"], "setup_failed")
        self.assertEqual(result["exit_code"], 125)
        self.assertFalse(marker.exists())
        self.assert_released()

    def test_close_cancels_running_job_and_reaps_private_state(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client)
        self.start(client, policy, LONG_COMMAND)
        self.ready()
        sentinel = self.root / "not-owned-by-runtime"
        sentinel.write_text("keep")
        client.close()
        self.assert_released()
        self.assertEqual(sentinel.read_text(), "keep")

    def test_cli_sigterm_allows_payload_grace_before_cleanup(self):
        self.require_execution(self.client())
        code = (
            "import pathlib,signal,time\n"
            "def stop(*_):\n time.sleep(.35)\n raise SystemExit(0)\n"
            "signal.signal(signal.SIGTERM, stop)\n"
            "pathlib.Path('ready').touch()\n"
            "while True: time.sleep(.01)\n"
        )
        with subprocess.Popen(self.cli_args([PYTHON, "-I", "-c", code]), env=self.cli_env(),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                self.ready()
                start = time.monotonic()
                process.send_signal(signal.SIGTERM)
                _, stderr = process.communicate(timeout=4)
                self.assertEqual(process.returncode, 143, stderr)
                self.assertGreaterEqual(time.monotonic() - start, .25)
                self.assert_released()
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()

    def test_sigterm_interrupts_unread_cli_output_without_changing_fd_mode(self):
        self.require_execution(self.client())
        code = "import os; os.write(1, b'x'*100000)"
        read_fd, write_fd = os.pipe()
        flags = fcntl.fcntl(write_fd, fcntl.F_GETFL)
        try:
            with subprocess.Popen(self.cli_args([PYTHON, "-I", "-c", code]), env=self.cli_env(),
                                  stdout=write_fd, stderr=subprocess.PIPE) as process:
                try:
                    self.assertTrue(select.select([read_fd], [], [], 5)[0], "CLI replay did not start")
                    process.send_signal(signal.SIGTERM)
                    self.assertEqual(process.wait(timeout=3), 143)
                    self.assertEqual(fcntl.fcntl(write_fd, fcntl.F_GETFL) & os.O_NONBLOCK,
                                     flags & os.O_NONBLOCK)
                    self.assert_released()
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_sigterm_interrupts_unread_service_response_and_cleans_live_job(self):
        client = self.client()
        self.require_execution(client)
        policy = self.register(client)
        completed = self.start(client, policy, [PYTHON, "-I", "-c", "print('x'*100000)"])
        self.done(client, completed)
        self.start(client, policy, LONG_COMMAND)
        self.ready()
        # Request a completed response, then stop reading while the server owns a live job.
        body = json.dumps({"id": 999999, "type": "job.wait",
                           "job_id": completed["job_id"], "timeout_ms": 0}).encode()
        client._process.stdin.write(struct.pack(">I", len(body)) + body)
        client._process.stdin.flush()
        time.sleep(.1)
        client._process.send_signal(signal.SIGTERM)
        self.assertIn(client._process.wait(timeout=4), (0, 143))
        self.assert_released()

    def test_handshake_and_semantic_errors_leave_session_usable(self):
        same_version = {"type": "hello", "proto": PROTOCOL_VERSION}
        cases = [
            ([{"type": "job.list"}], ["hello_required"]),
            ([{"type": "hello", "proto": PROTOCOL_VERSION - 1}], ["unsupported_version"]),
            ([same_version, same_version, {"type": "pool.ensure", "workers": 0},
              {"type": "unknown.method"}, {"type": "job.list"}],
             ["hello_ok", "unexpected_hello", "policy_unsupported", "invalid_request", "job.list"]),
        ]
        for messages, expected in cases:
            wire = b""
            for index, message in enumerate(messages):
                body = json.dumps(dict(message, id=index + 1)).encode()
                wire += struct.pack(">I", len(body)) + body
            result = subprocess.run([str(RUNTIME), "serve", "--stdio"], input=wire, capture_output=True, timeout=5)
            responses, data = [], result.stdout
            while data:
                length = struct.unpack(">I", data[:4])[0]
                responses.append(json.loads(data[4:4 + length]))
                data = data[4 + length:]
            self.assertEqual([reply.get("code", reply["type"]) for reply in responses], expected)
            self.assertEqual([reply["id"] for reply in responses], list(range(1, len(expected) + 1)))
            self.assertEqual(result.returncode, 126 if len(expected) == 1 else 0, result.stderr)

    def test_invalid_frames_are_bounded_failures(self):
        for wire in [
            b"\0", struct.pack(">I", 0), struct.pack(">I", MAX_FRAME_BYTES + 1),
            struct.pack(">I", 1) + b"{", struct.pack(">I", 8) + b"{}",
        ]:
            with self.subTest(wire=wire):
                result = subprocess.run([str(RUNTIME), "serve", "--stdio"],
                                        input=wire, capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertLess(len(result.stdout) + len(result.stderr), 65536)


if __name__ == "__main__":
    unittest.main()
