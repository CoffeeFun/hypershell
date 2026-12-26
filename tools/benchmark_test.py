"""Fast methodology/ownership regressions; no SDK import or host build required."""

from contextlib import nullcontext
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import benchmark as bench


def config(**changes):
    values = dict(output=Path("unused.json"), iterations=3, warmup=2, workers=2,
                  rss_interval=2, control_iterations=2, podman_image=None)
    values.update(changes)
    return SimpleNamespace(**values)


def result(**changes):
    values = dict(ok=True, reaped=True, reason={"kind": "exited", "code": 0}, exit_code=0,
                  stdout=b"", stderr=b"", elapsed=0.000123, preparation_duration=0.00005,
                  queue_duration=0.000002, cgroup_stats={"memory_oom_kill": 0},
                  enforcement={"observed_abi": 4, "enforced_abi": 3, "resource_limits_enforced": True})
    values.update(changes)
    return SimpleNamespace(**values)


class Statistics(unittest.TestCase):
    def test_nearest_rank_with_unsorted_samples(self):
        values = list(range(100, 0, -1))
        stats = bench.distribution(values)
        self.assertEqual(stats["p50_ns"], 50)
        self.assertEqual(stats["p99_ns"], 99)
        self.assertEqual(stats["count"], 100)
        self.assertEqual(values[0], 100)

    def test_nearest_rank_small_series(self):
        self.assertEqual(bench.distribution([7])["p99_ns"], 7)
        self.assertEqual(bench.distribution([9, 1])["p50_ns"], 1)
        self.assertEqual(bench.distribution([9, 1])["p99_ns"], 9)

    def test_invalid_or_empty_samples_are_rejected(self):
        for values in ([], [True], [1.2], [-1], [float("nan")]):
            with self.subTest(values=values), self.assertRaises(bench.BenchmarkError):
                bench.distribution(values)

    def test_failed_samples_never_enter_distributions(self):
        series = bench.empty_series("test")
        with self.assertRaises(bench.BenchmarkError):
            bench.append_result(series, 123, result(ok=False, exit_code=1))
        self.assertEqual(series["samples_ns"], [])
        bench.append_result(series, 123, result())
        bench.finish_series(series)
        self.assertEqual(series["samples_summary"]["count"], 1)
        self.assertEqual(series["runtime_elapsed_ns"], [123000])

    def test_every_result_requires_real_enforcement_and_cleanup(self):
        failures = [dict(reaped=False), dict(reason={"kind": "timeout"}), dict(cgroup_stats=None),
                    dict(stdout=b"unexpected"), dict(queue_duration=float("nan"))]
        failures += [dict(enforcement=fields) for fields in (
            {"observed_abi": 2, "enforced_abi": 3, "resource_limits_enforced": True},
            {"observed_abi": 4, "enforced_abi": 4, "resource_limits_enforced": True},
            {"observed_abi": 4, "enforced_abi": 3, "resource_limits_enforced": False})]
        for fields in failures:
            with self.subTest(fields=fields), self.assertRaises(bench.BenchmarkError):
                bench.result_numbers(result(**fields))


class ProcessIdentity(unittest.TestCase):
    def test_stat_comm_can_contain_spaces_and_right_parentheses(self):
        text = "123 (strange ) name)) S 7 " + "0 " * 17 + "98765 0 0"
        self.assertEqual(bench.parse_stat(text), dict(pid=123, ppid=7, state="S", start_ticks=98765))

    def test_malformed_stat_fails(self):
        for text in ("", "123 no brackets", "123 (x) S 2", "0 (x) X 0 " + "0 " * 19):
            with self.subTest(text=text), self.assertRaises(bench.BenchmarkError):
                bench.parse_stat(text)

    def test_pid_reuse_is_not_same_identity(self):
        original = dict(pid=123, start_ticks=100, state="S")
        reused = dict(pid=123, start_ticks=101, state="S")
        with patch.object(bench, "identity", return_value=reused):
            self.assertTrue(bench.gone(original))
            with self.assertRaisesRegex(bench.BenchmarkError, "reused"):
                bench.verify_identity(original)

    def test_pidfd_detects_exit_even_if_numeric_stat_matches(self):
        expected = dict(pid=123, start_ticks=100, state="S")
        poller = Mock()
        poller.poll.side_effect = [[], [(9, 1)]]
        with patch.object(bench.os, "pidfd_open", return_value=9), \
                patch.object(bench.os, "close") as close, \
                patch.object(bench.select, "poll", return_value=poller), \
                patch.object(bench, "identity", return_value=expected):
            with self.assertRaisesRegex(bench.BenchmarkError, "during memory"):
                with bench.pinned_identity(expected):
                    pass
            close.assert_called_once_with(9)

    def test_pidfd_is_closed_on_sample_failure(self):
        with patch.object(bench.os, "pidfd_open", return_value=9), \
                patch.object(bench.os, "close") as close, \
                patch.object(bench.select, "poll") as poll, \
                patch.object(bench, "verify_identity"):
            poll.return_value.poll.return_value = []
            with self.assertRaises(ValueError):
                with bench.pinned_identity({"pid": 123}):
                    raise ValueError("sample failed")
            close.assert_called_once_with(9)

    def test_rss_kib_units_are_not_misinterpreted(self):
        self.assertEqual(bench.parse_kib("VmRSS:\t120 kB\nPss: 30 kB", {"VmRSS"}), {"VmRSS": 120})
        for text in ("VmRSS: 120 MB", "VmRSS: -1 kB", "VmRSS: invalid kB"):
            with self.subTest(text=text), self.assertRaises(bench.BenchmarkError):
                bench.parse_kib(text, {"VmRSS"})

    def test_cleanup_only_checks_owned_runtime_cgroup_prefixes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "hypershell.123.abc.0").mkdir()
            (root / "hypershell.1234.other.0").mkdir()
            (root / "unrelated").mkdir()
            self.assertEqual(bench.owned_cgroups(root, {123}), [str(root / "hypershell.123.abc.0")])
            with patch.object(bench, "gone", return_value=True):
                report = bench.verify_cleanup(root, {123}, {(123, 1): {"pid": 123, "start_ticks": 1}})
            self.assertFalse(report["verified"])
            self.assertEqual(len(report["remaining_cgroups"]), 1)

    def test_cgroup_root_matches_runtime_user_service_ancestor(self):
        text = "0::/user.slice/user-0.slice/user@0.service/app.slice/bench.service\n"
        self.assertEqual(str(bench.delegated_root(text, 0)), "/sys/fs/cgroup/user.slice/user-0.slice/user@0.service")
        for text in ("0::/", "0::/system.slice/other.service", "0::/../user@0.service", "0::/user@0.service\n0::/other"):
            with self.subTest(text=text), self.assertRaises(bench.BenchmarkError):
                bench.delegated_root(text, 0)


class Sampling(unittest.TestCase):
    def test_one_executor_is_reused_and_cold_warmup_are_excluded(self):
        executor = MagicMock()
        executor.workers = 2
        executor._client._process.pid = 123
        executor._client.handshake = {"probe": {"abi": 4}}
        executor._client.request.return_value = {"jobs": []}
        executor.run.side_effect = lambda **unused: result()
        owned, pids = {}, set()
        args = config()
        report = bench.new_report(args)
        factory = Mock(return_value=executor)
        identity = lambda pid: {"pid": pid, "start_ticks": pid, "ppid": 1, "state": "S"}
        with patch.object(bench, "identity", side_effect=identity), \
                patch.object(bench, "verify_identity"), \
                patch.object(bench, "pool_metadata", return_value={"template_pid": 124}), \
                patch.object(bench, "retained_sample", side_effect=lambda obj, anchors, index, owned: {"after_iterations": index}):
            bench.measure_executor(args, report, factory, pids, owned)
        factory.assert_called_once_with(workers=2)
        executor.__enter__.assert_called_once()
        executor.close.assert_called_once()
        self.assertEqual(executor.run.call_count, 1 + args.warmup + args.iterations)
        self.assertEqual(len(report["series"]["executor"]["samples_ns"]), 3)
        self.assertEqual([entry["after_iterations"] for entry in report["rss"]], [0, 1, 2, 3])
        self.assertEqual(pids, {123})
        self.assertTrue(report["setup"]["executor_pool_identity_stable"])

    def test_executor_failure_closes_owner_and_does_not_publish_sample(self):
        executor = MagicMock()
        executor._client._process.pid = 123
        executor.run.return_value = result(ok=False, exit_code=1)
        report = bench.new_report(config())
        with patch.object(bench, "identity", return_value={"pid": 123, "start_ticks": 1}), \
                patch.object(bench, "pool_metadata", return_value={"template_pid": 124}):
            with self.assertRaises(bench.BenchmarkError):
                bench.measure_executor(config(), report, Mock(return_value=executor), set(), {})
        executor.close.assert_called_once()
        self.assertEqual(report["series"]["executor"]["samples_ns"], [])

    def test_pool_count_and_duplicate_identities_are_required(self):
        executor = SimpleNamespace(workers=2, _client=Mock())
        fields = dict(type="pool.ready", profile="python-code", workers=2, template_pid=123, spare_pids=[124, 125])
        executor._client.request.return_value = fields
        self.assertEqual(bench.pool_metadata(executor), fields)
        for pids in ([124], [124, 124], [123, 124]):
            executor._client.request.return_value = dict(fields, spare_pids=pids)
            with self.subTest(pids=pids), self.assertRaises(bench.BenchmarkError):
                bench.pool_metadata(executor)

    def test_pid_changed_during_retained_sample_fails(self):
        runtime = {"pid": 100, "start_ticks": 1}
        template = {"pid": 101, "start_ticks": 2}
        ready = dict(template_pid=101, spare_pids=[102])
        def identity(pid):
            return {"pid": pid, "start_ticks": pid, "ppid": 100 if pid == 101 else 101}
        with patch.object(bench, "pool_metadata", side_effect=[ready, dict(ready, spare_pids=[103])]), \
                patch.object(bench, "verify_identity"), patch.object(bench, "identity", side_effect=identity), \
                patch.object(bench, "pinned_identity", side_effect=lambda item: nullcontext()), \
                patch.object(bench, "_memory", return_value={"role": "idle_spare", "vmrss_kib": 10}):
            with self.assertRaisesRegex(bench.BenchmarkError, "idle pool changed"):
                bench.retained_sample(Mock(), (runtime, template), 1, {})


class CommandAndReport(unittest.TestCase):
    def test_guard_audit_requires_real_installed_and_reaped_lifecycle(self):
        common = dict(schema=1, hypershell_pid=123, module="sandbox", type="audit", scope="run", profile="python-code", job_id=1,
                      generation=1, profile_hash="a" * 64)
        records = [dict(common, sequence=1, event="ProbeResult", probe=dict(abi=4, landlock_ok=True,
                    nnp_ok=True, seccomp_ok=True, cgroup_writable=True)),
                   dict(common, sequence=2, event="PolicyApplied", policy_compiled=True,
                        execution_policy_compiled=True, error=None,
                        assessment=dict(status="Ready", degradations=[], blockers=[])),
                   dict(common, sequence=3, event="SandboxStarted", pid=124, enforcement_installed=True),
                   dict(common, sequence=4, event="SandboxExited", pid=124, reaped=True, exit_code=0,
                        reason=dict(kind="exited", code=0))]
        encode = lambda rows: ("\n".join(json.dumps(row) for row in rows) + "\n").encode()
        self.assertEqual(bench.guard_audit(encode(records), 123), records)
        for index, change in ((0, dict(hypershell_pid=125)), (1, dict(error="failed")),
                              (2, dict(enforcement_installed=False)), (3, dict(reaped=False)),
                              (3, dict(job_id=99)), (3, dict(sequence=7))):
            changed = [dict(row) for row in records]
            changed[index].update(change)
            with self.subTest(change=change), self.assertRaises(bench.BenchmarkError):
                bench.guard_audit(encode(changed), 123)

    def test_guard_non_json_stderr_and_incomplete_audit_fail(self):
        for value in (b"", b"warning: not audit\n", b"{}\n", b"\xff"):
            with self.subTest(value=value), self.assertRaises(bench.BenchmarkError):
                bench.guard_audit(value, 123)

    def test_defaults_and_explicit_bounds(self):
        args = bench.arguments(["--output", "result.json"])
        self.assertEqual((args.iterations, args.warmup, args.workers, args.rss_interval, args.control_iterations), (1000, 20, 2, 100, 100))
        for option, value in (("--iterations", "0"), ("--iterations", "10001"), ("--warmup", "-1"),
                              ("--workers", "33"), ("--rss-interval", "0"), ("--control-iterations", "0")):
            with self.subTest(option=option, value=value), patch("sys.stderr", new=io.StringIO()), self.assertRaises(SystemExit):
                bench.arguments(["--output", "unused", option, value])

    def test_report_documents_measurement_limits_and_optional_absence(self):
        report = bench.new_report(config(iterations=1000, warmup=20))
        self.assertEqual(report["schema"], bench.SCHEMA)
        self.assertEqual(report["method"]["executor_total_jobs"], 1021)
        self.assertIsNone(report["method"]["performance_thresholds"])
        self.assertEqual(report["optional"]["podman"]["status"], "not_requested")
        self.assertIn("not raw fork", report["method"]["latency_scope"])
        self.assertIn("not transient/peak", report["method"]["memory_scope"])

    def test_failure_writes_failure_report_and_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            with patch.object(bench, "execute", side_effect=bench.BenchmarkError("required failure")), patch("sys.stdout", new=io.StringIO()):
                self.assertEqual(bench.main(["--output", str(output)]), 1)
            data = json.loads(output.read_text())
            self.assertEqual(data["status"], "failed")
            self.assertEqual(data["failure"]["message"], "required failure")
            self.assertFalse(data["cleanup"]["verified"])

    def test_existing_output_is_refused_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            output.write_text("existing")
            with patch.object(bench, "execute") as execute, self.assertRaises(FileExistsError):
                bench.main(["--output", str(output)])
            execute.assert_not_called()
            self.assertEqual(output.read_text(), "existing")

    def test_missing_optional_podman_is_a_failure_if_requested(self):
        args = config(podman_image="local-only")
        report = bench.new_report(args)
        with patch.object(bench.shutil, "which", return_value=None), self.assertRaises(bench.BenchmarkError):
            bench.measure_podman(args, report)
        self.assertEqual(report["optional"]["podman"]["status"], "running")

    def test_podman_never_pulls_and_overrides_entrypoint(self):
        args = config(podman_image="local-only")
        report = bench.new_report(args)
        calls = []
        def run(argv, **unused):
            calls.append(argv)
            return SimpleNamespace(returncode=1 if argv[1:3] == ["container", "exists"] else 0, stdout="podman test")
        with patch.object(bench.shutil, "which", return_value="/usr/bin/podman"), \
                patch.object(bench.subprocess, "run", side_effect=run), \
                patch.object(bench, "command_json", return_value=[]), \
                patch.object(bench, "measure_control") as measure:
            bench.measure_podman(args, report)
        argv = measure.call_args.args[3]
        self.assertIn("--pull=never", argv)
        self.assertIn("--network=none", argv)
        self.assertIn("--entrypoint=/usr/bin/python3", argv)
        self.assertEqual(argv[-5:], ["local-only", "-I", "-S", "-c", "pass"])
        self.assertFalse(any("pull" in command for command in calls))
        self.assertEqual(report["optional"]["podman"]["status"], "completed")


if __name__ == "__main__":
    unittest.main()
