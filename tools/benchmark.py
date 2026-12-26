#!/usr/bin/env python3
"""Reproducible installed-wheel latency and retained-memory measurements.

No throughput target or performance pass/fail threshold is imposed. Required
execution, enforcement, identity and cleanup failures make the run fail. Only
fixed trusted no-op payloads are accepted; no profile or payload override exists.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import select
import shutil
import subprocess
import sys
import tempfile
import time


SCHEMA = "hypershell-benchmark-v1"
PYTHON_ARGV = ["/usr/bin/python3", "-I", "-S", "-c", "pass"]
SERIES = ("executor", "subprocess", "guard_cli", "sandbox")


class BenchmarkError(RuntimeError):
    """A required measurement or its evidence could not be verified."""


def require(condition, message):
    if not condition:
        raise BenchmarkError(message)


def bounded_int(low, high):
    def parse(text):
        try:
            value = int(text)
        except ValueError as error:
            raise argparse.ArgumentTypeError("must be an integer") from error
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return value
    return parse


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--iterations", type=bounded_int(1, 10000), default=1000)
    parser.add_argument("--warmup", type=bounded_int(0, 10000), default=20)
    parser.add_argument("--workers", type=bounded_int(1, 32), default=2)
    parser.add_argument("--rss-interval", type=bounded_int(1, 10000), default=100)
    parser.add_argument("--control-iterations", type=bounded_int(1, 10000), default=100)
    parser.add_argument("--podman-image", help="optional local image, never pulled")
    args = parser.parse_args(argv)
    args.output = args.output.absolute()
    if args.podman_image is not None and (not args.podman_image or args.podman_image.startswith("-")):
        parser.error("--podman-image must be a nonempty image name, not an option")
    return args


def distribution(values):
    """Nearest-rank quantiles over exact integer nanoseconds, no interpolation."""
    require(bool(values), "cannot summarize an empty sample series")
    require(all(type(value) is int and value >= 0 for value in values), "invalid nanosecond sample")
    ordered = sorted(values)
    return {"count": len(values), "min_ns": ordered[0], "max_ns": ordered[-1],
            "p50_ns": ordered[math.ceil(0.50 * len(values)) - 1],
            "p99_ns": ordered[math.ceil(0.99 * len(values)) - 1],
            "mean_ns": sum(values) / len(values)}


def parse_stat(text):
    """Parse /proc/PID/stat even when comm contains spaces and ')' characters."""
    first, last = text.find("("), text.rfind(")")
    require(first > 0 and last > first, "malformed /proc stat comm")
    try:
        pid = int(text[:first].strip())
        rest = text[last + 1:].split()
        state, ppid, ticks = rest[0], int(rest[1]), int(rest[19])
    except (ValueError, IndexError) as error:
        raise BenchmarkError("malformed /proc stat fields") from error
    require(pid > 0 and ppid >= 0 and ticks >= 0 and len(state) == 1,
            "invalid /proc identity fields")
    return {"pid": pid, "start_ticks": ticks, "ppid": ppid, "state": state}


def identity(pid):
    value = parse_stat(Path(f"/proc/{pid}/stat").read_text())
    require(value["pid"] == pid, "proc identity PID mismatch")
    return value


def same_identity(left, right):
    return (left["pid"], left["start_ticks"]) == (right["pid"], right["start_ticks"])


def verify_identity(expected):
    actual = identity(expected["pid"])
    require(same_identity(expected, actual), f"PID {expected['pid']} was reused")
    require(actual["state"] not in ("Z", "X"), f"owned process {actual['pid']} is dead")
    return actual


@contextmanager
def pinned_identity(expected):
    """A live pidfd detects exit while numeric /proc paths are being sampled."""
    fd = os.pidfd_open(expected["pid"], 0)
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    try:
        require(not poller.poll(0), "owned process exited before memory sampling")
        verify_identity(expected)
        yield
        require(not poller.poll(0), "owned process exited during memory sampling")
        verify_identity(expected)
    finally:
        os.close(fd)


def gone(expected):
    try:
        return not same_identity(expected, identity(expected["pid"]))
    except FileNotFoundError:
        return True


def parse_kib(text, fields):
    result = {}
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        if separator and key in fields:
            parts = value.split()
            require(len(parts) == 2 and parts[1] == "kB", "invalid proc memory units")
            try:
                result[key] = int(parts[0])
            except ValueError as error:
                raise BenchmarkError("invalid proc memory value") from error
            require(result[key] >= 0, "negative proc memory")
    return result


def memory(expected, role):
    with pinned_identity(expected):
        return _memory(expected, role)


def _memory(expected, role):
    root = Path(f"/proc/{expected['pid']}")
    values = parse_kib((root / "status").read_text(), {"VmRSS"})
    require("VmRSS" in values, "live process has no VmRSS")
    result = {"role": role, "identity": expected, "vmrss_kib": values["VmRSS"]}
    try:
        result["smaps_rollup_kib"] = parse_kib((root / "smaps_rollup").read_text(),
            {"Rss", "Pss", "Private_Clean", "Private_Dirty", "Shared_Clean", "Shared_Dirty", "SwapPss"})
    except (OSError, BenchmarkError) as error:
        result["smaps_rollup_unavailable"] = f"{type(error).__name__}: {error}"
    verify_identity(expected)
    return result


def pool_metadata(executor):
    """Internal diagnostic round trip; this may replenish idle spares."""
    ready = executor._client.request("pool.ensure", profile="python-code", workers=executor.workers)
    require(ready.get("type") == "pool.ready" and ready.get("profile") == "python-code"
            and ready.get("workers") == executor.workers, "invalid pool metadata")
    pids = ready.get("spare_pids")
    require(type(ready.get("template_pid")) is int and isinstance(pids, list)
            and len(pids) == executor.workers and all(type(pid) is int and pid > 0 for pid in pids),
            "invalid spare PID count")
    require(len(set(pids)) == len(pids) and ready["template_pid"] not in pids,
            "duplicate pool identities")
    return ready


def retained_sample(executor, anchors, iteration, owned):
    before = pool_metadata(executor)
    runtime, template = anchors
    verify_identity(runtime)
    verify_identity(template)
    require(before["template_pid"] == template["pid"], "template changed during benchmark")
    spares = [identity(pid) for pid in before["spare_pids"]]
    require(all(spare["ppid"] == template["pid"] for spare in spares), "spare parent mismatch")
    require(identity(template["pid"])["ppid"] == runtime["pid"], "template parent mismatch")
    roles = [(identity(os.getpid()), "driver"), (runtime, "runtime"), (template, "template")]
    roles += [(spare, "idle_spare") for spare in spares]
    with ExitStack() as pins:
        for process, _ in roles:
            pins.enter_context(pinned_identity(process))
        rows = [_memory(process, role) for process, role in roles]
        after = pool_metadata(executor)
        require(after["template_pid"] == before["template_pid"]
                and set(after["spare_pids"]) == set(before["spare_pids"]),
                "idle pool changed while memory was sampled")
    for process in [runtime, template] + spares:
        owned[(process["pid"], process["start_ticks"])] = process
    group = lambda role: sum(row["vmrss_kib"] for row in rows if row["role"] in role)
    sample = {"after_iterations": iteration, "processes": rows,
              "sdk_side_rss_sum_kib": group({"driver", "runtime", "template", "idle_spare"}),
              "pool_rss_sum_kib": group({"runtime", "template", "idle_spare"})}
    if all("Pss" in row.get("smaps_rollup_kib", {}) for row in rows):
        sample["sdk_side_pss_sum_kib"] = sum(row["smaps_rollup_kib"]["Pss"] for row in rows)
        sample["pool_pss_sum_kib"] = sum(row["smaps_rollup_kib"]["Pss"] for row in rows if row["role"] != "driver")
    return sample


def result_numbers(result):
    enforcement = result.enforcement
    require(result.ok and result.reaped and result.reason.get("kind") == "exited",
            f"no-op job failed: exit={result.exit_code}, reason={result.reason}, stderr={result.stderr[:512]!r}")
    require(enforcement.get("observed_abi", 0) >= 3 and enforcement.get("enforced_abi") == 3
            and enforcement.get("resource_limits_enforced") is True,
            f"job did not enforce ABI 3 and cgroup resource limits: {enforcement}")
    require(result.cgroup_stats is not None, "job lacks cgroup completion evidence")
    require(result.stdout == b"" and result.stderr == b"", "no-op job produced unexpected output")
    numbers = {}
    for field in ("elapsed", "preparation_duration", "queue_duration"):
        value = getattr(result, field)
        require(isinstance(value, (int, float)) and math.isfinite(value) and value >= 0,
                f"invalid runtime duration {field}")
        numbers[field + "_ns"] = round(value * 1_000_000_000)
    return numbers


def empty_series(description):
    return {"description": description, "samples_ns": []}


def append_result(series, elapsed_ns, result):
    numbers = result_numbers(result)
    # Only successful, validated samples enter the distributions. Results and
    # captured outputs are not retained across the 1,000-job loop.
    series["samples_ns"].append(elapsed_ns)
    for key, number in numbers.items():
        series.setdefault("runtime_" + key, []).append(number)


def finish_series(series):
    for key, values in list(series.items()):
        if key == "samples_ns" or key.startswith("runtime_") and key.endswith("_ns"):
            series[key.replace("_ns", "_summary")] = distribution(values)


def delegated_root(membership, uid):
    paths = [line[3:] for line in membership.splitlines() if line.startswith("0::")]
    require(len(paths) == 1 and paths[0].startswith("/"), "invalid unified cgroup membership")
    parts = paths[0][1:].split("/")
    require(not any(part in ("", ".", "..", "non-systemd") for part in parts), "unsafe cgroup membership")
    service = f"user@{uid}.service"
    require(service in parts, "benchmark requires actual systemd user cgroup delegation")
    return Path("/sys/fs/cgroup").joinpath(*parts[:parts.index(service) + 1])


def owned_cgroups(root, runtime_pids):
    return sorted(str(path) for pid in runtime_pids for path in root.glob(f"hypershell.{pid}.*"))


def guard_audit(stderr, runtime_pid):
    """Validate actual default CLI audit evidence without claiming absent fields."""
    try:
        records = [json.loads(line) for line in stderr.decode("utf-8", "strict").splitlines()]
    except (UnicodeError, ValueError) as error:
        raise BenchmarkError("Guard stderr is not valid audit JSONL") from error
    require(4 <= len(records) <= 16 and all(isinstance(row, dict) for row in records),
            "Guard audit record count/type is invalid")
    mandatory = ("ProbeResult", "PolicyApplied", "SandboxStarted", "SandboxExited")
    allowed = set(mandatory) | {"ResidualRisks"}
    for sequence, row in enumerate(records, 1):
        require(row.get("schema") == 1 and row.get("hypershell_pid") == runtime_pid
                and row.get("module") == "sandbox" and row.get("type") == "audit"
                and row.get("sequence") == sequence and row.get("scope") == "run"
                and row.get("profile") == "python-code" and row.get("event") in allowed,
                "Guard audit identity/sequence/event mismatch")
    selected = {}
    for event in mandatory:
        found = [row for row in records if row["event"] == event]
        require(len(found) == 1, f"Guard audit must contain one {event}")
        selected[event] = found[0]
    require([row["event"] for row in records if row["event"] in mandatory] == list(mandatory),
            "Guard audit lifecycle order is invalid")
    probe = selected["ProbeResult"].get("probe", {})
    require(probe.get("abi", 0) >= 3 and all(probe.get(field) is True
            for field in ("landlock_ok", "nnp_ok", "seccomp_ok", "cgroup_writable")),
            "Guard audit lacks actual kernel/delegation prerequisites")
    policy = selected["PolicyApplied"]
    assessment = policy.get("assessment", {})
    require(policy.get("policy_compiled") is True and policy.get("execution_policy_compiled") is True
            and policy.get("error") is None and assessment.get("status") == "Ready"
            and assessment.get("degradations") == [] and assessment.get("blockers") == [],
            "Guard audit policy preparation failed or degraded")
    started, exited = selected["SandboxStarted"], selected["SandboxExited"]
    require(started.get("enforcement_installed") is True and type(started.get("pid")) is int
            and started["pid"] > 0, "Guard audit lacks successful confinement/exec handshake")
    require(exited.get("reaped") is True and exited.get("exit_code") == 0
            and exited.get("reason") == {"kind": "exited", "code": 0}
            and exited.get("pid") == started["pid"], "Guard audit lacks successful reaped exit")
    require(started.get("job_id") is not None and all(row.get("job_id") == started["job_id"]
            and row.get("generation") == started.get("generation")
            and row.get("profile_hash") == started.get("profile_hash") for row in records),
            "Guard audit job/policy identity changed")
    return records


def subprocess_sample(argv, runtime_pids=None, audit=None):
    # Wall time includes process creation, capture and wait, like the SDK loop.
    started = time.perf_counter_ns()
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, close_fds=True)
    if runtime_pids is not None:
        runtime_pids.add(process.pid)
    try:
        stdout, stderr = process.communicate(timeout=10)
    except BaseException:
        process.terminate()
        try:
            process.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
        raise
    elapsed = time.perf_counter_ns() - started
    require(process.returncode == 0 and stdout == b"",
            f"control failed: exit={process.returncode}, stdout={stdout[:512]!r}, stderr={stderr[:512]!r}")
    if audit is None:
        require(stderr == b"", f"no-op control produced stderr: {stderr[:512]!r}")
    else:
        records = guard_audit(stderr, process.pid)
        audit["validated_runs"] = audit.get("validated_runs", 0) + 1
        audit["captured_bytes"] = audit.get("captured_bytes", 0) + len(stderr)
        audit.setdefault("first_run_records", records)
    return elapsed


def command_json(argv):
    completed = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=True)
    return json.loads(completed.stdout)


def environment(runtime, sdk_version):
    cpuinfo = Path("/proc/cpuinfo").read_text()
    cpu = next((line.split(":", 1)[1].strip() for line in cpuinfo.splitlines()
                if line.startswith("model name") and ":" in line), "unknown")
    governor = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    virtualization = subprocess.run(["/usr/bin/systemd-detect-virt"], capture_output=True,
                                    text=True, timeout=5, check=False)
    return {"os_release": Path("/etc/os-release").read_text(), "kernel": platform.release(),
            "machine": platform.machine(), "cpu_model": cpu, "cpu_count": os.cpu_count(),
            "affinity_cpus": sorted(os.sched_getaffinity(0)),
            "cpu_governor": governor.read_text().strip() if governor.exists() else None,
            "virtualization": virtualization.stdout.strip(), "python": sys.version,
            "python_executable": sys.executable, "sdk_version": sdk_version,
            "sdk_distribution_version": importlib.metadata.version("hypershell"),
            "runtime": str(runtime), "runtime_sha256": hashlib.sha256(runtime.read_bytes()).hexdigest(),
            "clock": {"name": "perf_counter_ns", "implementation": time.get_clock_info("perf_counter").implementation,
                      "resolution_seconds": time.get_clock_info("perf_counter").resolution},
            "self_cgroup": Path("/proc/self/cgroup").read_text()}


@contextmanager
def trusted_configuration():
    """Keep default policy selection free from caller project/config overlays."""
    previous = Path.cwd()
    names = ("HOME", "XDG_CONFIG_HOME", "TMPDIR")
    saved = {key: os.environ.get(key) for key in names}
    with tempfile.TemporaryDirectory(prefix="hypershell-benchmark-") as directory:
        root = Path(directory)
        for part in ("home", "config", "temporary"):
            (root / part).mkdir(mode=0o700)
        os.environ.update(HOME=str(root / "home"), XDG_CONFIG_HOME=str(root / "config"), TMPDIR=str(root / "temporary"))
        os.chdir(root)
        try:
            yield root
        finally:
            os.chdir(previous)
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


def new_report(args):
    return {"schema": SCHEMA, "status": "running", "started_utc": datetime.now(timezone.utc).isoformat(),
            "config": {key: value for key, value in vars(args).items() if key != "output"},
            "method": {"payload": "pass", "profile": "python-code", "execution": "serial",
                       "latency_scope": "SDK call wall time including register, dispatch, wait, job/policy forget; not raw fork time",
                       "quantiles": "nearest-rank: sorted[ceil(p*n)-1]", "warmup_excluded": True,
                       "pool_diagnostics": "private Executor._client pool.ensure, outside latency intervals; may replenish idle spares",
                       "executor_total_jobs": 1 + args.warmup + args.iterations,
                       "control_total_jobs_each": 1 + args.warmup + args.control_iterations,
                       "subprocess_total_jobs": 1 + args.warmup + args.iterations,
                       "runtime_durations": "Result durations converted from seconds to rounded integer nanoseconds; wall samples use perf_counter_ns directly",
                       "guard_cli_audit": "default stderr JSONL generation/capture included in wall time; lifecycle, ready policy, probe/delegation, installed handshake and reaped exit validated after timing. Audit has no enforced_abi/resource_limits_enforced fields; compiled check and real SDK Results supply those separate claims.",
                       "memory_scope": "idle retained processes after completed jobs, not transient/peak job RSS",
                       "rss_caveat": "VmRSS sums count shared/COW pages repeatedly; PSS apportions shared pages. Driver retains numeric samples, not Result objects.",
                       "comparison_caveat": "subprocess and optional Podman do not provide equivalent isolation; Guard/Sandbox use /bin/true while Executor/subprocess use Python pass",
                       "order": ["executor", "subprocess", "guard_cli", "sandbox", "optional_podman"],
                       "performance_thresholds": None},
            "setup": {}, "series": {}, "rss": [], "cleanup": {"verified": False},
            "optional": {"podman": {"status": "not_requested"}}}


def measure_executor(args, report, Executor, runtime_pids, owned):
    series = empty_series("Long-lived Executor.run(code='pass'), fresh constrained clone per job")
    report["series"]["executor"] = series
    executor = Executor(workers=args.workers)
    try:
        started = time.perf_counter_ns()
        executor.__enter__()
        enter_ns = time.perf_counter_ns() - started
        service = identity(executor._client._process.pid)
        runtime_pids.add(service["pid"])
        owned[(service["pid"], service["start_ticks"])] = service
        ready = pool_metadata(executor)
        template = identity(ready["template_pid"])
        owned[(template["pid"], template["start_ticks"])] = template
        started = time.perf_counter_ns()
        first = executor.run(code="pass", timeout=10)
        first_ns = time.perf_counter_ns() - started
        cold_numbers = result_numbers(first)
        del first
        report["setup"]["executor_cold"] = {"enter_ns": enter_ns, "first_job_ns": first_ns,
                                                "first_runtime_durations": cold_numbers}
        report["setup"]["executor_handshake"] = executor._client.handshake
        for _ in range(args.warmup):
            result_numbers(executor.run(code="pass", timeout=10))
        report["rss"].append(retained_sample(executor, (service, template), 0, owned))
        for index in range(1, args.iterations + 1):
            verify_identity(service)
            verify_identity(template)
            started = time.perf_counter_ns()
            result = executor.run(code="pass", timeout=10)
            elapsed = time.perf_counter_ns() - started
            append_result(series, elapsed, result)
            del result
            if index == 1 or index % args.rss_interval == 0 or index == args.iterations:
                report["rss"].append(retained_sample(executor, (service, template), index, owned))
        finish_series(series)
        require(executor._client.request("job.list").get("jobs") == [], "Executor retained completed job records")
        report["setup"]["executor_pool_identity_stable"] = True
    finally:
        executor.close()


def measure_sandbox(args, report, Sandbox, runtime_pids, owned):
    series = empty_series("Long-lived Sandbox.run(['/bin/true']) with ABI 3 default profile")
    report["series"]["sandbox"] = series
    sandbox = Sandbox(profile="python-code")
    try:
        started = time.perf_counter_ns()
        sandbox.__enter__()
        enter_ns = time.perf_counter_ns() - started
        service = identity(sandbox._client._process.pid)
        owned[(service["pid"], service["start_ticks"])] = service
        runtime_pids.add(service["pid"])
        started = time.perf_counter_ns()
        first = sandbox.run(["/bin/true"], timeout=10)
        first_ns = time.perf_counter_ns() - started
        cold = result_numbers(first)
        del first
        report["setup"]["sandbox_cold"] = {"enter_ns": enter_ns, "first_job_ns": first_ns,
                                               "first_runtime_durations": cold}
        for _ in range(args.warmup):
            result_numbers(sandbox.run(["/bin/true"], timeout=10))
        for _ in range(args.control_iterations):
            verify_identity(service)
            started = time.perf_counter_ns()
            result = sandbox.run(["/bin/true"], timeout=10)
            elapsed = time.perf_counter_ns() - started
            append_result(series, elapsed, result)
            del result
        finish_series(series)
        verify_identity(service)
        require(sandbox._client.request("job.list").get("jobs") == [], "Sandbox retained job records")
    finally:
        sandbox.close()


def measure_control(args, report, name, argv, runtime_pids=None):
    series = empty_series("Process creation, capture and wait: " + " ".join(argv))
    report["series"][name] = series
    audit = report["setup"].setdefault("guard_cli_audit", {}) if name == "guard_cli" else None
    cold = subprocess_sample(argv, runtime_pids, audit)
    report["setup"][name + "_cold_ns"] = cold
    for _ in range(args.warmup):
        subprocess_sample(argv, runtime_pids, audit)
    count = args.iterations if name == "subprocess" else args.control_iterations
    for _ in range(count):
        series["samples_ns"].append(subprocess_sample(argv, runtime_pids, audit))
    finish_series(series)


def measure_podman(args, report):
    if args.podman_image is None:
        return
    optional = report["optional"]["podman"] = {"status": "running", "image": args.podman_image,
            "equivalent_isolation": False, "pull_allowed": False}
    executable = shutil.which("podman")
    require(executable is not None, "requested Podman comparison has no podman executable")
    existing = subprocess.run([executable, "image", "exists", args.podman_image],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    require(existing.returncode == 0, "requested Podman image is not already present; no pull attempted")
    optional["version"] = subprocess.run([executable, "--version"], capture_output=True, text=True,
                                         timeout=10, check=True).stdout.strip()
    optional["image_inspect"] = command_json([executable, "image", "inspect", args.podman_image])
    name = f"hypershell-benchmark-{os.getpid()}-{time.time_ns()}"
    exists = lambda: subprocess.run([executable, "container", "exists", name], stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=10).returncode
    require(exists() == 1, "cannot reserve absent benchmark container identity")
    optional["owned_container_name"] = name
    argv = [executable, "run", "--pull=never", "--rm", "--network=none", "--name", name,
            "--entrypoint=/usr/bin/python3", args.podman_image] + PYTHON_ARGV[1:]
    try:
        measure_control(args, report, "podman", argv)
    finally:
        remaining = exists()
        if remaining == 0:
            subprocess.run([executable, "rm", "--force", name], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=10, check=True)
        require(exists() == 1, "owned benchmark container remains or cannot be inspected")
        optional["cleanup_verified"] = True
    optional["status"] = "completed"


def verify_cleanup(root, runtime_pids, owned):
    remaining = [value for value in owned.values() if not gone(value)]
    groups = owned_cgroups(root, runtime_pids)
    return {"verified": not remaining and not groups, "owned_process_identities": list(owned.values()),
            "runtime_pids": sorted(runtime_pids),
            "remaining_processes": remaining, "remaining_cgroups": groups,
            "scope": "only observed owned PID/start_ticks identities and hypershell.<owned Runtime PID>.* leaves"}


def execute(args, report):
    require(sys.platform == "linux", "benchmark requires Linux")
    # Defer SDK import so unit tests and --help work without loading a Runtime.
    import hypershell
    from hypershell.client import runtime_path
    runtime = runtime_path()
    installed = importlib.metadata.distribution("hypershell")
    wheel_metadata = installed.read_text("WHEEL")
    require(wheel_metadata is not None, "benchmark requires an installed wheel with WHEEL metadata")
    require(Path(hypershell.__file__).resolve() == Path(installed.locate_file("hypershell/__init__.py")).resolve(),
            "SDK import does not match the installed distribution")
    report["environment"] = environment(runtime, hypershell.__version__)
    report["environment"]["sdk_package_path"] = str(Path(hypershell.__file__).resolve())
    report["environment"]["sdk_distribution_path"] = str(installed.locate_file(""))
    report["environment"]["sdk_wheel_metadata"] = wheel_metadata
    require(Path("/usr/bin/python3").is_file(), "required /usr/bin/python3 is missing")
    membership = Path("/proc/self/cgroup").read_text()
    root = delegated_root(membership, os.geteuid())
    report["setup"]["delegated_cgroup_root"] = str(root)
    runtime_pids, owned = set(), {}
    try:
        with trusted_configuration() as trusted:
            report["setup"]["configuration"] = {"cwd": str(trusted), "fresh_home_and_config": True,
                                                      "profile_overrides": False}
            check = command_json([str(runtime), "check", "--profile", "python-code", "--json"])
            enforcement = check.get("execution_enforcement") or {}
            require(check.get("execution_policy_compiled") is True and enforcement.get("observed_abi", 0) >= 3
                    and enforcement.get("enforced_abi") == 3 and enforcement.get("resource_limits_enforced") is True,
                    "default policy compilation did not confirm ABI 3 / actual cgroups")
            report["setup"]["profile_check"] = check
            report["setup"]["profile_check_scope"] = "compiled resources only; actual SDK Results separately validate enforcement and reaping"
            measure_executor(args, report, hypershell.Executor, runtime_pids, owned)
            measure_control(args, report, "subprocess", PYTHON_ARGV)
            measure_control(args, report, "guard_cli", [str(runtime), "run", "--profile", "python-code", "--", "/bin/true"], runtime_pids)
            measure_sandbox(args, report, hypershell.Sandbox, runtime_pids, owned)
            measure_podman(args, report)
    finally:
        report["cleanup"] = verify_cleanup(root, runtime_pids, owned)
        require(report["cleanup"]["verified"], f"benchmark cleanup failed: {report['cleanup']}")
    for name in SERIES:
        require(name in report["series"], "required comparison is missing")
        expected = args.iterations if name in ("executor", "subprocess") else args.control_iterations
        require(len(report["series"][name]["samples_ns"]) == expected, f"incomplete {name} series")
    report["status"] = "completed"


def main(argv=None):
    args = arguments(argv)
    # Reserve once and refuse existing paths before executing any benchmark.
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    report = new_report(args)
    code = 0
    try:
        try:
            execute(args, report)
        except BaseException as error:
            report["status"] = "failed"
            report["failure"] = {"type": type(error).__name__, "message": str(error)}
            if args.podman_image and report["optional"]["podman"]["status"] == "running":
                report["optional"]["podman"]["status"] = "failed"
            code = 130 if isinstance(error, KeyboardInterrupt) else 1
        report["finished_utc"] = datetime.now(timezone.utc).isoformat()
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            fd = None
            json.dump(report, output, indent=2, ensure_ascii=False, allow_nan=False)
            output.write("\n")
        print(json.dumps({"status": report["status"], "output": str(args.output)}, ensure_ascii=False))
        return code
    finally:
        if fd is not None:
            os.close(fd)


if __name__ == "__main__":
    raise SystemExit(main())
