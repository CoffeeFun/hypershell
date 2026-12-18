"""Transport failures are exercised with independent framed child processes."""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import resource
import selectors
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from hypershell._runtime import RuntimeValidationError, verified_runtime
from hypershell.client import (
    Client, EXPECTED_RUNTIME_VERSION, MAX_FRAME_BYTES, MAX_REQUEST_ID, STDERR_TAIL_BYTES, runtime_path,
)
from hypershell.errors import CleanupError, HypershellError, ProtocolError, RuntimeUnavailable


_FAKE_PREFIX = r'''
import json, os, signal, struct, sys, time
assert sys.flags.isolated and sys.flags.no_site
signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
def exact(length):
    result = b""
    while len(result) < length:
        part = os.read(0, length - len(result))
        if not part:
            sys.exit(0)
        result += part
    return result
def receive():
    return json.loads(exact(struct.unpack(">I", exact(4))[0]))
def send(value):
    body = json.dumps(value, separators=(",", ":")).encode()
    frame = struct.pack(">I", len(body)) + body
    while frame:
        frame = frame[os.write(1, frame):]
hello = receive()
hello_response = {"id": hello["id"], "type": "hello_ok", "proto": 3,
    "version": __EXPECTED_VERSION__, "probe": {}, "features": ["exec",
    "policy.register", "policy.forget", "job.run", "job.wait", "job.kill",
    "job.list", "job.inspect", "job.forget"]}
'''


class ClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="hypershell-client-test-")
        self.addCleanup(self.temp.cleanup)
        self.serial = 0
        self.fake_paths: set[Path] = set()

        @contextmanager
        def fake_transport_runtime(path, version, **options):
            # This test-only seam allows a known script fixture to stand in for
            # ELF/version validation. Production has no bypass or PATH fallback.
            if path not in self.fake_paths:
                with verified_runtime(path, version, **options) as fd:
                    yield fd
            else:
                if not os.access(path, os.X_OK):
                    raise RuntimeValidationError("fake transport is not executable")
                with path.open("rb") as source:
                    yield source.fileno()

        self.validator = patch("hypershell.client.verified_runtime", fake_transport_runtime)
        self.validator.start()
        self.addCleanup(self.validator.stop)

    def runtime(self, code: str, *, hello: str = "send(hello_response)") -> Path:
        self.serial += 1
        path = Path(self.temp.name) / f"runtime-{self.serial}"
        path.write_text(f"#!{sys.executable} -IS\n"
                        + _FAKE_PREFIX.replace("__EXPECTED_VERSION__", repr(EXPECTED_RUNTIME_VERSION))
                        + hello + "\n" + code)
        path.chmod(0o700)
        self.fake_paths.add(path)
        return path

    def client(self, code: str, **kwargs: object) -> Client:
        # CPython bootstrap under emulation is separate from the transport deadline.
        client = Client(self.runtime(code), request_timeout=3,
                        shutdown_timeout=0.1, **kwargs)
        client._request_timeout = 0.5
        self.addCleanup(client._close_preserving_error)
        return client

    def assert_dead(self, client: Client) -> None:
        self.assertTrue(client.closed)
        self.assertIsNotNone(client._process.poll())
        with self.assertRaises(HypershellError) as error:
            client.request("job.list")
        self.assertEqual(error.exception.code, "client_closed")

    def test_explicit_runtime_rejects_relative_missing_or_non_executable_paths(self) -> None:
        executable = self.runtime("receive()")
        for path in (Path("hypershell"), Path(self.temp.name) / "missing"):
            with self.subTest(path=path), self.assertRaises(RuntimeUnavailable):
                Client(path)
        executable.chmod(0o600)
        with self.assertRaises(RuntimeUnavailable):
            Client(executable)

    def test_post_spawn_validation_failure_reaps_service_and_closes_pipes(self) -> None:
        runtime = self.runtime("receive()")
        for cleanup_error in (False, True):
            with self.subTest(cleanup_error=cleanup_error):
                processes = []
                actual_popen = subprocess.Popen

                @contextmanager
                def invalidated_after_spawn(path, version, **options):
                    with path.open("rb") as source:
                        yield source.fileno()
                    raise RuntimeValidationError("runtime changed after spawn")

                def spawn(*args, **kwargs):
                    process = actual_popen(*args, **kwargs)
                    processes.append(process)
                    self.addCleanup(lambda: process.poll() is not None or process.kill())
                    if cleanup_error:
                        actual_wait = process.wait

                        def fail_wait(*args, **kwargs):
                            actual_wait(*args, **kwargs)
                            raise OSError("simulated reap confirmation failure")

                        process.wait = fail_wait
                    return process

                expected = CleanupError if cleanup_error else RuntimeUnavailable
                with patch("hypershell.client.verified_runtime", invalidated_after_spawn), \
                        patch("hypershell.client.subprocess.Popen", side_effect=spawn):
                    with self.assertRaises(expected) as failure:
                        Client(runtime, shutdown_timeout=1)
                self.assertEqual(len(processes), 1)
                process = processes[0]
                self.assertIsNotNone(process.returncode)
                self.assertTrue(all(stream.closed for stream in
                                    (process.stdin, process.stdout, process.stderr)))
                if cleanup_error:
                    self.assertEqual(failure.exception.code, "cleanup_failed")
                    self.assertIsInstance(failure.exception.__cause__, RuntimeValidationError)
                else:
                    self.assertEqual(failure.exception.code, "runtime_missing")

    def test_native_client_uses_handshake_instead_of_version_process(self) -> None:
        configured = os.environ.get("HYPERSHELL_TEST_RUNTIME")
        if configured is None and not runtime_path().is_file():
            self.skipTest("requires an installed runtime or HYPERSHELL_TEST_RUNTIME")
        with patch("hypershell._runtime._version", side_effect=AssertionError("extra exec")):
            with Client(binary=Path(configured).resolve() if configured else None) as client:
                self.assertEqual(client.handshake["version"], EXPECTED_RUNTIME_VERSION)
            self.assert_dead(client)

    def test_stderr_eof_is_not_exit_and_shutdown_shares_one_deadline(self) -> None:
        client = self.client("os.close(2); time.sleep(60)")
        client._stderr_thread.join(2)
        self.assertFalse(client._stderr_thread.is_alive())
        actual_wait = client._process.wait
        with patch("hypershell.client.time.monotonic", side_effect=[10, 10.06]), \
                patch.object(client._process, "wait", wraps=actual_wait) as wait:
            client.close()
        # EOF did not permit early success: timeout still triggered SIGTERM/reap.
        self.assertLessEqual(wait.call_args_list[0].kwargs["timeout"], 0.041)
        self.assertEqual(client._process.returncode, 143)
        self.assert_dead(client)

    def test_sequential_ids_concurrent_requests_and_fragmented_frames(self) -> None:
        client = self.client('''
for expected in range(2, 10):
    request = receive()
    assert request["id"] == expected
    body = json.dumps({"id": expected, "type": "job.list", "jobs": []}).encode()
    for byte in struct.pack(">I", len(body)) + body:
        os.write(1, bytes([byte]))
receive()
''')
        responses: list[dict] = []
        threads = [threading.Thread(target=lambda: responses.append(
            client.request("job.list"))) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(2)
            self.assertFalse(thread.is_alive())
        self.assertEqual(sorted(response["id"] for response in responses), list(range(2, 10)))
        client.close()
        client.close()
        self.assert_dead(client)

    def test_remote_semantic_error_preserved_and_connection_usable(self) -> None:
        client = self.client('''
request = receive()
send({"id": request["id"], "type": "error", "code": "unknown_job",
      "message": "unknown job", "exit_code": 126})
request = receive()
send({"id": request["id"], "type": "job.list", "jobs": []})
receive()
''')
        with self.assertRaises(HypershellError) as error:
            client.request("job.inspect", job_id="missing")
        self.assertEqual(error.exception.code, "unknown_job")
        self.assertEqual(error.exception.exit_code, 126)
        self.assertEqual(error.exception.details["type"], "error")
        self.assertFalse(client.closed)
        self.assertEqual(client.request("job.list")["jobs"], [])

    def test_handshake_requires_matching_version_proto_and_features(self) -> None:
        changes = (
            'hello_response["proto"] = True',
            'hello_response["proto"] = 1',
            f'hello_response["version"] = {EXPECTED_RUNTIME_VERSION!r} + "-mismatch"',
            'hello_response["features"] = ["exec"]',
            'hello_response["features"] = [1]',
            'hello_response["probe"] = None',
            'hello_response["id"] = True',
            'hello_response["type"] = "job.list"',
        )
        for change in changes:
            with self.subTest(change=change):
                runtime = self.runtime("receive()", hello=change + "\nsend(hello_response)")
                with self.assertRaises(ProtocolError) as error:
                    Client(runtime, request_timeout=3, shutdown_timeout=0.1)
                self.assertNotIn("timed out", str(error.exception))

    def test_bad_frames_and_correlations_close_and_reap(self) -> None:
        bodies = [
            b"", b"\xff", b"{", b"[]", b"null",
            b'{"id":2,"type":true}',
            b'{"id":true,"type":"job.list"}',
            b'{"id":3,"type":"job.list"}',
            b'{"id":2,"id":2,"type":"job.list"}',
            b'{"id":2,"type":"job.list","jobs":NaN}',
            b'{"id":2,"type":"job.info"}',
            b'{"id":2,"type":"error","code":"x","message":"x","exit_code":true}',
            b'{"id":2,"type":"error","code":"x","message":"x","exit_code":0}',
            b'{"id":2,"type":"error","code":"x","exit_code":126}',
        ]
        frames = [struct.pack(">I", len(body)) + body for body in bodies]
        frames.extend([struct.pack(">I", MAX_FRAME_BYTES + 1),
                       b"\x00\x00", struct.pack(">I", 20) + b"{}"])
        for frame in frames:
            with self.subTest(frame=frame[:100]):
                client = self.client(f"receive()\nos.write(1, {frame!r})\nsys.exit(0)")
                with self.assertRaises(ProtocolError):
                    client.request("job.list")
                self.assert_dead(client)

    def test_invalid_local_request_is_not_sent_or_counted(self) -> None:
        client = self.client('''
request = receive()
assert request["id"] == 2 and request["type"] == "job.list"
send({"id": request["id"], "type": "job.list", "jobs": []})
receive()
''')
        for fields in ({"id": 3}, {"type": "hello"}, {"bad": object()},
                       {"bad": float("nan")}, {"bad": "\ud800"},
                       {"bad": "x" * MAX_FRAME_BYTES}):
            with self.subTest(fields=list(fields)), self.assertRaises(ValueError):
                client.request("job.list", **fields)
        self.assertEqual(client.request("job.list")["id"], 2)

    def test_id_exhaustion_closes_instead_of_reusing(self) -> None:
        client = self.client("receive()")
        client._next_id = MAX_REQUEST_ID + 1
        with self.assertRaisesRegex(ProtocolError, "exhausted"):
            client.request("job.list")
        self.assert_dead(client)

    def test_bounded_stderr_drain_does_not_block_protocol(self) -> None:
        client = self.client('''
receive()
data = b"a" * 400000 + b"end-of-diagnostic"
while data:
    data = data[os.write(2, data):]
send({"id": 2, "type": "job.list", "jobs": []})
receive()
''')
        self.assertEqual(client.request("job.list")["jobs"], [])
        deadline = time.monotonic() + 1
        while not client.stderr_tail.endswith(b"end-of-diagnostic") and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(client.stderr_tail), STDERR_TAIL_BYTES)
        self.assertTrue(client.stderr_tail.endswith(b"end-of-diagnostic"))

    def test_high_descriptors_support_handshake_requests_and_stderr(self) -> None:
        if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < 1100:
            self.skipTest("requires at least 1100 file descriptors")
        descriptors = []
        try:
            while not descriptors or descriptors[-1] < 1050:
                descriptors.append(os.open(os.devnull, os.O_RDONLY))
            runtime = self.runtime('''
request = receive()
assert len(request["blob"]) == 100000
send({"id": request["id"], "type": "job.list", "jobs": []})
receive()
''', hello='''
data = b"a" * 400000 + b"high-fd-diagnostic"
while data:
    data = data[os.write(2, data):]
send(hello_response)
''')
            with Client(runtime, request_timeout=3, shutdown_timeout=1) as client:
                self.assertGreater(client._input_fd, 1024)
                self.assertGreater(client._output_fd, 1024)
                self.assertGreater(client._process.stderr.fileno(), 1024)
                self.assertEqual(client.request("job.list", blob="x" * 100000)["jobs"], [])
            self.assertEqual(len(client.stderr_tail), STDERR_TAIL_BYTES)
            self.assertTrue(client.stderr_tail.endswith(b"high-fd-diagnostic"))
            self.assert_dead(client)
        finally:
            for fd in descriptors:
                os.close(fd)

    def test_stalled_read_and_write_have_total_deadlines(self) -> None:
        for code, fields in (("receive()\ntime.sleep(60)", {}),
                             ("time.sleep(60)", {"blob": "x" * 1_000_000})):
            with self.subTest(code=code):
                client = self.client(code)
                started = time.monotonic()
                with self.assertRaisesRegex(ProtocolError, "timed out"):
                    client.request("job.run", **fields)
                self.assertLess(time.monotonic() - started, 2)
                self.assert_dead(client)

    def test_close_from_other_thread_cancels_request_without_lock_deadlock(self) -> None:
        client = self.client("receive()\nreceive()")
        entered = threading.Event()
        errors: list[BaseException] = []

        def request() -> None:
            entered.set()
            try:
                client.request("job.wait", job_id="1", timeout_ms=1000)
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=request)
        thread.start()
        self.assertTrue(entered.wait(1))
        time.sleep(0.02)
        client.close()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], HypershellError)
        self.assert_dead(client)

    def test_keyboard_interrupt_closes_before_propagating(self) -> None:
        client = self.client("receive()\nreceive()")
        with patch.object(client, "_read_response", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            client.request("job.run", generation=1, argv=["/bin/true"])
        self.assert_dead(client)

    def test_close_between_poll_and_write_never_touches_reusable_descriptor(self) -> None:
        client = self.client("receive()")
        polled = threading.Event()
        release = threading.Event()
        errors: list[BaseException] = []

        def ready(*args: object, **kwargs: object) -> None:
            polled.set()
            self.assertTrue(release.wait(2))

        def request() -> None:
            try:
                client.request("job.list")
            except BaseException as exc:
                errors.append(exc)

        with patch.object(client, "_ready", side_effect=ready), \
                patch("hypershell.client.os.write") as write:
            thread = threading.Thread(target=request)
            thread.start()
            self.assertTrue(polled.wait(1))
            client.close()
            release.set()
            thread.join(2)
            self.assertFalse(thread.is_alive())
            write.assert_not_called()
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], HypershellError)
        self.assert_dead(client)

    def test_interrupt_during_shutdown_still_reaps_before_propagating(self) -> None:
        client = self.client("time.sleep(60)")
        original_wait = client._process.wait
        interrupted = False

        def wait(*args: object, **kwargs: object) -> int:
            nonlocal interrupted
            if not interrupted:
                interrupted = True
                raise KeyboardInterrupt
            return original_wait(*args, **kwargs)

        with patch.object(client._process, "wait", side_effect=wait), \
                self.assertRaises(KeyboardInterrupt):
            client.close()
        self.assert_dead(client)
        client.close()

    def test_delayed_stderr_drain_never_reads_descriptor_after_close(self) -> None:
        client = self.client("receive()")
        assert client._process.stderr is not None
        stderr_fd = client._process.stderr.fileno()
        polled = threading.Event()
        release = threading.Event()
        original_select = selectors.DefaultSelector.select
        original_read = os.read
        invalid_reads: list[int] = []

        def delayed_select(selector, timeout=None):
            if stderr_fd in selector.get_map():
                polled.set()
                release.wait(2)
                return [(selector.get_key(stderr_fd), selectors.EVENT_READ)]
            return original_select(selector, timeout)

        def read(fd: int, length: int) -> bytes:
            if fd == stderr_fd and client._stderr_stop.is_set():
                invalid_reads.append(fd)
            return original_read(fd, length)

        with patch.object(selectors.DefaultSelector, "select", delayed_select), \
                patch("hypershell.client.os.read", side_effect=read):
            self.assertTrue(polled.wait(1))
            client.close()
            release.set()
            client._stderr_thread.join(1)
            self.assertFalse(client._stderr_thread.is_alive())
            self.assertEqual(invalid_reads, [])

    def test_stderr_poll_failure_is_reported_and_service_is_reaped(self) -> None:
        client = self.client("receive()")
        stderr_fd = client._process.stderr.fileno()
        original_select = selectors.DefaultSelector.select

        def failed_select(selector, timeout=None):
            if stderr_fd in selector.get_map():
                raise OSError("simulated stderr poll failure")
            return original_select(selector, timeout)

        with patch.object(selectors.DefaultSelector, "select", failed_select):
            client._stderr_thread.join(1)
            self.assertFalse(client._stderr_thread.is_alive())
        with self.assertRaisesRegex(ProtocolError, "stderr drain failed"):
            client.request("job.list")
        self.assert_dead(client)
        with self.assertRaisesRegex(CleanupError, "stderr drain failed"):
            client.close()

    def test_interrupt_during_stderr_join_still_finishes_close(self) -> None:
        client = self.client("receive()")
        with patch.object(client._stderr_thread, "join", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            client.close()
        self.assert_dead(client)
        self.assertTrue(client._close_done.is_set())
        for stream in (client._process.stdin, client._process.stdout, client._process.stderr):
            assert stream is not None
            self.assertTrue(stream.closed)
        client.close()
        client._stderr_thread.join(1)
        self.assertFalse(client._stderr_thread.is_alive())

    def test_sigkill_shutdown_reports_cleanup_uncertainty_and_is_reaped(self) -> None:
        client = self.client('''
signal.signal(signal.SIGTERM, signal.SIG_IGN)
request = receive()
send({"id": request["id"], "type": "job.list", "jobs": []})
time.sleep(60)
''')
        # A response confirms SIG_IGN is installed before closing stdin.
        client.request("job.list")
        with self.assertRaisesRegex(CleanupError, "SIGKILL") as error:
            client.close()
        self.assertEqual(error.exception.code, "cleanup_failed")
        self.assertEqual(client._process.returncode, -9)
        self.assert_dead(client)
        with self.assertRaises(CleanupError):
            client.close()


if __name__ == "__main__":
    unittest.main()
