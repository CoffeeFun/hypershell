#!/usr/bin/env python3
"""Installed Windows Legacy smoke tests. Never print the ready line or token."""

from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import tempfile
import threading
from urllib.parse import urlencode

READY_TIMEOUT = 610


def service_running() -> bool:
    if os.name != "nt":
        return False
    probe = subprocess.run(["sc.exe", "query", "HyperShellLegacy"], capture_output=True)
    return probe.returncode == 0 and b"RUNNING" in probe.stdout


def read_handshake(proc: subprocess.Popen, timeout: float) -> tuple[int, str, int]:
    # readline on a silent pipe can block past a deadline checked in the caller.
    result = queue.Queue(maxsize=1)

    def collect():
        result.put((proc.stderr.readline(128), proc.stdout.readline(4098)))

    threading.Thread(target=collect, daemon=True).start()
    try:
        notice, line = result.get(timeout=timeout)
    except queue.Empty:
        raise TimeoutError("Legacy service ready notification timed out") from None
    match = re.fullmatch(rb"hypershell: ready-pid=([1-9][0-9]*)\r?\n", notice)
    if not match or len(line) > 4097 or not line.endswith(b"\n"):
        raise RuntimeError("missing broker PID or invalid ready line")
    try:
        ready = json.loads(line)
        pid = int(match[1])
        address = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})", ready["base_url"])
        token = ready["auth"]["token"]
        if (ready["type"] != "codeagent.server.ready" or ready["pid"] != pid
                or ready["auth"]["scheme"] != "bearer" or not re.fullmatch(r"[!-~]+", token)
                or not address or int(address[1]) > 65535):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise RuntimeError("invalid service handshake") from None
    return int(address[1]), token, pid


def request(port: int, method: str, path: str, token: str | None = None) -> int:
    # Only the approved local endpoint, without proxies or redirect following.
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"Authorization": "Bearer " + token} if token else {}
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        if (path.partition("?")[0] == "/api/v2/event"
                and response.getheader("Content-Type", "").split(";")[0] != "text/event-stream"):
            raise RuntimeError(f"missing SSE stream (HTTP {response.status})")
        return response.status
    finally:
        conn.close()


def pid_alive(pid: int) -> bool:
    probe = subprocess.run(
        ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
        capture_output=True, check=True,
    )
    return any(row.split(b'","')[1:2] == [str(pid).encode()] for row in probe.stdout.splitlines())


def main(network: bool = False) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--workspace-parent", required=True)
    parser.add_argument("--core", required=True)
    parser.add_argument("--require-service", action="store_true")
    args = parser.parse_args()
    if not service_running():
        reason = "HyperShellLegacy is not installed or not running"
        if args.require_service:
            parser.error(reason)
        print("SKIP", reason)
        return 0

    workspace = Path(tempfile.mkdtemp(prefix="legacy-service-", dir=args.workspace_parent))
    try:
        command = [
            str(Path(args.runtime).resolve(strict=True)), "run", "--profile", "windows-legacy-core",
            "--workspace", str(workspace.resolve()), "--ready-stdout-line", "--",
            str(Path(args.core).resolve(strict=True)), "serve", "--host", "127.0.0.1", "--port", "0",
        ]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                port, token, pid = read_handshake(proc, READY_TIMEOUT)
                if proc.poll() is not None or not pid_alive(pid):
                    raise RuntimeError("Core or CLI exited before serving")
                if network:
                    for route, auth, expected in (
                        ("/api/v1/status", None, 401),
                        ("/api/v1/status", token, 200),
                        ("/api/v2/event?" + urlencode({"workspace": str(workspace.resolve())}), token, 200),
                    ):
                        if request(port, "GET", route, auth) != expected:
                            raise RuntimeError(f"unexpected response for {route}")
                if request(port, "POST", "/api/v1/server/shutdown", token) != 202:
                    raise RuntimeError("Core did not accept shutdown")
                if proc.wait(timeout=75) != 0:
                    raise RuntimeError("Legacy returned a failed job or cleanup status")
                if proc.stdout.read() or token.encode() in proc.stderr.read():
                    raise RuntimeError("unexpected final output or credential disclosure")
                if pid_alive(pid):
                    raise RuntimeError("Core PID remained after Legacy reap")
                if network:
                    try:
                        request(port, "GET", "/api/v1/status")
                    except ConnectionRefusedError:
                        pass
                    else:
                        raise RuntimeError("endpoint still reachable after Legacy reap")
            finally:
                if proc.poll() is None:
                    proc.stdin.close()
                    try:
                        proc.wait(timeout=25)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=10)
    finally:
        # Never recursively delete an unresolved Legacy workspace.
        try:
            workspace.rmdir()
        except OSError:
            print("Retained nonempty or busy test workspace:", workspace)
    print("PASS", "HTTP authentication, SSE and reap" if network else "ready notification and reap")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
