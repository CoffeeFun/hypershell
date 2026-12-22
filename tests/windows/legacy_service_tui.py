#!/usr/bin/env python3
"""Exercise the installed Legacy launcher and release TUI without submitting a prompt."""

import argparse
import os
from pathlib import Path
import queue
import tempfile
import threading
import time

import psutil
import pyte
from winpty import Backend, PtyProcess


LAUNCHER = Path(__file__).resolve().parents[2] / "examples/codeagent/start-codeagent.ps1"


def check_route(launcher):
    children = psutil.Process(launcher).children()
    cli, = [p for p in children if p.name().lower() == "hypershell.exe"]
    tui, = [p for p in children if p.name().lower() == "codeagent-tui.exe"]
    service = psutil.win_service_get("HyperShellLegacy").pid()
    cores = {p.pid: p for p in psutil.Process(service).children()
             if p.name().lower() == "codeagent.exe"}
    # Match the TUI's actual connection, not just any Core on the same machine.
    sockets = psutil.net_connections(kind="tcp4")
    peers = {c.raddr for c in sockets if c.pid == tui.pid and c.status == "ESTABLISHED"}
    listeners = [c for c in sockets if c.pid in cores and c.status == "LISTEN"
                 and c.laddr.ip == "127.0.0.1" and c.laddr in peers]
    if len(listeners) != 1:
        raise RuntimeError("no unique TUI connection to a Legacy-owned Core")
    endpoint = listeners[0]
    print(f"Connected: CLI {cli.pid}, TUI {tui.pid} -> 127.0.0.1:{endpoint.laddr.port}, "
          f"Core {endpoint.pid} under HyperShellLegacy {service}", flush=True)
    return (cli, tui, cores[endpoint.pid]), endpoint.laddr


def exercise(pty):
    pending = queue.Queue()
    screen = pyte.Screen(120, 36)
    stream = pyte.Stream(screen)

    def read():
        try:
            while True:
                pending.put(pty.read(8192))
        except (EOFError, OSError):
            pass

    threading.Thread(target=read, daemon=True).start()

    def until(condition, timeout, stage):
        deadline = time.monotonic() + timeout
        while not condition():
            if time.monotonic() > deadline or not pty.isalive():
                raise RuntimeError(f"{stage} failed, launcher exit={pty.exitstatus}")
            try:
                text = pending.get(timeout=0.1)
            except queue.Empty:
                continue
            # Do not log raw terminal output or the launcher environment.
            stream.feed(text)
            if "\x1b[6n" in text and pty.isalive():
                pty.write(f"\x1b[{screen.cursor.y + 1};{screen.cursor.x + 1}R")

    def visible(text):
        return any(text in line for line in screen.display)

    until(lambda: visible("Connected"), 90, "interactive startup")
    pty.write("hsEditZ")
    until(lambda: visible("hsEditZ"), 5, "typing")
    pty.write("\x7f")
    until(lambda: visible("hsEdit") and not visible("hsEditZ"), 5, "backspace")
    children, address = check_route(pty.pid)
    pty.write("\x7f" * 6)
    until(lambda: not visible("hsE"), 5, "clearing input")
    # The release TUI asks for a second Ctrl+D within its confirmation window.
    pty.write("\x04")
    until(lambda: visible("again to quit"), 4, "exit confirmation")
    pty.write("\x04")
    until(lambda: not pty.isalive(), 105, "shutdown")
    # ConPTY may signal EOF before the process exit status is available.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        survivors = [proc.pid for proc in children if proc.is_running()]
        if not survivors and pty.exitstatus is not None:
            break
        time.sleep(0.1)
    if pty.exitstatus != 0 or survivors:
        raise RuntimeError(f"launcher exit={pty.exitstatus}, surviving PIDs={survivors}")
    if any(c.laddr == address and c.status == "LISTEN" for c in psutil.net_connections("tcp4")):
        raise RuntimeError("Core listener survived exit")
    print("PASS input, backspace, double Ctrl+D, exit 0, CLI/TUI/Core and listener reaped")


def main():
    parser = argparse.ArgumentParser()
    for name in ("workspace", "release-root", "core", "runtime"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    argv = ["powershell.exe", "-NoProfile", "-File", str(LAUNCHER)]
    for key, path in (("-Workspace", args.workspace), ("-ReleaseRoot", args.release_root),
                      ("-CorePath", args.core), ("-RuntimePath", args.runtime)):
        argv.extend([key, str(path.resolve(strict=True))])
    with tempfile.TemporaryDirectory() as home:
        env = {k: v for k, v in os.environ.items() if not k.startswith("CODEAGENT_")}
        env.update(HOME=home, USERPROFILE=home, LOCALAPPDATA=home, APPDATA=home,
                   TERM="xterm-256color")
        pty = PtyProcess.spawn(argv, dimensions=(36, 120), backend=Backend.ConPTY, env=env)
        try:
            exercise(pty)
        finally:
            if pty.isalive():
                pty.close(force=True)


if __name__ == "__main__":
    main()
