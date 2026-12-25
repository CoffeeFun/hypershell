"""Native Windows terminal acceptance. Requires pywinpty on a logged-in Windows VM."""
import argparse
import ctypes
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time

from winpty import Backend, PtyProcess


VT = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|$)")


def run_terminal(argv, action, expected=0):
    process = PtyProcess.spawn(
        argv, dimensions=(25, 95), backend=Backend.ConPTY
    )
    chunks = []

    def read():
        while True:
            try:
                data = process.read(4096)
                if not data:
                    return
                chunks.append(data)
                # Respond to the terminal's cursor-position query.
                if "\x1b[6n" in data:
                    process.write("\x1b[1;1R")
            except (EOFError, OSError):
                return

    reader = threading.Thread(target=read, daemon=True)
    reader.start()

    def transcript():
        return VT.sub("", "".join(chunks))

    def wait_for(marker, timeout=30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if marker in transcript():
                return
            if not process.isalive():
                reader.join(1)
                if marker in transcript():
                    return
                break
            time.sleep(0.05)
        raise AssertionError(f"missing {marker!r}: {transcript()[-2000:]!r}")

    try:
        action(process, wait_for)
        deadline = time.monotonic() + 15
        while process.isalive() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not process.isalive(), "terminal job did not exit"
        assert process.exitstatus == expected, (
            process.exitstatus, expected, transcript()[-2000:]
        )
        reader.join(2)
        return transcript()
    finally:
        if process.isalive():
            process.terminate(force=True)


def keyboard_and_resize(process, wait_for):
    wait_for("INITIAL_SIZE 95x25")
    wait_for("READY_TTY True True True")
    process.write("a")
    wait_for("KEY 'a'")
    process.setwinsize(34, 110)
    time.sleep(0.5)
    process.write("s")
    wait_for("columns=110, lines=34")
    process.write("q")
    wait_for("EXIT_MARKER")


def codeagent_ui(process, wait_for):
    wait_for("Type a message", 45)
    process.write("/help\r")
    wait_for("Navigation")
    process.setwinsize(32, 110)
    time.sleep(0.5)
    process.write("\x1b")
    time.sleep(0.5)
    process.write("/quit\r")


def legacy_repeat(runtime, profile, workspace):
    """Keep the exact ACL target budget while reusing worker-owned state."""
    home = workspace / ".hypershell-home"
    (home / "tmp").mkdir(parents=True)
    powershell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    prefix = [
        str(runtime.resolve()), "run", "--profile", profile,
        "--workspace", str(workspace), "--", powershell, "-NoProfile", "-Command",
    ]

    create = r"""
    [Console]::WriteLine("INITIAL_SIZE $([Console]::WindowWidth)x$([Console]::WindowHeight)")
    1..80 | ForEach-Object {
        [IO.File]::WriteAllText((".hypershell-home\file-{0}.txt" -f $_), "first")
    }
    [Console]::WriteLine("CREATED_STATE")
    if ([Console]::ReadKey($true).KeyChar -ne 'q') { exit 1 }
    """
    run_terminal(
        prefix + [create],
        lambda process, wait: (
            wait("INITIAL_SIZE 95x25"), wait("CREATED_STATE"), process.write("q")
        ),
    )
    assert len(list(home.glob("file-*.txt"))) == 80

    reuse = r"""
    $path = ".hypershell-home\file-80.txt"
    if ([IO.File]::ReadAllText($path) -ne "first") { exit 2 }
    [IO.File]::WriteAllText($path, "second")
    [Console]::WriteLine("REUSED_STATE")
    if ([Console]::ReadKey($true).KeyChar -ne 'q') { exit 1 }
    """
    run_terminal(
        prefix + [reuse],
        lambda process, wait: (wait("REUSED_STATE"), process.write("q")),
    )
    assert (home / "file-80.txt").read_text() == "second"
    print("PASS Legacy repeated terminal jobs with over 64 worker-owned objects")

    # Send more input than the relay queue can hold before the foreground
    # application starts reading. The terminal must apply backpressure.
    count = 160_000
    burst = f"""
    [Console]::WriteLine("PASTE_READY")
    Start-Sleep -Seconds 2
    for ($i = 0; $i -lt {count}; $i++) {{
        if ([Console]::ReadKey($true).KeyChar -ne 'x') {{ exit 3 }}
    }}
    [Console]::WriteLine("PASTE_COMPLETE")
    """

    def paste(process, wait):
        wait("PASTE_READY")

        def send():
            remaining = count
            while remaining:
                written = process.write("x" * min(4096, remaining))
                if written <= 0:
                    return
                remaining -= written

        writer = threading.Thread(target=send, daemon=True)
        writer.start()
        wait("PASTE_COMPLETE", 60)
        writer.join(2)
        assert not writer.is_alive(), "terminal paste did not finish"

    run_terminal(prefix + [burst], paste)
    print("PASS Legacy terminal input burst")

    # Exercise more than one ACL journal batch with caller-owned files.
    for index in range(64):
        (workspace / f"caller-{index}.txt").write_text("caller", encoding="utf-8")
    run_terminal(
        prefix + [r"""
    [IO.File]::WriteAllText("caller-0.txt", "worker")
    [IO.File]::WriteAllText("caller-63.txt", "worker")
    [Console]::WriteLine("ACL_BATCHES_OK")
    """],
        lambda _process, wait: wait("ACL_BATCHES_OK"),
    )
    for index in (0, 63):
        assert (workspace / f"caller-{index}.txt").read_text() == "worker"
    print("PASS Legacy caller-owned ACL changes across batches")

    # The workspace root itself counts toward the 16,384-object scan limit.
    overflow = workspace / "overflow"
    overflow.mkdir()
    for index in range(16_384):
        (overflow / f"{index}.txt").touch()
    marker = workspace / "acl-overflow-executed"
    output = run_terminal(
        prefix + ['[IO.File]::WriteAllText("acl-overflow-executed", "unexpected")'],
        lambda *_: None,
        expected=125,
    )
    assert "workspace exceeds bounded inspection" in output, output[-2000:]
    assert not marker.exists(), "workspace over the inspection limit executed"
    print("PASS Legacy workspace inspection limit")



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--workspace-parent", type=Path)
    parser.add_argument("--codeagent", type=Path)
    parser.add_argument("--settings", type=Path)
    parser.add_argument("--legacy", action="store_true", help="run the Legacy repeated-workspace regression")
    args = parser.parse_args()
    if args.legacy and args.workspace_parent is None:
        parser.error("--legacy requires an authorized --workspace-parent")
    with tempfile.TemporaryDirectory(dir=args.workspace_parent) as temporary:
        root = Path(temporary).resolve()
        workspace = root / "workspace"
        workspace.mkdir()
        if args.legacy:
            legacy_repeat(args.runtime, args.profile, workspace)
            return
        outside = root / "outside.txt"
        outside.write_text("host marker", encoding="utf-8")
        probe = workspace / "terminal_probe.py"
        probe.write_text(
            """import os, sys, msvcrt, pathlib
columns, rows = os.get_terminal_size()
print(f"INITIAL_SIZE {columns}x{rows}", flush=True)
outside = pathlib.Path(sys.argv[1])
for action in (outside.read_text, lambda: outside.write_text("changed")):
    try:
        action()
    except OSError:
        pass
    else:
        raise AssertionError("unexpected access outside workspace")
pathlib.Path("inside.txt").write_text("workspace marker")
print("READY_TTY", sys.stdin.isatty(), sys.stdout.isatty(), sys.stderr.isatty(), flush=True)
while True:
    key = msvcrt.getwch()
    if key == "q":
        break
    if key == "s":
        print("WINDOW_SIZE", os.get_terminal_size(), flush=True)
    else:
        print("KEY", repr(key), flush=True)
print("EXIT_MARKER", flush=True)
""",
            encoding="utf-8",
        )
        prefix = [
            str(args.runtime.resolve()), "run", "--profile", args.profile,
            "--workspace", str(workspace),
        ]
        python = sys.executable
        run_terminal(
            prefix + ["--", python, "-u", str(probe), str(outside)],
            keyboard_and_resize,
        )
        assert outside.read_text() == "host marker"
        assert (workspace / "inside.txt").read_text() == "workspace marker"
        print("PASS keyboard, resize, terminal modes, filesystem grants and exit")

        forest = workspace / "forest.py"
        forest.write_text(
            """import pathlib, subprocess, sys, time
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(90)"])
pathlib.Path("forest.pid").write_text(str(child.pid))
print("FOREST_READY", flush=True)
time.sleep(90)
""",
            encoding="utf-8",
        )
        audit = root / "timeout.jsonl"
        run_terminal(
            prefix + ["--timeout-ms", "5000", "--audit-log", str(audit),
                      "--", python, "-u", str(forest)],
            lambda _, wait_for: wait_for("FOREST_READY"),
            expected=124,
        )
        exited = [json.loads(line) for line in audit.read_text().splitlines()
                  if json.loads(line)["event"] == "SandboxExited"]
        assert exited[-1]["reaped"] is True
        pid = int((workspace / "forest.pid").read_text())
        kernel = ctypes.windll.kernel32
        kernel.OpenProcess.restype = ctypes.c_void_p
        kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel.OpenProcess(0x100000, False, pid)  # SYNCHRONIZE
        if handle:
            try:
                assert kernel.WaitForSingleObject(handle, 0) == 0
            finally:
                kernel.CloseHandle(handle)
        print("PASS timeout and descendant cleanup")

        output = workspace / "output.py"
        output.write_text("import time\nwhile True:\n print('X'*150, flush=True); time.sleep(.001)\n")
        run_terminal(
            prefix + ["--max-output-bytes", "1024", "--", python, "-u", str(output)],
            lambda _, wait_for: wait_for("output_limit"),
            expected=125,
        )
        print("PASS terminal output limit")

        captured = subprocess.run(
            prefix + ["--stdin", "--", python, "-c",
                      "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"],
            input=b"hello-pipe", capture_output=True, timeout=30, check=True,
        )
        assert captured.stdout == b"hello-pipe"
        print("PASS redirected binary stdin/stdout")

        if args.codeagent:
            agent = args.codeagent.resolve()
            tui = agent.parent / "tui" / "codeagent-tui.exe"
            run_terminal(
                prefix + ["--", str(tui), "--terminal-check"],
                lambda _, wait_for: wait_for("Terminal lifecycle diagnostic completed"),
            )
            command = prefix + ["--", str(agent)]
            if args.settings:
                command.extend(["--settings", str(args.settings.resolve())])
            run_terminal(command + ["--standalone"], codeagent_ui)
            print("PASS actual CodeAgent terminal check, standalone TUI, help and quit")


if __name__ == "__main__":
    main()
