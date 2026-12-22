"""Offline Windows launcher regression tests. No SCM/worker provisioning."""

import http.server
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest

LAUNCHER = Path(__file__).resolve().parents[2] / "examples/codeagent/start-codeagent.ps1"

# Exercise the actual ProcessStartInfo pipes and child environments in both
# Windows PowerShell and PowerShell Core. This executable is a test double,
# never a sandbox fallback. It deliberately does not run a user payload.
FIXTURE = r"""
using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
class Fixture {
    static string Env(string key) { return Environment.GetEnvironmentVariable(key); }
    static int Main(string[] args) {
        var me = Process.GetCurrentProcess();
        var mode = Env("TEST_MODE");
        if (me.ProcessName == "codeagent-tui") {
            if (Env("CODEAGENT_SERVER_URL") != Env("TEST_URL") ||
                Env("CODEAGENT_AUTH_TOKEN") != "fixture-secret" ||
                Env("CODEAGENT_SERVER_WORKSPACE") != Environment.CurrentDirectory ||
                Env("CODEAGENT_BINARY_PATH") != null ||
                Env("CODEAGENT_RESIDENT_DATA_DIR") != null) return 89;
            File.WriteAllText(Env("TEST_TUI"), me.Id.ToString());
            if (mode == "early") Thread.Sleep(10000);
            return mode == "fail" ? 7 : 0;
        }
        if (args.Length != 13 || args[0] != "run" || args[2] != "windows-legacy-core" ||
            args[4] != Env("TEST_WORK") || args[5] != "--ready-stdout-line" ||
            args[7] != Env("TEST_CORE") || args[8] != "serve" ||
            args[10] != "127.0.0.1" || args[12] != "0") return 90;
        var owner = mode == "wrongowner" ? me.Id : int.Parse(Env("TEST_OWNER"));
        Console.Error.WriteLine("hypershell: ready-pid=" + owner);
        var url = mode == "badport" ? "http://127.0.0.1:99999" : Env("TEST_URL");
        var pid = mode == "mismatch" ? owner + 1 : owner;
        if (mode == "malformed") Console.WriteLine("{fixture-secret");
        else Console.WriteLine("{\"type\":\"codeagent.server.ready\",\"pid\":" + pid +
            ",\"auth\":{\"scheme\":\"bearer\",\"token\":\"fixture-secret\"},\"base_url\":\"" + url + "\"}");
        Console.Out.Flush();
        var watcher = new Thread(() => { Console.ReadLine(); Environment.Exit(130); });
        watcher.IsBackground = true;
        watcher.Start();
        for (int i=0; i<500; i++) {
            if (mode == "early" && File.Exists(Env("TEST_TUI"))) return 33;
            if (File.Exists(Env("TEST_STOP"))) return mode == "cleanup" ? 125 : 0;
            Thread.Sleep(20);
        }
        return 91;
    }
}
"""


@unittest.skipUnless(os.name == "nt", "requires Windows")
class LauncherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        if not csc.exists():
            raise unittest.SkipTest("requires the .NET Framework C# compiler")
        tmp = tempfile.TemporaryDirectory(prefix="legacy launcher ")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.work = cls.root / "test workspace"
        cls.work.mkdir()
        cls.core = cls.root / "registered core/codeagent.exe"
        cls.core.parent.mkdir()
        cls.core.touch()
        (cls.root / "tui").mkdir()
        source = cls.root / "fixture.cs"
        source.write_text(FIXTURE, encoding="utf-8")
        runtime = cls.root / "hypershell.exe"
        subprocess.run([csc, "/nologo", f"/out:{runtime}", source], check=True)
        shutil.copyfile(runtime, cls.root / "tui/codeagent-tui.exe")

    def run_case(self, mode):
        stop = self.root / "shutdown"
        tui = self.root / "tui-started"
        for path in (stop, tui):
            path.unlink(missing_ok=True)
        calls = []

        class Endpoint(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                calls.append((self.command, self.path))
                code = 400
                if self.headers.get("Authorization") == "Bearer fixture-secret":
                    if self.command == "GET" and self.path == "/api/v1/status":
                        code = {"unauthorized": 401, "missing": 404}.get(mode, 200)
                    if self.path.startswith("/api/v2/auth/"):
                        code = 404
                    if self.command == "POST" and self.path == "/api/v1/server/shutdown":
                        code = 202
                        stop.touch()
                self.send_response(code)
                self.end_headers()

            do_POST = do_GET

        with http.server.HTTPServer(("127.0.0.1", 0), Endpoint) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            thread.start()
            try:
                env = dict(os.environ, TEST_MODE=mode, TEST_STOP=str(stop), TEST_TUI=str(tui),
                           TEST_OWNER=str(os.getpid()),
                           TEST_WORK=str(self.work), TEST_CORE=str(self.core),
                           TEST_URL=f"http://127.0.0.1:{server.server_port}",
                           CODEAGENT_BINARY_PATH="stale", CODEAGENT_RESIDENT_DATA_DIR="stale")
                result = subprocess.run(
                    [os.environ.get("TEST_POWERSHELL", "powershell.exe"), "-NoProfile",
                     "-NonInteractive", "-File", LAUNCHER, "-Workspace", self.work,
                     "-ReleaseRoot", self.root, "-CorePath", self.core],
                    env=env, capture_output=True, timeout=20,
                )
            finally:
                server.shutdown()
                thread.join()
        self.assertNotIn(b"fixture-secret", result.stdout + result.stderr)
        if mode in ("badport", "mismatch", "malformed", "wrongowner"):
            self.assertEqual(calls, [])
            self.assertFalse(tui.exists())
            self.assertNotEqual(result.returncode, 0)
            return
        expected = [("GET", "/api/v1/status")]
        if mode == "early":
            self.assertEqual(calls, expected, result.stderr)
            self.assertTrue(tui.exists())
            self.assertNotEqual(result.returncode, 0)
            return
        self.assertEqual(calls, expected + [("POST", "/api/v1/server/shutdown")], result.stderr)
        self.assertTrue(stop.exists(), result.stderr)
        if mode in ("unauthorized", "missing"):
            self.assertFalse(tui.exists())
            self.assertIn(b"401" if mode == "unauthorized" else b"404", result.stderr)
            self.assertNotEqual(result.returncode, 0)
        else:
            self.assertTrue(tui.exists())
            self.assertEqual(result.returncode, {"fail": 7, "cleanup": 125}.get(mode, 0),
                             result.stderr)

    def test_lifecycle(self):
        for mode in ("normal", "fail", "cleanup", "unauthorized", "missing", "early"):
            with self.subTest(mode=mode):
                self.run_case(mode)

    def test_rejects_untrusted_handshake(self):
        for mode in ("badport", "mismatch", "malformed", "wrongowner"):
            with self.subTest(mode=mode):
                self.run_case(mode)


if __name__ == "__main__":
    unittest.main()
