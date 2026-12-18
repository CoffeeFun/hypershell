"""Collect only tests supported by the host, before importing platform modules."""

import os
from pathlib import Path
import runpy
import shutil
import struct
import sys
from types import ModuleType

import pytest

collect_ignore = []
if sys.platform not in ("linux", "darwin"):
    collect_ignore.append("posix")
if sys.platform != "linux":
    collect_ignore.append("linux")
if sys.platform != "darwin":
    collect_ignore.append("macos")
if sys.platform != "win32":
    collect_ignore.append("windows")


@pytest.fixture(scope="module")
def native_runtime():
    from hypershell.client import bundled_runtime_path, runtime_path

    configured = os.environ.get("HYPERSHELL_TEST_RUNTIME")
    path = Path(configured).resolve() if configured else runtime_path()
    if not configured and not path.is_file():
        path = bundled_runtime_path()
    if not path.is_file():
        pytest.skip("requires an installed runtime or HYPERSHELL_TEST_RUNTIME")
    return path


@pytest.fixture
def runtime_copy(tmp_path, native_runtime):
    destination = tmp_path / "hypershell"
    shutil.copyfile(native_runtime, destination)
    destination.chmod(0o755)
    return destination


@pytest.fixture
def release_tree(tmp_path):
    source = Path(__file__).resolve().parents[1]
    package = tmp_path / "python"
    (package / "hypershell").mkdir(parents=True)
    (package / "tools").mkdir()
    for name in ("tools/_build_backend.py", "VERSION"):
        shutil.copyfile(source / name, package / name)
    for name in ("_runtime.py", "_version.py", "_platform.py"):
        shutil.copyfile(source / "hypershell" / name, package / "hypershell" / name)
    cargo = tmp_path / "Cargo.toml"
    version = runpy.run_path(str(source / "hypershell" / "_version.py"))["VERSION"]
    cargo.write_text(f'[workspace.package]\nversion = "{version}"\n')
    backend = runpy.run_path(str(package / "tools/_build_backend.py"))
    workspace = tmp_path / "crates/hypershell-backend-windows" if sys.platform == "win32" else tmp_path
    release = (workspace / "target" / backend["native_release_target"]()
               / "release" / backend["runtime_filename"]())
    release.parent.mkdir(parents=True)
    return package, release, cargo, backend["stage_release"]


@pytest.fixture
def legacy_commands(release_tree, monkeypatch):
    """Inspect legacy hooks without adding build dependencies to the SDK tests."""
    package, _, _, _ = release_tree
    shutil.copyfile(Path(__file__).resolve().parents[1] / "setup.py", package / "setup.py")
    setuptools = ModuleType("setuptools")
    setuptools.Distribution = object
    captured = {}
    setuptools.setup = lambda **kwargs: captured.update(kwargs)
    monkeypatch.setitem(sys.modules, "setuptools", setuptools)
    for name, base in [("setuptools.command.sdist", "sdist"),
                       ("setuptools.command.bdist_wheel", "bdist_wheel")]:
        module = ModuleType(name)
        setattr(module, base, object)
        monkeypatch.setitem(sys.modules, name, module)
    runpy.run_path(str(package / "setup.py"), run_name="__main__")
    return captured["cmdclass"]


@pytest.fixture
def elf_image():
    def make_image(machine):
        ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, machine, 1, 0x1000,
                             64, 0, 0, 64, 56, 2, 0, 0, 0)
        load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 208, 208, 4096)
        extra = struct.pack("<IIQQQQQQ", 2, 4, 176, 0, 0, 32, 32, 8)
        return bytearray(header + load + extra + struct.pack("<qQqQ", 0, 0, 0, 0))
    return make_image


@pytest.fixture
def pe_image():
    image = bytearray(90)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 64)
    image[64:70] = b"PE\0\0\x64\x86"
    struct.pack_into("<HH", image, 86, 2, 0x20B)
    return image
