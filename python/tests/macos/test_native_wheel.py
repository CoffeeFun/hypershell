"""Inspect native macOS release wheels."""

import hashlib
import json
from pathlib import Path
import runpy
import zipfile

import pytest

from hypershell.client import bundled_runtime_path


@pytest.mark.parametrize("failure", [None, "tag", "permissions", "digest", "dynamic", "license",
                                     "traversal", "origin-target", "filename", "stale_module", "missing_module",
                                     "notice_missing", "notice_tampered"])
def test_macos_wheel_release_gate(tmp_path, failure):
    root = Path(__file__).resolve().parents[2]
    inspector = runpy.run_path(str(root / "tools/verify_wheel.py"))["verify"]
    version = runpy.run_path(str(root / "hypershell/_version.py"))["VERSION"]
    runtime = bundled_runtime_path().read_bytes() if failure != "dynamic" else Path("/usr/bin/true").read_bytes()
    native = runpy.run_path(str(root / "hypershell/_platform.py"))
    target, platform_tag = native["native_identity"]()
    if failure == "origin-target":
        target = "foreign-apple-darwin"
    tag = f"py3-none-{platform_tag}" if failure != "tag" else "py3-none-any"
    prefix = f"hypershell_runtime-{version}.dist-info/"
    contents = {
        prefix + "WHEEL": f"Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: {tag}\n".encode(),
        prefix + "METADATA": f"Metadata-Version: 2.4\nName: hypershell\nVersion: {version}\n".encode(),
        prefix + "licenses/LICENSE": (root / "LICENSE").read_bytes(),
        "hypershell/bin/hypershell": runtime,
        "hypershell/bin/runtime-origin.json": json.dumps({
            "target": target, "profile": "release",
            "runtime_version": version,
            "sha256": "0" * 64 if failure == "digest" else hashlib.sha256(runtime).hexdigest(),
        }).encode(),
    }
    contents.update({p.relative_to(root).as_posix(): p.read_bytes()
                     for p in (root / "hypershell").rglob("*.py")})
    if failure == "stale_module":
        contents["hypershell/retired_runtime.py"] = b"# Removed module left in build output\n"
    if failure == "missing_module":
        del contents["hypershell/__init__.py"]
    for notice in ("THIRD_PARTY_NOTICES.txt", "RUST_LIBRARY_COPYRIGHT.html"):
        contents[prefix + "licenses/" + notice] = (root / notice).read_bytes()
    if failure == "notice_missing":
        del contents[prefix + "licenses/THIRD_PARTY_NOTICES.txt"]
    if failure == "notice_tampered":
        contents[prefix + "licenses/RUST_LIBRARY_COPYRIGHT.html"] = b"incomplete"
    if failure == "license":
        del contents[prefix + "licenses/LICENSE"]
    if failure == "traversal":
        contents["../outside"] = b"invalid"
    file_tag = "foreign_platform" if failure == "filename" else platform_tag
    path = tmp_path / f"hypershell_runtime-{version}-py3-none-{file_tag}.whl"
    with zipfile.ZipFile(path, "w") as wheel:
        for name, data in contents.items():
            member = zipfile.ZipInfo(name)
            member.create_system = 3
            mode = 0o100755 if name == "hypershell/bin/hypershell" else 0o100644
            if failure == "permissions" and name == "hypershell/bin/hypershell":
                mode = 0o100777
            member.external_attr = mode << 16
            wheel.writestr(member, data)
    if failure is None:
        inspector(path)
    else:
        with pytest.raises(RuntimeError):
            inspector(path)
