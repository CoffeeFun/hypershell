"""SDK-only wheel contents."""

from pathlib import Path
import runpy
import zipfile

import pytest


@pytest.mark.parametrize("failure", [None, "tag", "platlib", "filename", "license", "traversal",
                                     "stale_module", "missing_module", "binary", "origin", "native_notice"])
def test_sdk_wheel_release_gate(tmp_path, failure):
    root = Path(__file__).resolve().parents[2]
    inspector = runpy.run_path(str(root / "tools/verify_wheel.py"))["verify"]
    version = runpy.run_path(str(root / "hypershell/_version.py"))["VERSION"]
    tag = "py3-none-linux_x86_64" if failure == "tag" else "py3-none-any"
    purelib = "false" if failure == "platlib" else "true"
    prefix = f"hypershell_runtime-{version}.dist-info/"
    contents = {
        prefix + "WHEEL": f"Wheel-Version: 1.0\nRoot-Is-Purelib: {purelib}\nTag: {tag}\n".encode(),
        prefix + "METADATA": f"Metadata-Version: 2.4\nName: hypershell\nVersion: {version}\n".encode(),
        prefix + "licenses/LICENSE": (root / "LICENSE").read_bytes(),
    }
    contents.update({p.relative_to(root).as_posix(): p.read_bytes()
                     for p in (root / "hypershell").rglob("*.py")})
    if failure == "stale_module":
        contents["hypershell/retired_runtime.py"] = b"# Removed module left in build output\n"
    if failure == "missing_module":
        del contents["hypershell/__init__.py"]
    if failure == "license":
        del contents[prefix + "licenses/LICENSE"]
    stale_members = {"binary": "hypershell/bin/hypershell", "origin": "hypershell/bin/runtime-origin.json",
                     "native_notice": prefix + "licenses/THIRD_PARTY_NOTICES.txt", "traversal": "../outside"}
    if failure in stale_members:
        contents[stale_members[failure]] = b"stale build artifact"
    file_tag = "foreign_platform" if failure == "filename" else "any"
    path = tmp_path / f"hypershell_runtime-{version}-py3-none-{file_tag}.whl"
    with zipfile.ZipFile(path, "w") as wheel:
        for name, data in contents.items():
            wheel.writestr(name, data)
    if failure is None:
        inspector(path)
    else:
        with pytest.raises(RuntimeError):
            inspector(path)
