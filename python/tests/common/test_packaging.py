"""Packaging target selection, release identity and legacy build options."""

from pathlib import Path
import platform
import runpy
import struct
import sys

import pytest


@pytest.mark.parametrize("system,machine,target,tag", [
    ("linux", "x86_64", "x86_64-unknown-linux-musl", "linux_x86_64"),
    ("linux", "AMD64", "x86_64-unknown-linux-musl", "linux_x86_64"),
    ("linux", "aarch64", "aarch64-unknown-linux-musl", "linux_aarch64"),
    ("linux", "ARM64", "aarch64-unknown-linux-musl", "linux_aarch64"),
    ("darwin", "arm64", "aarch64-apple-darwin", "macosx_26_0_arm64"),
])
def test_native_packaging_target_and_tag(release_tree, monkeypatch, system, machine, target, tag):
    package, _, _, _ = release_tree
    monkeypatch.setattr(platform, "machine", lambda: machine)
    monkeypatch.setattr(sys, "platform", system)
    # Simulate the LP64 ABI of the selected target, including on Windows.
    actual_size = struct.calcsize
    monkeypatch.setattr(struct, "calcsize", lambda fmt: 8 if fmt in ("P", "l") else actual_size(fmt))
    backend = runpy.run_path(str(package / "tools/_build_backend.py"))
    assert backend["native_release_target"]() == target
    assert backend["native_wheel_platform"]() == tag


def test_packaging_rejects_unknown_native_host(release_tree, monkeypatch):
    package, _, _, stage = release_tree
    monkeypatch.setattr(platform, "machine", lambda: "riscv64")
    with pytest.raises(RuntimeError, match="native little-endian LP64"):
        stage()
    assert not (package / "hypershell/bin").exists()


def test_legacy_setup_rejects_unknown_abi_before_loading_build_commands(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(platform, "machine", lambda: "riscv64")
    source = Path(__file__).resolve().parents[2] / "setup.py"
    with pytest.raises(RuntimeError, match="native little-endian LP64"):
        runpy.run_path(str(source), run_name="__main__")


def test_non_release_override_is_rejected(release_tree):
    _, release, _, stage = release_tree
    with pytest.raises(RuntimeError, match="only the repository native release"):
        stage(release.parent / "different-runtime")


def test_version_drift_between_cargo_and_sdk_is_rejected(release_tree):
    _, _, cargo, stage = release_tree
    cargo.write_text('[workspace.package]\nversion = "9.9.9"\n')
    with pytest.raises(RuntimeError, match="Cargo runtime version"):
        stage()


def test_legacy_wheel_cannot_mislabel_or_reuse_unchecked_build(legacy_commands):
    wheel = legacy_commands["bdist_wheel"]()
    wheel.skip_build = True
    with pytest.raises(RuntimeError, match="unchecked --skip-build"):
        wheel.run()
    wheel.plat_name = "linux_riscv64"
    with pytest.raises(RuntimeError, match="platform must match"):
        wheel.finalize_options()
