"""Native POSIX packaging rejects untrusted files and incorrect release origins."""

import hashlib
import json
import os
import shutil
import sys

import pytest


@pytest.mark.parametrize("missing", ["binary", "ancestor"])
def test_missing_release_fails_before_import_or_wheel_build(release_tree, missing):
    _, release, _, stage = release_tree
    if missing == "ancestor":
        release.parent.rmdir()
    with pytest.raises(RuntimeError, match="cannot bundle native release") as caught:
        stage()
    assert str(release) in str(caught.value)
    assert f"cargo build --release --target {release.parent.parent.name}" in str(caught.value)


@pytest.mark.parametrize("failure,reason", [
    ("permissions", "writable"), ("ancestor", "writable"),
    ("symlink", "symbolic links"), ("dangling_symlink", "symbolic links"),
    ("dangling_ancestor", "symbolic links"), ("directory", "regular file"),
    ("version", "version does not match"), ("output", "simulated bundle write failure"),
])
def test_invalid_release_does_not_suggest_rebuilding(release_tree, native_runtime, monkeypatch, failure, reason):
    package, release, cargo, stage = release_tree
    shutil.copyfile(native_runtime, release)
    release.chmod(0o755)
    if failure == "permissions":
        release.chmod(0o775)
    elif failure == "ancestor":
        release.parent.chmod(0o775)
    elif failure in ("symlink", "dangling_symlink"):
        release.unlink()
        release.symlink_to(native_runtime if failure == "symlink" else release.with_name("absent"))
    elif failure == "dangling_ancestor":
        release.unlink()
        release.parent.rmdir()
        release.parent.symlink_to(release.parent.with_name("absent"), target_is_directory=True)
    elif failure == "directory":
        release.unlink()
        release.mkdir()
    elif failure == "version":
        cargo.write_text('[workspace.package]\nversion = "9.9.9"\n')
        (package / "VERSION").write_text("9.9.9\n")
        (package / "hypershell/_version.py").write_text('VERSION = "9.9.9"\n')
    else:
        def fail_replace(*args):
            raise PermissionError("simulated bundle write failure")
        monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(RuntimeError, match=reason) as caught:
        stage()
    assert str(release) in str(caught.value)
    assert "cargo build" not in str(caught.value)
    assert "build cargo" not in str(caught.value)


def test_missing_sdist_runtime_does_not_suggest_cargo(release_tree, native_runtime):
    _, release, cargo, stage = release_tree
    shutil.copyfile(native_runtime, release)
    release.chmod(0o755)
    destination = stage()
    cargo.unlink()
    destination.unlink()
    with pytest.raises(RuntimeError, match="cannot bundle native release") as caught:
        stage()
    assert str(destination) in str(caught.value)
    assert "cargo" not in str(caught.value)


def test_dynamic_release_and_non_release_override_are_rejected(release_tree):
    _, release, _, stage = release_tree
    shutil.copyfile("/usr/bin/true", release)
    release.chmod(0o755)
    with pytest.raises(RuntimeError, match="native arm64 Mach-O" if sys.platform == "darwin" else "PT_INTERP"):
        stage()


def test_release_staging_and_self_contained_sdist_integrity(release_tree, native_runtime):
    package, release, cargo, stage = release_tree
    shutil.copyfile(native_runtime, release)
    release.chmod(0o755)
    destination = stage()
    assert destination == package / "hypershell/bin/hypershell"
    assert destination.stat().st_mode & 0o777 == 0o755
    manifest = json.loads(destination.with_name("runtime-origin.json").read_text())
    assert manifest == {"target": release.parent.parent.name, "profile": "release",
                        "runtime_version": (package / "VERSION").read_text().strip(),
                        "sha256": hashlib.sha256(destination.read_bytes()).hexdigest()}
    # An sdist has neither Cargo sources nor target/. It must reuse exactly
    # its bundled, digested musl release rather than inspect PATH or compile.
    cargo.unlink()
    assert stage() == destination
    original = destination.read_bytes()
    manifest["sha256"] = "0" * 64
    destination.with_name("runtime-origin.json").write_text(json.dumps(manifest))
    with pytest.raises(RuntimeError, match="digest differs"):
        stage()
    assert destination.read_bytes() == original


@pytest.mark.parametrize("field,value", [
    ("target", "foreign"), ("profile", "debug"),
    ("runtime_version", "9.9.9"),
])
def test_sdist_rejects_foreign_origin_before_replacing_bundle(release_tree, native_runtime, field, value):
    _, release, cargo, stage = release_tree
    shutil.copyfile(native_runtime, release)
    release.chmod(0o755)
    destination = stage()
    original = destination.read_bytes()
    cargo.unlink()
    manifest_path = destination.with_name("runtime-origin.json")
    manifest = json.loads(manifest_path.read_text())
    if field == "target":
        arch = "aarch64" if release.parent.parent.name.startswith("x86_64-") else "x86_64"
        value = f"{arch}-unknown-linux-musl"
    manifest[field] = value
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(RuntimeError, match="origin does not match"):
        stage()
    assert destination.read_bytes() == original
