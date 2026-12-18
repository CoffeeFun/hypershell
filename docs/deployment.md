# Deployment preparation and offline builds

For the minimal build-and-run commands, see the [README quick start](../README.md#quick-start).
Use a reviewed checkout or a source archive from the publisher you intend to
trust. The canonical project lives at `gitcode.com/openeuler/hypershell`, which
is also where package metadata and security reports point. Cloning a fork or
mirror only provides a source checkout for building locally; it does not change
where packages are published or vulnerabilities are reported. Build and report
against the canonical upstream revision, and keep those URLs pointed at it.

## System dependencies

The Linux runtime probes the kernel interfaces it needs for mounting and file
descriptor handling. Linux 5.10 is the oldest kernel tested for these paths.
When a supported interface is absent, the runtime can use a checked fallback.
Permission failures still prevent installation of the required isolation.

Linux source builds need a native C compiler/linker for host build scripts as
well as the Rust toolchain and the selected musl standard-library target.
The TLS gateway includes the C-backed `ring` crate, so musl builds also need an
architecture-compatible C compiler: install `musl-tools` for native builds, or
`musl-tools gcc-aarch64-linux-gnu` with
`CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc` when cross-building
aarch64 on x86_64.
Final static linking still uses the toolchain's `rust-lld`. On Debian/Ubuntu,
`build-essential` supplies the native toolchain; install `git` when cloning and
`python3-venv` when using the distribution's default Python.
Select a Python version meeting the SDK's >=3.11 requirement. The
[Ubuntu build-essential package](https://packages.ubuntu.com/noble/build-essential)
and [python3-venv package](https://packages.ubuntu.com/noble/python3-venv) describe
these dependencies; package names differ on other distributions.

A normal `python3 -m venv .venv` bootstraps pip, so a separate system
`python3-pip` package is not required for the documented virtualenv workflow.
See Python's [venv documentation](https://docs.python.org/3/library/venv.html).
The current build does not require `pkg-config`. `/usr/bin/strace` >= 6.6 is
required for `learn` and tests that exercise it, not for ordinary sandbox
execution. `learn` needs the `--kill-on-exit` option added in strace 6.6;
older releases are rejected before the command runs.

For manual Linux Cargo builds, keep the README's `RUST_HOST` and linker `PATH`
setup. `.cargo/config.toml` selects `rust-lld` by name. The release script finds
that linker in the active toolchain. Native RPM, DEB, and macOS wheel builds
need `rust-docs` for `share/doc/rust/COPYRIGHT-library.html` and the license
files for all locked Cargo dependencies. A Linux SDK wheel can build with the
Python packaging tools alone.

## Trusted build and installation paths

Check `umask` and set `umask 0022` or `0077` before creating the checkout,
`target` directory and virtualenv. Defaults depend on the login/session setup;
there is no single umask shared by every Ubuntu or Debian installation.
Changing umask only affects subsequently created paths. Copying an existing
directory or extracting an archive can also preserve previously unsafe modes.

On Linux the SDK verifies the real `/usr/bin/hypershell` executable and requires
root ownership throughout its path. On macOS the same ownership, mode and
symlink validation applies to the bundled runtime, where the current user may
also own the files. Scratch paths have their own trusted-parent checks.

On Linux, inspect the actual rejected path and each ancestor, for example with
`namei -l /absolute/path/to/hypershell` and
`stat -c '%a %U:%G %n' /absolute/path/to/the/rejected/component`.
For directories you own and intend to make private, correct only the identified
permissions, or rebuild/reinstall in a new trusted directory. Do not recursively
change permissions on a shared tree or weaken the validators. The same checks
apply to offline bundles after transfer. For resource setup failures, use the
[cgroup diagnostics](cgroup-delegate.md) before changing system configuration.

## Optional Lima/QEMU host

Lima is one way to obtain a Linux test guest; it is not a Hypershell dependency.
Running an AArch64 guest on an Intel host requires whole-system emulation.
Select QEMU explicitly, for example:

```bash
limactl start --name=hypershell-arm --vm-type=qemu --arch=aarch64 \
  --containerd=none template:ubuntu
limactl shell hypershell-arm uname -m
```

Install QEMU and the guest-agent support required by your Lima version first.
Foreign-architecture VMs are substantially slower than native execution; see
Lima's [cross-architecture guide](https://lima-vm.io/docs/config/multi-arch/).
Its optional containerd/nerdctl integration is unrelated to Hypershell and can
be disabled with `--containerd=none`; see
[Lima containerd configuration](https://lima-vm.io/docs/examples/containers/containerd/).
Enabled templates can download additional components during provisioning;
versions and sizes depend on the selected Lima release and template. Diagnose
VM image/component download failures separately from Cargo or SDK failures.

For planning, allow several minutes for first dependency downloads and builds,
and tens of minutes for a complete build/test cycle under software emulation.
These are planning allowances, not measured performance guarantees; host CPU,
cache, storage, network and guest resources determine the actual duration.
Use Cargo's progress and timing output to distinguish compilation from a
network wait. Perform isolation checks inside the guest with real delegation;
an architecture flag or successful compilation is not an enforcement test.

## Offline installation from built artifacts

For Linux, transfer the SDK wheel and the native package for the destination
distribution and architecture. On Ubuntu, include the optional AppArmor DEB
if the deployment requires it. Install the native packages using the commands
in [Packaging and verification](#packaging-and-verification). Verify the
recorded checksums from a trusted source, create a fresh virtualenv, and install
the SDK with no package index:

```bash
umask 0022
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --no-index /absolute/path/to/hypershell_runtime-0.2.0-py3-none-any.whl
```

Replace the example filename with the actual release wheel. On macOS, use the
platform-specific wheel containing the native Runtime. The SDK has no third-party
Python runtime dependencies. The destination still needs the documented
kernel/delegation capabilities and, for Linux Executor, the system CPython
interpreter.

## Offline source build

Prepare on a connected machine using the same Python version and native
platform as the eventual build machine. The latter must already have the
native compiler, Python/venv and the exact Rust toolchain, musl target and
`rust-docs` installed; the bundle below does not contain OS packages or rustup
components. Record `rustc -Vv`, `rustup target list --installed` and the Python
versions with the bundle.

From the reviewed repository, export the committed revision to a fresh staging
directory. `git archive HEAD` deliberately excludes uncommitted changes. The
following commands assume an active Python virtualenv with pip:

```bash
umask 0022
BUNDLE_DIR=$(mktemp -d)
git archive --format=tar --prefix=hypershell/ HEAD | tar -xf - -C "$BUNDLE_DIR"
(
  cd "$BUNDLE_DIR/hypershell"
  cargo vendor --locked --versioned-dirs vendor > vendor-config.toml
  cat vendor-config.toml >> .cargo/config.toml
  python -m pip download --only-binary=:all: --dest wheelhouse \
    build 'setuptools>=77' 'wheel>=0.43' 'pytest>=8'
)
tar -C "$BUNDLE_DIR" -czf hypershell-offline.tar.gz hypershell
sha256sum hypershell-offline.tar.gz > hypershell-offline.tar.gz.sha256
```

The generated source-replacement configuration is appended to the fresh
export's existing Cargo configuration so its target/linker settings survive.
If your checkout already has source-replacement sections, merge them explicitly
instead of duplicating them. `cargo vendor` collects the locked dependency
sources and emits the configuration; see the
[Cargo vendor reference](https://doc.rust-lang.org/cargo/commands/cargo-vendor.html).
`pip download` collects the build/test wheels and their dependencies for that
Python environment; see the [pip download reference](https://pip.pypa.io/en/stable/cli/pip_download/).
Rebuild the wheelhouse when changing Python/platform or build requirements.

Transfer both archive and checksum through the chosen trusted channel. On the
offline native host, verify the checksum and extract into an empty trusted
directory. From the extracted `hypershell` directory, AArch64 Linux uses:

```bash
umask 0022
export CARGO_NET_OFFLINE=true
export PIP_NO_INDEX=1
export PIP_FIND_LINKS="$PWD/wheelhouse"
python3 -m venv .venv
. .venv/bin/activate
python -m pip install build
python tools/build_release.py --artifacts rpm wheel --arch aarch64
```

Select `deb wheel` for Ubuntu, and `--arch x86_64` for x86-64. Cargo's offline
setting also applies to native notice collection. Run the same
[profile/delegation checks](cgroup-delegate.md) and SDK smoke tests on the
target distribution and architecture as for an online installation.

## Native macOS build

On a native arm64 macOS host, build for `aarch64-apple-darwin` without the Linux linker setup. The fixed Seatbelt probe uses its embedded compiled profile on the matching kernel build. On other builds, the probe helper uses the embedded profile source with the destination's Seatbelt library.

```bash
cargo build --release -p hypershell --target aarch64-apple-darwin
cargo test -p hypershell-backend-macos --target aarch64-apple-darwin
cargo test -p hypershell --target aarch64-apple-darwin --test macos_plan
PYTHONPATH=python python3 -B tests/macos/test_seatbelt.py -v
```

The native acceptance suite checks the probe and isolated helper using disposable payloads. It also checks v1 declaration validation, protocol v3 registration, and CLI and SDK refusal before executing payloads whose private isolation requirements exceed Seatbelt's controls. Cross-target `cargo check` verifies Rust compilation and carries no native probe artifact. Run the acceptance suite on a native macOS host to verify Seatbelt behavior.

See [macOS support gaps](macos-support-gaps.md) for the implementation and validation still pending on that platform.

For release downloads, run the shared release builder on Apple Silicon from
the release revision with native Python 3.11+ and the Rust `rust-docs`
component installed. Use a clean output directory for each release.

```bash
python -m pip install build
python tools/build_release.py --artifacts tar wheel --output dist/macos
(cd dist/macos && shasum -a 256 ./*.tar.gz ./*.whl > SHA256SUMS)
```

The builder compiles the Runtime once for the standalone CLI archive and the
PyPI-ready macOS wheel.

## Packaging and verification

Run from the repository root with Python 3.11 or newer. Wheel builds need
`python -m pip install build`. RPM builds need `rpmbuild` and `rpm`, and DEB
builds need `dpkg-deb`. For native Linux packages, install the Rust target, for
example `rustup target add aarch64-unknown-linux-musl`, and `rustup component add rust-docs`.

```bash
python tools/build_release.py --artifacts rpm deb wheel --arch aarch64
python tools/build_release.py --artifacts deb --arch amd64 --output dist/ubuntu
python tools/build_release.py --artifacts wheel --output dist/sdk
```

`--artifacts` accepts one or more of `rpm`, `deb`, `tar`, and `wheel`. For native
Linux packages `--arch` defaults to the host architecture. Build output defaults
to `dist/`. The script builds the Linux ELF once per invocation, packages the
selected formats, verifies the packages, and prints SHA-256 digests. Use
`--no-isolation` for a prepared Python build environment. On native arm64 macOS,
`--artifacts tar wheel` builds a standalone archive and verifies the bundled
Seatbelt Runtime wheel.

Install the same release of the system package and SDK. These commands use
x86-64 packages from release `0.2.0`. Substitute the filenames printed by your build.

```bash
# openEuler
sudo dnf install ./dist/hypershell-0.2.0-1.x86_64.rpm

# Ubuntu
sudo apt install ./dist/hypershell_0.2.0-1_amd64.deb
sudo apt install ./dist/hypershell-apparmor_0.2.0-1_all.deb

# SDK virtualenv, on either Linux distribution
python -m pip install ./dist/hypershell_runtime-0.2.0-py3-none-any.whl
```

The Ubuntu companion is opt-in. It attaches to `/usr/bin/hypershell` and is
intended for hosts using Ubuntu's AppArmor user namespace restriction. Its
local overrides go in `/etc/apparmor.d/local/usr.bin.hypershell`. On shared
hosts, follow [Ubuntu's guidance on restricting unprivileged profile changes](https://discourse.ubuntu.com/t/understanding-apparmor-user-namespace-restriction/58007).

The system package lets CLI and all SDK virtualenvs use one Runtime. Upgrade or
roll back the matching wheel and native package together. Importing the SDK
on a supported Linux host works with just the wheel; the first service launch
checks the binary and reports the installation command if it is absent.

Validate on the target OS as an ordinary user in the deployment's cgroup
delegation context. Check the CLI and both `Sandbox.run` and `Executor.run`.
On Ubuntu keep `kernel.apparmor_restrict_unprivileged_userns=1`, check the
Runtime's AppArmor label, and verify that the granted profile refuses `learn`
before it can launch a host command. Repeat the namespace probe without the
companion to verify the default refusal path, and check that a wheel without a
system Runtime or with a mismatched Runtime produces the expected SDK error.
