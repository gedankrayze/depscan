#!/usr/bin/env bash
# Setup script for the Claude Code cloud environment that runs depscan sessions
# (Auto-fix on pull requests, moved sessions). Paste this whole file into the
# environment's "Setup script" field. It is self-contained: it does not depend on
# where, or whether, the repository clone exists when it runs.
#
# Keep the pins in step with rust-toolchain.toml, the workspace rust-version, and the
# cargo subcommands scripts/check-dependency-freshness.sh runs; the maintenance tests
# check them. Changing the script in the environment rebuilds its cache.
set -euo pipefail

TOOLCHAIN=1.100.1
MSRV=1.96.0
RUSTUP_VERSION=1.29.3
RUSTUP_SHA256_X86_64=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
RUSTUP_SHA256_AARCH64=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282
CARGO_EDIT_VERSION=0.13.14
CARGO_AUDIT_VERSION=0.23.0

export CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}
export RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}
export PATH="$CARGO_HOME/bin:$PATH"

install_rustup() {
  local target expected
  case $(uname -m) in
    x86_64 | amd64) target=x86_64-unknown-linux-gnu expected=$RUSTUP_SHA256_X86_64 ;;
    aarch64 | arm64) target=aarch64-unknown-linux-gnu expected=$RUSTUP_SHA256_AARCH64 ;;
    *) echo "unsupported architecture: $(uname -m)" >&2; return 1 ;;
  esac
  local work
  work=$(mktemp -d)
  curl --proto '=https' --tlsv1.2 -fsSL -o "$work/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$target/rustup-init"
  if [[ $(sha256sum "$work/rustup-init" | cut -d' ' -f1) != "$expected" ]]; then
    echo "rustup-init $RUSTUP_VERSION checksum mismatch for $target" >&2
    return 1
  fi
  chmod +x "$work/rustup-init"
  "$work/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none
  rm -rf "$work"
  # Keep the verified binary: otherwise rustup replaces itself on the next install.
  rustup set auto-self-update disable
}

installed_rustup=false
if ! command -v rustup >/dev/null 2>&1; then
  install_rustup
  installed_rustup=true
fi

rustup toolchain install "$TOOLCHAIN" --profile minimal --component clippy,rustfmt
rustup toolchain install "$MSRV" --profile minimal
rustup default >/dev/null 2>&1 || rustup default "$TOOLCHAIN"

# Independent builds; cargo serializes access to its shared package cache. cargo-edit's
# release profile asks for fat LTO and one codegen unit; these config overrides (which
# outrank manifest profiles) keep setup under the cache's time limit without changing
# behavior, only how hard the tools are optimized.
export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  CARGO_PROFILE_RELEASE_DEBUG=false
cargo +"$TOOLCHAIN" install --locked "cargo-edit@$CARGO_EDIT_VERSION" &
edit_install=$!
cargo +"$TOOLCHAIN" install --locked "cargo-audit@$CARGO_AUDIT_VERSION" &
audit_install=$!
wait "$edit_install"
wait "$audit_install"

# A fresh rustup lives outside the image's PATH; expose its proxies and tools to the
# session's shells, ahead of any distribution cargo in /usr/bin.
if [[ $installed_rustup == true ]]; then
  for tool in "$CARGO_HOME"/bin/*; do
    ln -sf "$tool" "/usr/local/bin/${tool##*/}"
  done
fi

# The pre-push freshness check fetches the RustSec advisory database from GitHub. The
# session's GitHub proxy may refuse repositories not attached to the session; warn now
# rather than fail, so the session still starts and the check fails closed later.
if ! git ls-remote --exit-code https://github.com/RustSec/advisory-db.git HEAD >/dev/null 2>&1; then
  echo "warning: the RustSec advisory database is unreachable; pushes stay blocked by the pre-push check" >&2
fi

cargo +"$TOOLCHAIN" --version
cargo +"$MSRV" --version
cargo +"$TOOLCHAIN" upgrade --version
cargo +"$TOOLCHAIN" audit --version
