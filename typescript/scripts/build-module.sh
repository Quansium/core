#!/bin/sh
# Builds the WebAssembly module of the TypeScript package so that everyone gets the same bytes from the same
# commit, and prints its SHA-256 and its path.
#
#   typescript/scripts/build-module.sh
#
# The messages of panics contain the paths of source files. Without the flags below, the module would depend
# on the directory of the repository, on the directory where cargo keeps the dependencies and on the sources
# of the standard library, if they are installed. The toolchain is pinned in rust-toolchain.toml. Releases are
# built and compared on Linux, because Windows writes paths with another separator.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd -P)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
if [ -d "$cargo_home" ]; then
  cargo_home=$(cd "$cargo_home" && pwd -P)
fi
target=wasm32-unknown-unknown

cd "$root"
sysroot=$(rustc --print sysroot)
commit=$(rustc -vV | sed -n 's/^commit-hash: //p')

# These flags replace those of .cargo/config.toml, so the backend of getrandom is repeated here. The
# separator allows spaces in paths.
separator=$(printf '\037')
flags="--cfg${separator}getrandom_backend=\"custom\""
flags="${flags}${separator}--remap-path-prefix=${root}=/core"
flags="${flags}${separator}--remap-path-prefix=${cargo_home}=/cargo"
# The name that the standard library has in the module when its sources are not installed.
flags="${flags}${separator}--remap-path-prefix=${sysroot}/lib/rustlib/src/rust=/rustc/${commit}"

unset RUSTFLAGS
CARGO_ENCODED_RUSTFLAGS=$flags cargo build --locked --release -p quansium-wasm --target "$target"

module=${CARGO_TARGET_DIR:-$root/target}/$target/release/quansium_wasm.wasm
if command -v sha256sum > /dev/null; then
  sha256sum "$module"
else
  shasum -a 256 "$module"
fi
