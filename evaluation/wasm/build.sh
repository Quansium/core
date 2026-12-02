#!/usr/bin/env bash
# Builds one WebAssembly module per candidate and records the sizes.
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p artifacts
# Paths end up in panic messages. Mapping them makes the sizes independent of the machine.
export RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo --remap-path-prefix=$(cd .. && pwd)=evaluation"
for feature in ml-dsa fips204 libcrux-ml-dsa slh-dsa fips205 ml-kem fips203 libcrux-ml-kem symmetric; do
  cargo build --locked --quiet --release --target wasm32-unknown-unknown --features "$feature"
  cp "${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/quansium_evaluation_wasm.wasm" "artifacts/$feature.wasm"
done
python3 - <<'EOF'
import gzip
import json
import pathlib

sizes = {}
for path in sorted(pathlib.Path("artifacts").glob("*.wasm")):
    data = path.read_bytes()
    sizes[path.stem] = {"bytes": len(data), "gzip_bytes": len(gzip.compress(data, 9, mtime=0))}
    print(f"{path.stem:<16} {len(data):>9} bytes  {sizes[path.stem]['gzip_bytes']:>8} bytes with gzip")
pathlib.Path("../results/wasm-sizes.json").write_text(json.dumps(sizes, indent=2) + "\n")
EOF
