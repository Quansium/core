#!/usr/bin/env bash
# Timing tests of decision 0076 on the computer prepared by setup.sh. Run it from the user account:
#
#   sudo timing/run.sh <output directory> [repetitions]
#   sudo timing/run.sh --diagnostics [--align <n>] [--only <text>] <output directory> [repetitions]
#   sudo timing/run.sh --wasm [--diagnostics] [--v8-tiers] [--v8-flags <flags>] [--only <text>] <output directory> [repetitions]
#   sudo timing/run.sh --check [--diagnostics] <output directory>
#
# Each repetition runs the timing tests of Core natively and in WebAssembly in Node.js, and the timing
# tests of the evaluation natively, with the portable libcrux implementation and in WebAssembly. Two
# repetitions are the default. --diagnostics runs only the tests of Core natively, together with their
# diagnostic tests, with three repetitions by default. --wasm runs only the tests of Core in WebAssembly
# in Node.js, with three repetitions by default, and together with --diagnostics also their diagnostic
# tests. --only runs only the tests of Core whose name contains the text, or one of several texts
# separated by |. --v8-tiers runs the tests in WebAssembly three times in each repetition: with the
# default compilers of V8, with only its baseline compiler Liftoff and with only its optimising compiler
# TurboFan. --v8-flags gives further flags of V8 to Node.js in every run in WebAssembly, for example
# "--no-wasm-inlining". --align with a number n from 4 to 7 builds the native tests with every function
# aligned to 2^n bytes, into its own target directory, to tell effects of where the code lies from effects
# of the code. --check runs every step once with few samples to test the setup.
#
# During the measurements the network is down, background services are stopped, frequency boost is
# off, the reserved core runs at a fixed frequency without its other hardware thread, and the tests
# run on that core. The previous state comes back at the end.
set -euo pipefail

check=0
diagnostics=0
wasm=0
tiers=0
v8flags=
only=
align=
while true; do
  case "${1:-}" in
    --check) check=1 ;;
    --diagnostics) diagnostics=1 ;;
    --wasm) wasm=1 ;;
    --v8-tiers) tiers=1 ;;
    --v8-flags)
      v8flags=${2:-}
      shift
      ;;
    --only)
      only=${2:-}
      shift
      ;;
    --align)
      align=${2:-}
      shift
      ;;
    *) break ;;
  esac
  shift
done
if [ -n "$only" ] && [ "$diagnostics" -eq 0 ] && [ "$wasm" -eq 0 ]; then
  echo "--only works only together with --diagnostics or --wasm" >&2
  exit 1
fi
if { [ "$tiers" -eq 1 ] || [ -n "$v8flags" ]; } && [ "$wasm" -eq 0 ]; then
  echo "--v8-tiers and --v8-flags work only together with --wasm" >&2
  exit 1
fi
if [ -n "$align" ]; then
  case "$align" in
    4 | 5 | 6 | 7) ;;
    *)
      echo "--align takes a number from 4 to 7" >&2
      exit 1
      ;;
  esac
  if [ "$diagnostics" -eq 0 ] || [ "$wasm" -eq 1 ]; then
    echo "--align works only together with --diagnostics, natively" >&2
    exit 1
  fi
fi
# The environment of the native build and tests of Core.
native_env=()
if [ -n "$align" ]; then
  native_env=(RUSTFLAGS="-C llvm-args=-align-all-functions=$align" CARGO_TARGET_DIR="target/align-$align")
fi
case "$v8flags" in
  *[!a-z0-9=,._\ -]*)
    echo "--v8-flags takes only flags of V8, such as --no-wasm-inlining" >&2
    exit 1
    ;;
esac
output=${1:-}
repetitions=${2:-$((diagnostics == 1 || wasm == 1 ? 3 : 2))}
if [ "$check" -eq 1 ]; then
  repetitions=1
  core_samples=2000 evaluation_samples=2000 wasm_samples=2000
else
  core_samples=1000000 evaluation_samples=1000000 wasm_samples=200000
fi

if [ "$(id -u)" -ne 0 ] || [ -z "${SUDO_USER:-}" ] || [ "$SUDO_USER" = root ]; then
  echo "Run it with sudo from the user account: sudo timing/run.sh <output directory>" >&2
  exit 1
fi
if [ -z "$output" ] || [ ! -d "$output" ]; then
  echo "The output directory does not exist: '$output'" >&2
  exit 1
fi
user=$SUDO_USER
home=$(getent passwd "$user" | cut -d: -f6)
repo=$(cd "$(dirname "$0")/.." && pwd)
cpus=/sys/devices/system/cpu

# Runs a command as the user in the given directory, without network access to crates.
as_user() {
  local dir=$1
  shift
  runuser -u "$user" -- env -C "$dir" HOME="$home" CARGO_NET_OFFLINE=true \
    PATH="$home/.cargo/bin:/usr/lib/rustup/bin:/usr/local/bin:/usr/bin:/bin" "$@"
}

if ! as_user "$repo" test -w "$output"; then
  echo "The user $user cannot write to $output. Mount the drive with uid=$(id -u "$user")." >&2
  exit 1
fi

# The reserved core of setup.sh, and its other hardware threads.
isolated=$(cat "$cpus/isolated")
if [ -z "$isolated" ]; then
  if [ "$check" -eq 0 ]; then
    echo "No core is reserved. Run timing/setup.sh and reboot." >&2
    exit 1
  fi
  isolated=$(find "$cpus" -maxdepth 1 -name 'cpu[0-9]*' | sed 's/.*cpu//' | sort -n | tail -n 1)
fi
cpu=$(echo "$isolated" | sed 's/[,-].*//')
siblings=$(cat "$cpus/cpu$cpu/topology/thread_siblings_list")
mapfile -t others < <(echo "$siblings" | tr ',' '\n' | grep -vx "$cpu" || true)
housekeeping=$(grep -vxF -f <(echo "$siblings" | tr ',' '\n') \
  <(find "$cpus" -maxdepth 1 -name 'cpu[0-9]*' | sed 's/.*cpu//' | sort -n) | paste -sd, -)

commit=$(as_user "$repo" git rev-parse HEAD)
dir="$output/quansium-timing-$(date -u +%Y%m%dT%H%M%SZ)-${commit:0:12}"
as_user "$repo" mkdir "$dir"
log="$dir/log.txt"
note() { echo "$(date -u +%H:%M:%S) $*" | tee -a "$log"; }

note "Building"
wasi_runner="node --no-warnings $repo/timing/wasi.mjs"
if [ "$wasm" -eq 0 ]; then
  as_user "$repo" env "${native_env[@]}" cargo test --locked --release -p quansium-core --lib --no-run 2>> "$log"
fi
if [ "$diagnostics" -eq 0 ] || [ "$wasm" -eq 1 ]; then
  as_user "$repo" env CARGO_TARGET_WASM32_WASIP1_RUNNER="$wasi_runner" \
    cargo test --locked --release -p quansium-core --lib --target wasm32-wasip1 --no-run 2>> "$log"
fi
if [ "$diagnostics" -eq 0 ] && [ "$wasm" -eq 0 ]; then
  as_user "$repo/evaluation" cargo build --locked --release --bin timing 2>> "$log"
  as_user "$repo/evaluation" env LIBCRUX_DISABLE_SIMD256=1 CARGO_TARGET_DIR=target/portable \
    cargo build --locked --release --bin timing 2>> "$log"
  as_user "$repo/evaluation/wasm" ./build.sh >> "$log" 2>&1
fi

# Saves a value of a file in /sys or /proc to restore it at the end, and writes a new one.
restore=()
set_value() {
  local file=$1 value=$2
  [ -w "$file" ] || return 0
  restore+=("$file=$(cat "$file")")
  echo "$value" > "$file"
}
stopped=()
links=()
finish() {
  local i
  for ((i = ${#restore[@]} - 1; i >= 0; i--)); do
    echo "${restore[i]#*=}" > "${restore[i]%%=*}" || true
  done
  for link in "${links[@]}"; do ip link set "$link" up || true; done
  for unit in "${stopped[@]}"; do systemctl start "$unit" || true; done
  sync
  note "Restored the previous state"
}
trap finish EXIT
trap 'exit 130' INT TERM

note "Preparing the system"
for unit in cron.service irqbalance.service systemd-timesyncd.service; do
  if systemctl is-active --quiet "$unit"; then
    systemctl stop "$unit"
    stopped+=("$unit")
  fi
done
for path in /sys/class/net/*; do
  link=$(basename "$path")
  if [ "$link" != lo ] && [ "$(cat "$path/operstate")" = up ]; then
    ip link set "$link" down
    links+=("$link")
  fi
done
if [ -e "$cpus/cpufreq/boost" ]; then
  set_value "$cpus/cpufreq/boost" 0
else
  for file in "$cpus"/cpufreq/policy*/boost; do set_value "$file" 0; done
fi
for policy in "$cpus"/cpufreq/policy*; do
  set_value "$policy/scaling_governor" performance
done
policy="$cpus/cpu$cpu/cpufreq"
if [ -r "$policy/scaling_max_freq" ]; then
  set_value "$policy/scaling_min_freq" "$(cat "$policy/scaling_max_freq")"
fi
for other in "${others[@]}"; do set_value "$cpus/cpu$other/online" 0; done
for file in /proc/irq/*/smp_affinity_list; do
  echo "$housekeeping" > "$file" 2> /dev/null || true
done

offline=$(IFS=,; echo "${others[*]}")

# The state under which the tests run. Interface names are left out, because they contain the
# hardware address of the phone.
as_user "$repo" python3 - "$dir/metadata.json" "$only" << EOF
import json, platform, subprocess, sys

def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return None

def run(*command):
    try:
        return subprocess.run(command, capture_output=True, text=True).stdout.strip()
    except OSError:
        return None

model = next(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name"))
policy = "$policy"
json.dump({
    "commit": "$commit",
    "uncommitted_changes": (run("git", "status", "--porcelain") or "").splitlines(),
    "check": bool($check),
    "diagnostics": bool($diagnostics),
    "wasm": bool($wasm),
    "v8_tiers": bool($tiers),
    "v8_flags": "$v8flags",
    "function_alignment_bytes": 2 ** int("$align") if "$align" else None,
    "only": sys.argv[2],
    "repetitions": $repetitions,
    "samples": {"core": $core_samples, "evaluation": $evaluation_samples, "evaluation_wasm": $wasm_samples},
    "processor": model,
    "kernel": platform.release(),
    "kernel_parameters": [p for p in read("/proc/cmdline").split() if p.split("=")[0] in ("isolcpus", "nohz_full", "rcu_nocbs")],
    "core": $cpu,
    "offline_threads": "$offline",
    "frequency_driver": read(policy + "/scaling_driver"),
    "governor": read(policy + "/scaling_governor"),
    "boost": read("$cpus/cpufreq/boost") or read(policy + "/boost"),
    "frequency_khz": {"min": read(policy + "/scaling_min_freq"), "max": read(policy + "/scaling_max_freq")},
    "rustc": run("rustc", "--version"),
    "node": run("node", "--version"),
}, open(sys.argv[1], "w"), indent=2)
EOF

# Runs a measurement as the user on the reserved core.
measure() {
  local dir=$1
  shift
  nice -n -20 runuser -u "$user" -- env -C "$dir" HOME="$home" CARGO_NET_OFFLINE=true \
    PATH="$home/.cargo/bin:/usr/lib/rustup/bin:/usr/local/bin:/usr/bin:/bin" \
    taskset -c "$cpu" "$@"
}

# Collects the TIMING lines of the timing tests of Core into a JSON file.
collect() {
  as_user "$repo" python3 - "$1" "$2" << 'EOF'
import json, sys

lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
results = [json.loads(l[l.index("TIMING {") + 7:]) for l in lines if "TIMING {" in l]
if not results:
    sys.exit("no results in " + sys.argv[1])
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2)
    f.write("\n")
over = [r["name"] + (", control" if r["control"] else "") for r in results if r["over_threshold"]]
print(f"{len(results)} results, over 4.5: {', '.join(over) if over else 'none'}")
EOF
}

core_native=(cargo test --locked --release -p quansium-core --lib)
core_wasm=("${core_native[@]}" --target wasm32-wasip1)
harness=(timing::timing -- --ignored --exact --nocapture)
for ((r = 1; r <= repetitions; r++)); do
  if [ "$wasm" -eq 0 ]; then
    note "Repetition $r: Core, native"
    measure "$repo" env "${native_env[@]}" QUANSIUM_TIMING_SAMPLES="$core_samples" \
      QUANSIUM_TIMING_DIAGNOSTICS="$diagnostics" QUANSIUM_TIMING_FILTER="$only" "${core_native[@]}" "${harness[@]}" > "$dir/core-native-$r.log" 2>&1
    collect "$dir/core-native-$r.log" "$dir/core-native-$r.json" | tee -a "$log"
  fi
  [ "$diagnostics" -eq 0 ] || [ "$wasm" -eq 1 ] || continue

  # Each tier is a name for the files and the flags of V8 for Node.js.
  if [ "$tiers" -eq 1 ]; then
    v8=("default:" "liftoff:--liftoff-only" "turbofan:--no-liftoff")
  else
    v8=("default:")
  fi
  for tier in "${v8[@]}"; do
    name=${tier%%:*} flags="${tier#*:}${v8flags:+ $v8flags}"
    flags=${flags# }
    suffix=$([ "$name" = default ] && echo "$r" || echo "$name-$r")
    note "Repetition $r: Core, WebAssembly in Node.js${flags:+ with $flags}"
    measure "$repo" env QUANSIUM_TIMING_SAMPLES="$core_samples" QUANSIUM_TIMING_DIAGNOSTICS="$diagnostics" \
      QUANSIUM_TIMING_FILTER="$only" \
      CARGO_TARGET_WASM32_WASIP1_RUNNER="node --no-warnings $flags $repo/timing/wasi.mjs" \
      "${core_wasm[@]}" "${harness[@]}" > "$dir/core-wasm-$suffix.log" 2>&1
    collect "$dir/core-wasm-$suffix.log" "$dir/core-wasm-$suffix.json" | tee -a "$log"
  done
  [ "$wasm" -eq 0 ] || continue

  note "Repetition $r: evaluation, native"
  measure "$repo/evaluation" cargo run --locked --release --bin timing \
    "$evaluation_samples" "$dir/evaluation-native-$r.json" > "$dir/evaluation-native-$r.log" 2>&1

  note "Repetition $r: evaluation, native with portable libcrux"
  measure "$repo/evaluation" env LIBCRUX_DISABLE_SIMD256=1 CARGO_TARGET_DIR=target/portable \
    cargo run --locked --release --bin timing "$evaluation_samples" \
    "$dir/evaluation-native-portable-$r.json" > "$dir/evaluation-native-portable-$r.log" 2>&1

  note "Repetition $r: evaluation, WebAssembly in Node.js"
  measure "$repo/evaluation/wasm" node bench.mjs "$wasm_samples" "$dir/evaluation-wasm-$r.json" \
    > "$dir/evaluation-wasm-$r.log" 2>&1
done
note "Done: $dir"

# The summary is only for reading: a failure here does not change the results that were written.
as_user "$repo" python3 -E -s -B "$repo/timing/summary.py" "$dir" > "$dir/summary.md" 2>> "$log" \
  && tee -a "$log" < "$dir/summary.md" || echo "No summary, see $log" >&2
