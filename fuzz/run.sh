#!/bin/sh
# Runs every fuzz target, or the targets given, for the given number of seconds each, with the seeds of the
# test vectors and the regression inputs. Used by continuous integration and by the weekly workflow.
#
# Usage: sh run.sh <seconds> [target ...]
set -eu
seconds=$1
shift
cd "$(dirname "$0")"
python3 seeds.py
targets=${*:-$(cargo fuzz list)}
for target in $targets; do
  mkdir -p "regressions/$target"
  echo "== $target"
  cargo fuzz run --debug-assertions "$target" "corpus/$target" "regressions/$target" -- \
    -max_total_time="$seconds" -rss_limit_mb=4096 -print_final_stats=1
done
