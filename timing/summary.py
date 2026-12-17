"""Summary of the timing tests of Core in one or more result directories of run.sh.

Usage: python3 timing/summary.py <result directory> [more result directories]

The summary groups the repetitions of all given directories by the way Core ran (natively, in
WebAssembly, or in WebAssembly with one tier of V8) and prints Markdown tables in the form of
results/README.md. For each test of an operation of Core it shows the value of t in each repetition and
what decision 0077 says about it. Controls and diagnostic tests are listed only when a value is above
the threshold. The summary does not decide about a release: a value that repeats natively needs the
check of the three conditions of decision 0077, which needs the disassembly.

The exit status is 0 when the summary was printed and 2 when a directory has no results of Core or a
file cannot be read. The files of the evaluation are left out, because the evaluation is not part of
Core.
"""

import json
import re
import sys
from pathlib import Path

THRESHOLD = 4.5
TIMING_RS = Path(__file__).resolve().parent.parent / "crates" / "quansium-core" / "src" / "timing.rs"
RESULT_FILE = re.compile(r"^(core-[a-z0-9-]+?)-(\d+)\.json$")


def operation_names():
    """Names of the tests of operations, in the order of the list TESTS in timing.rs."""
    source = TIMING_RS.read_text(encoding="utf-8")
    start = source.index("const TESTS: &[Test] = &[")
    end = source.index("const DIAGNOSTICS: &[Test] = &[")
    return re.findall(r'name: "([^"]+)"', source[start:end])


def describe_group(name):
    parts = name.split("-", 2)
    if parts[1] == "native":
        return "Native"
    if len(parts) == 2:
        return "WebAssembly in Node.js"
    return f"WebAssembly in Node.js, V8 {parts[2]}"


def value(entry):
    """The signed t, or the largest absolute t for the first run, which did not record signs."""
    t = entry.get("t")
    return f"{t:+.1f}" if t is not None else f"{entry['max_t']:.1f}"


def above(entry):
    return entry["max_t"] > THRESHOLD


def load(directories):
    groups, metadata = {}, []
    for directory in directories:
        path = Path(directory)
        meta = path / "metadata.json"
        metadata.append((path.name, json.loads(meta.read_text(encoding="utf-8")) if meta.exists() else {}))
        found = False
        for file in sorted(path.iterdir(), key=lambda f: f.name):
            match = RESULT_FILE.match(file.name)
            if not match:
                continue
            found = True
            group = groups.setdefault(match.group(1), [])
            group.append((path.name, int(match.group(2)), json.loads(file.read_text(encoding="utf-8"))))
        if not found:
            raise ValueError(f"{directory} has no results of Core")
    for group in groups.values():
        group.sort(key=lambda r: (r[0], r[1]))
    return groups, metadata


def cycle_ns(metadata):
    """Length of one clock cycle in ns, when every run had the same fixed frequency."""
    frequencies = {m.get("frequency_khz", {}).get("max") for _, m in metadata}
    if len(frequencies) != 1 or None in frequencies:
        return None
    return 1e6 / float(frequencies.pop())


def verdict(name, entries, native, cycle):
    over = [e for e in entries if above(e)]
    if not over:
        return "Below the threshold"
    if len(over) == 1:
        return "Above once, does not repeat"
    if not native:
        return "**Repeats, blocks the release (decision 0077)**"
    largest = max(abs(e.get("mean_difference_ns") or 0) for e in over)
    text = f"**Repeats, check the conditions of decision 0077**, largest difference {largest:.2f} ns"
    if cycle:
        text += f", {largest / cycle:.2f} clock cycles"
    return text


def summary(directories):
    groups, metadata = load(directories)
    operations = operation_names()
    cycle = cycle_ns(metadata)
    lines = ["# Summary of the timing tests", ""]
    for directory, meta in metadata:
        notes = []
        if meta.get("check"):
            notes.append("check run with few samples, not a measurement")
        if meta.get("uncommitted_changes"):
            notes.append("uncommitted changes")
        commit = meta.get("commit", "unknown")[:7]
        lines.append(f"* `{directory}`: commit `{commit}`" + "".join(f", {n}" for n in notes))
    if len({m.get("commit") for _, m in metadata}) > 1:
        lines.append("* The directories come from different commits.")
    if cycle:
        lines.append(f"* One clock cycle is {cycle:.3f} ns.")
    for group in sorted(groups):
        runs = groups[group]
        native = group.startswith("core-native")
        lines += ["", f"## {describe_group(group)}, {len(runs)} repetitions", ""]
        tests, controls, diagnostics = {}, [], {}
        for _, _, entries in runs:
            for entry in entries:
                if entry["control"]:
                    controls.append(entry)
                elif entry["name"] in operations:
                    tests.setdefault(entry["name"], []).append(entry)
                else:
                    diagnostics.setdefault(entry["name"], []).append(entry)
        lines += ["| Operation | Values of t | Result |", "| --- | --- | --- |"]
        for name in operations:
            if name in tests:
                values = ", ".join(value(e) for e in tests[name])
                lines.append(f"| {name} | {values} | {verdict(name, tests[name], native, cycle)} |")
        lines.append("")
        bad_controls = [c for c in controls if above(c)]
        if controls and not bad_controls:
            largest = max(c["max_t"] for c in controls)
            lines.append(f"* All controls stayed below the threshold, at most {largest:.1f}.")
        for control in bad_controls:
            lines.append(f"* **Control above the threshold, the run is not valid:** {control['name']}, {value(control)}")
        flagged = {n: e for n, e in diagnostics.items() if any(above(x) for x in e)}
        if diagnostics and not flagged:
            lines.append("* All diagnostic tests stayed below the threshold.")
        if flagged:
            lines += ["", "| Diagnostic test above the threshold | Values of t |", "| --- | --- |"]
            for name, entries in flagged.items():
                lines.append(f"| {name} | {', '.join(value(e) for e in entries)} |")
    return "\n".join(lines)


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    try:
        print(summary(sys.argv[1:]))
    except (OSError, ValueError, KeyError) as error:
        print(f"summary: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
