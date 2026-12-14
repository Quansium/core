"""Writes THIRD-PARTY-NOTICES.txt, the licenses of the crates compiled into core.wasm.

    python3 typescript/scripts/notices.py            writes the file
    python3 typescript/scripts/notices.py --check    fails if the file is not up to date

The npm package contains these crates only in compiled form, so it has to carry their notices. Crates that can
be used under the Apache License 2.0 are used under it, and its text is in LICENSE. The license texts of the
other crates are copied from their sources. A crate with an unknown license stops the script.
"""
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
FILE = ROOT / "typescript" / "THIRD-PARTY-NOTICES.txt"
TARGET = "wasm32-unknown-unknown"
# Licenses that need their own text in the package.
OTHER = {"MIT", "BSD-3-Clause"}


def linked_crates():
    """The crates of registries that quansium-wasm links, without build tools and procedural macros."""
    data = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", TARGET],
        cwd=ROOT, check=True, capture_output=True, text=True).stdout)
    packages = {p["id"]: p for p in data["packages"]}
    nodes = {n["id"]: n for n in data["resolve"]["nodes"]}
    todo = [i for i, p in packages.items() if p["name"] == "quansium-wasm"]
    seen = set()
    while todo:
        package = todo.pop()
        if package in seen or any("proc-macro" in t["kind"] for t in packages[package]["targets"]):
            continue
        seen.add(package)
        for dependency in nodes[package]["deps"]:
            if any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                todo.append(dependency["pkg"])
    crates = [packages[i] for i in seen if packages[i]["source"]]
    return sorted(crates, key=lambda p: (p["name"], [int(n) for n in re.findall(r"\d+", p["version"])]))


def text_of(crate):
    """The license text in the sources of a crate."""
    directory = pathlib.Path(crate["manifest_path"]).parent
    return (directory / "LICENSE").read_text(encoding="utf-8").replace("\r\n", "\n").strip("\n")


def notices():
    apache, other = [], []
    for crate in linked_crates():
        options = re.split(r"\s+OR\s+|/", crate["license"])
        if "Apache-2.0" in options:
            apache.append(crate)
        elif crate["license"] in OTHER:
            other.append(crate)
        else:
            raise SystemExit(f"{crate['name']}: unknown license {crate['license']}")
    words = (ROOT / "crates/quansium-core/data/README.md").read_text(encoding="utf-8")
    bip39 = words[words.index("```text\n") + len("```text\n"):].split("```")[0].strip("\n")
    rule = "=" * 80
    out = [
        "Third-party notices of @quansium/core",
        "",
        "The module core.wasm contains the following third-party code in compiled form. This file is written by",
        "scripts/notices.py in the repository https://github.com/Quansium/core.",
        "",
        "Used under the Apache License 2.0, whose text is in the file LICENSE:",
        "",
        *[f"* {c['name']} {c['version']}, https://crates.io/crates/{c['name']}/{c['version']}" for c in apache],
        "* The Rust standard library, https://github.com/rust-lang/rust",
    ]
    for crate in other:
        out += ["", rule, f"{crate['name']} {crate['version']}, {crate['license']}", rule, "", text_of(crate)]
    out += ["", rule, "English word list of BIP-39 by Marek Palatinus, Pavol Rusnak, Aaron Voisine and Sean Bowe, MIT",
            rule, "", bip39]
    return "\n".join(out) + "\n"


def main():
    text = notices()
    if "--check" in sys.argv[1:]:
        if not FILE.exists() or FILE.read_text(encoding="utf-8") != text:
            raise SystemExit(f"{FILE.name} is not up to date, run typescript/scripts/notices.py")
        print(f"{FILE.name} is up to date")
    else:
        FILE.write_text(text, encoding="utf-8", newline="\n")
        print(f"{FILE.name} written")


if __name__ == "__main__":
    main()
