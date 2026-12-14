"""Prepares the files of a release and compares them with other builds and with the registries.

    python3 scripts/release.py sboms DIRECTORY        writes the bills of materials next to the packages
    python3 scripts/release.py sums DIRECTORY         writes SHA256SUMS
    python3 scripts/release.py notes DIRECTORY FILE   writes the release notes
    python3 scripts/release.py missing DIRECTORY      prints which packages the registries do not have yet
    python3 scripts/release.py published DIRECTORY    waits until the registries have all packages
    python3 scripts/release.py crates DIRECTORY       builds the module and the crates again and compares them
    python3 scripts/release.py npm DIRECTORY          builds the npm package again and compares it

The first commands are steps of the workflow release. The last two run on another computer before the approval,
in a clone of the tag, as described in RELEASING.md. DIRECTORY contains the packages and core.wasm. If a registry already has a version, its contents must have the
hash of the package in DIRECTORY, otherwise the script fails. It uses only the Python standard library.
"""
import base64
import hashlib
import json
import os
import pathlib
import re
import subprocess
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
REPOSITORY = "Quansium/core"
CRATES = ("quansium-verify", "quansium-core")
PACKAGE = "@quansium/core"
MODULE = "core.wasm"
SPEC = "1.5"


def version():
    return json.loads((ROOT / "typescript/package.json").read_text(encoding="utf-8"))["version"]


def crate_file(directory, crate):
    return directory / f"{crate}-{version()}.crate"


def npm_file(directory):
    return directory / f"quansium-core-{version()}.tgz"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command, **options):
    return subprocess.run(command, check=True, capture_output=True, text=True, **options).stdout


# Bills of materials


def crate_boms(*options):
    """The bills of cargo-cyclonedx for the crates of the workspace, by name of the crate."""
    epoch = run("git", "log", "-1", "--format=%ct", cwd=ROOT).strip()
    subprocess.run(
        ["cargo", "cyclonedx", "--format", "json", "--spec-version", SPEC, "--override-filename", "release-bom",
         *options],
        check=True, cwd=ROOT, env={**os.environ, "SOURCE_DATE_EPOCH": epoch})
    boms = {}
    for path in sorted(ROOT.glob("crates/*/release-bom.json")):
        boms[path.parent.name] = portable(json.loads(path.read_text(encoding="utf-8")))
        path.unlink()
    return boms


def portable(value):
    """Replaces the references to directories of the build by names of crates."""
    if isinstance(value, dict):
        return {key: portable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [portable(item) for item in value]
    if isinstance(value, str):
        value = re.sub(r"^path\+file://.*/([^/#]+)#([^ ]+)", r"pkg:cargo/\1@\2", value)
        return re.sub(r"^(pkg:cargo/[^?]+)\?download_url=file://[^#]*", r"\1", value)
    return value


def npm_bom(module, digest):
    """The bill of the npm package: the package itself, the module and the crates compiled into the module."""
    npm = "npm.cmd" if os.name == "nt" else "npm"
    bom = json.loads(run(npm, "sbom", "--package-lock-only", "--omit", "dev", "--sbom-format", "cyclonedx",
                         cwd=ROOT / "typescript"))
    if bom["specVersion"] != SPEC or bom["components"]:
        raise SystemExit("the bill of npm has an unexpected version or runtime dependencies")
    core = module["metadata"]["component"]
    core.pop("components", None)
    core["hashes"] = [{"alg": "SHA-256", "content": digest}]
    core["properties"] = [{"name": "quansium:file", "value": f"dist/{MODULE}"}]
    package = bom["metadata"]["component"]["bom-ref"]
    # npm names the package after its directory.
    bom["metadata"]["component"]["name"] = PACKAGE
    # The number and the time of npm differ in every run.
    bom.pop("serialNumber", None)
    bom["metadata"]["timestamp"] = module["metadata"]["timestamp"]
    bom["components"] = [core, *module["components"]]
    bom["dependencies"] = [{"ref": package, "dependsOn": [core["bom-ref"]]}, *module["dependencies"]]
    return bom


def sboms(directory):
    crates = crate_boms("--all-features", "--target", "all")
    module = crate_boms("--target", "wasm32-unknown-unknown", "--no-build-deps")["quansium-wasm"]
    boms = {crate_file(directory, crate): crates[crate] for crate in CRATES}
    boms[npm_file(directory)] = npm_bom(module, sha256(directory / MODULE))
    for package, bom in boms.items():
        if not package.exists():
            raise SystemExit(f"{package.name} is missing")
        text = json.dumps(bom, indent=2, ensure_ascii=False) + "\n"
        if "file://" in text:
            raise SystemExit(f"the bill of {package.name} contains a directory of the build")
        path = package.with_name(package.name + ".cdx.json")
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"{path.name}: {len(bom['components'])} components")


# Hashes and notes


def sums(directory):
    files = sorted(p for p in directory.iterdir() if p.name != "SHA256SUMS")
    text = "".join(f"{sha256(p)}  {p.name}\n" for p in files)
    (directory / "SHA256SUMS").write_text(text, encoding="utf-8", newline="\n")
    print(text, end="")


def changes():
    """The section of CHANGELOG.md for this version."""
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    found = re.search(rf"^## {re.escape(version())}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not found or not found[1].strip():
        raise SystemExit(f"CHANGELOG.md has no section for {version()}")
    return found[1].strip()


def notes(directory, file):
    tag = f"v{version()}"
    text = f"""This is an experimental release. The code has not been audited and must not be used to protect assets.

{changes()}

## Packages

* [`quansium-verify`](https://crates.io/crates/quansium-verify/{version()}) and [`quansium-core`](https://crates.io/crates/quansium-core/{version()}) on crates.io
* [`{PACKAGE}`](https://www.npmjs.com/package/{PACKAGE}/v/{version()}) on npm

## Verification

SHA-256 of the WebAssembly module `{MODULE}`:

```text
{sha256(directory / MODULE)}
```

The same module comes from the tag `{tag}` on Linux with `sh typescript/scripts/build-module.sh`. The hashes of all files are in `SHA256SUMS`. The origin of a downloaded file can be checked with the GitHub CLI:

```sh
gh attestation verify {npm_file(directory).name} --repo {REPOSITORY}
```

Each package has a bill of materials in CycloneDX format, in the file with the ending `.cdx.json`.
"""
    pathlib.Path(file).write_text(text, encoding="utf-8", newline="\n")


# Comparison with a build on another computer


def compare(built, directory):
    """Fails unless every built file has the hash in SHA256SUMS of the directory."""
    lines = (directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    expected = {name: digest for digest, name in (line.split("  ", 1) for line in lines)}
    different = []
    for name, path in built.items():
        same = sha256(path) == expected.get(name)
        print(f"{'same     ' if same else 'DIFFERENT'}  {sha256(path)}  {name}")
        if not same:
            different.append(name)
    if different:
        raise SystemExit("do not approve this release")


def clean():
    """Uncommitted changes would end up in the packages."""
    if run("git", "status", "--porcelain", cwd=ROOT).strip():
        raise SystemExit("the working tree has changes, use a new clone of the tag")
    print(f"commit {run('git', 'rev-parse', 'HEAD', cwd=ROOT).strip()}, version {version()}")


def compare_crates(directory):
    clean()
    target = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    subprocess.run(["sh", "typescript/scripts/build-module.sh"], check=True, cwd=ROOT)
    subprocess.run(["cargo", "package", "--locked", *(o for crate in CRATES for o in ("-p", crate))],
                   check=True, cwd=ROOT)
    built = {crate_file(directory, crate).name: target / "package" / crate_file(directory, crate).name
             for crate in CRATES}
    compare({MODULE: target / "wasm32-unknown-unknown/release/quansium_wasm.wasm", **built}, directory)


def compare_npm(directory):
    """Uses the module of the release, which compare_crates has compared."""
    clean()
    npm, folder = shutil.which("npm"), ROOT / "typescript"
    subprocess.run([npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"], check=True, cwd=folder)
    with tempfile.TemporaryDirectory() as temporary:
        module = pathlib.Path(temporary) / MODULE
        shutil.copyfile(directory / MODULE, module)
        subprocess.run(["node", "scripts/build.mjs", str(module)], check=True, cwd=folder)
        subprocess.run([npm, "pack", "--ignore-scripts", "--pack-destination", temporary], check=True, cwd=folder)
        compare({MODULE: module, npm_file(directory).name: npm_file(pathlib.Path(temporary))}, directory)


# Registries


def fetch(url):
    """The contents of a page, or None if it does not exist."""
    request = urllib.request.Request(url, headers={"User-Agent": "core-release", "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def published_crate(crate):
    """The SHA-256 of the crate in the index of crates.io, or None."""
    index = fetch(f"https://index.crates.io/{crate[:2]}/{crate[2:4]}/{crate}")
    for line in (index or "").splitlines():
        entry = json.loads(line)
        if entry["vers"] == version():
            return entry["cksum"]
    return None


def published_package():
    """The integrity of the npm package in the registry, or None."""
    page = fetch(f"https://registry.npmjs.org/{PACKAGE.replace('/', '%2f')}/{version()}")
    return json.loads(page)["dist"]["integrity"] if page else None


def missing(directory):
    """The crates and the npm packages that are not published. Fails if published contents differ."""
    crates, packages = [], []
    for crate in CRATES:
        found = published_crate(crate)
        if found is None:
            crates.append(crate)
        elif found != sha256(crate_file(directory, crate)):
            raise SystemExit(f"crates.io has other contents of {crate} {version()}")
    found = published_package()
    digest = hashlib.sha512(npm_file(directory).read_bytes()).digest()
    if found is None:
        packages.append(PACKAGE)
    elif found != "sha512-" + base64.b64encode(digest).decode():
        raise SystemExit(f"npm has other contents of {PACKAGE} {version()}")
    return crates, packages


def published(directory):
    """Waits for the registries, at most an hour, because the npm package needs an approval."""
    end = time.monotonic() + 3600
    while time.monotonic() < end:
        crates, packages = missing(directory)
        if not crates and not packages:
            print(f"the registries have version {version()} with the hashes of this release")
            return
        time.sleep(30)
    raise SystemExit(f"not published: {' '.join(crates + packages)}")


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    command, directory = sys.argv[1], pathlib.Path(sys.argv[2]).resolve()
    if command == "sboms":
        sboms(directory)
    elif command == "sums":
        sums(directory)
    elif command == "notes":
        notes(directory, sys.argv[3])
    elif command == "missing":
        crates, packages = missing(directory)
        print(f"crates={' '.join(crates)}\nnpm={' '.join(packages)}")
    elif command == "published":
        published(directory)
    elif command == "crates":
        compare_crates(directory)
    elif command == "npm":
        compare_npm(directory)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
