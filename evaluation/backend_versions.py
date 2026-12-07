"""Checks that the evaluation builds the backends of Core at the versions Core uses.

The differential tests of the evaluation send the same inputs to the backends of Core and to the crates that
were not selected in decision 0031. They test Core only if the evaluation builds the same versions, so this
script compares the exact versions of the workspace of Core with the lock file of the evaluation.

Usage: python3 backend_versions.py, from the directory evaluation.
"""

import sys
import tomllib
from pathlib import Path

# Crates of Core whose implementations the differential tests and the vectors of the evaluation cover.
BACKENDS = ["aes-gcm", "argon2", "fips204", "fips205", "hkdf", "p256", "sha2", "sha3"]

here = Path(__file__).resolve().parent
workspace = tomllib.loads((here.parent / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["dependencies"]
locked = tomllib.loads((here / "Cargo.lock").read_text(encoding="utf-8"))["package"]

failed = False
for name in BACKENDS:
    requirement = workspace[name]["version"]
    assert requirement.startswith("="), f"{name} is not pinned to an exact version in Core"
    version = requirement[1:]
    evaluated = sorted({p["version"] for p in locked if p["name"] == name})
    ok = version in evaluated
    failed |= not ok
    print(f"{name} {version}: {'evaluated' if ok else 'NOT evaluated, the evaluation has ' + ', '.join(evaluated)}")
sys.exit(1 if failed else 0)
