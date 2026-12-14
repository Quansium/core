"""Checks that README.md covers every requirement of Core and that its evidence exists.

    python3 requirements/check.py

Every requirement must have one row, in order. A link with a name in code style must lead to a file that contains
this name, every other local link to a file, and a link to a section to a heading of this document.
"""
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
# The requirements of Core in the docs repository, by section: functional, security, SDK and verification.
REQUIREMENTS = [f"CORE-{start + i:03}" for start, count in ((1, 23), (101, 9), (201, 6), (301, 6)) for i in range(count)]
STATUSES = {"Covered", "Security review", "Phase 5"}


def main():
    text = (HERE / "README.md").read_text(encoding="utf-8")
    problems = []
    rows = [line.strip("| ").split(" | ") for line in text.splitlines() if re.match(r"\| CORE-\d{3} \|", line)]
    if [row[0] for row in rows] != REQUIREMENTS:
        problems.append("the rows do not match the list of requirements")
    count = {}
    for row in rows:
        if len(row) != 4 or not row[2] or row[3] not in STATUSES:
            problems.append(f"{row[0]}: the row needs a subject, evidence and a status")
        count[row[-1]] = count.get(row[-1], 0) + 1
    headings = {line[4:].lower() for line in text.splitlines() if line.startswith("### ")}
    for label, target in re.findall(r"\[([^\]]+(?:\[[^\]]*\][^\]]*)?)\]\(([^)]+)\)", text):
        if target.startswith("https://"):
            continue
        if target.startswith("#"):
            if target[1:] not in headings:
                problems.append(f"{target}: no such section")
            continue
        path = HERE / target
        if not path.is_file():
            problems.append(f"{target}: no such file")
        elif label.startswith("`") and not re.search(
                r"(?<!\w)" + re.escape(label.strip("`")) + r"(?!\w)", path.read_text(encoding="utf-8")):
            # A link named after a file or a directory has no name to look for.
            if label.strip("`") not in target:
                problems.append(f"{target}: {label} not found")
    if problems:
        raise SystemExit("\n".join(problems))
    print(", ".join(f"{status}: {number}" for status, number in sorted(count.items())))


if __name__ == "__main__":
    main()
