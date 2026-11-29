#!/usr/bin/env python3
"""Validate SADA's module catalogue, status registry, and local links.

Run from any directory with: python3 scripts/validate_repository.py
The module catalogue in docs/README.md is authoritative; update it deliberately
when modules are added or removed. This script does not validate external URLs.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
EXPECTED_MODULE_COUNT = 49
NON_MODULE_DIRECTORIES = {
    "ai",
    "engineering",
    "implementation-roadmap",
    "security-and-governance",
    "shared-standards",
    "system-architecture",
}
INDEX_ROW = re.compile(
    r"^\|\s*(\d+)\s*\|\s*\[([^\]]+)\]\(\./([a-z0-9-]+)/README\.md\)",
    re.MULTILINE,
)
ROOT_LINK = re.compile(r"\]\(docs/([a-z0-9-]+)/README\.md\)")
INLINE_LINK = re.compile(r"(?<!!)\[[^\]]*\]\((?:<([^>]+)>|([^\s)]+))(?:\s+[^)]*)?\)")


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)


def main() -> int:
    errors: list[str] = []
    docs_index_path = DOCS / "README.md"
    status_path = DOCS / "MODULE_STATUS.md"
    root_readme_path = ROOT / "README.md"

    for required in (docs_index_path, status_path, root_readme_path):
        if not required.is_file():
            errors.append(f"missing required file: {required.relative_to(ROOT)}")

    if errors:
        for error in errors:
            fail(error)
        return 1

    index_text = docs_index_path.read_text(encoding="utf-8")
    status_text = status_path.read_text(encoding="utf-8")
    root_text = root_readme_path.read_text(encoding="utf-8")
    rows = INDEX_ROW.findall(index_text)
    ids = [int(row[0]) for row in rows]
    slugs = [row[2] for row in rows]
    titles = [row[1] for row in rows]

    if len(rows) != EXPECTED_MODULE_COUNT:
        errors.append(
            f"docs/README.md contains {len(rows)} indexed modules; "
            f"expected {EXPECTED_MODULE_COUNT}"
        )
    if len(ids) != len(set(ids)):
        errors.append("duplicate module numbers exist in docs/README.md")
    if len(slugs) != len(set(slugs)):
        errors.append("duplicate module directory identifiers exist in docs/README.md")
    if len(titles) != len(set(titles)):
        errors.append("duplicate module display names exist in docs/README.md")

    indexed = set(slugs)
    discovered = {
        path.name
        for path in DOCS.iterdir()
        if path.is_dir()
        and path.name not in NON_MODULE_DIRECTORIES
        and (path / "README.md").is_file()
    }
    if indexed != discovered:
        missing_index = sorted(discovered - indexed)
        missing_dirs = sorted(indexed - discovered)
        if missing_index:
            errors.append(f"module directories missing from index: {', '.join(missing_index)}")
        if missing_dirs:
            errors.append(f"indexed module directories missing README: {', '.join(missing_dirs)}")

    if len(ids) == EXPECTED_MODULE_COUNT and sorted(ids) != list(
        range(1, EXPECTED_MODULE_COUNT + 1)
    ):
        errors.append("module identifiers must form the unique catalogue sequence 1..49")

    status_rows = INDEX_ROW.findall(status_text)
    status_ids = [int(row[0]) for row in status_rows]
    status_slugs = [row[2] for row in status_rows]
    if len(status_rows) != EXPECTED_MODULE_COUNT:
        errors.append(
            f"docs/MODULE_STATUS.md contains {len(status_rows)} indexed modules; "
            f"expected {EXPECTED_MODULE_COUNT}"
        )
    elif status_ids != ids or status_slugs != slugs:
        errors.append("docs/MODULE_STATUS.md catalogue does not match docs/README.md")

    feature_section = root_text.split("## Feature modules", 1)[-1].split("\n## ", 1)[0]
    root_modules = set(ROOT_LINK.findall(feature_section))
    if root_modules != indexed:
        errors.append("root README feature catalogue does not match docs/README.md")

    implementation_section = root_text.split("## Implementation status", 1)
    if len(implementation_section) != 2:
        errors.append("root README must contain an '## Implementation status' section")
    else:
        implementation_text = implementation_section[1].split("\n## ", 1)[0].lower()
        required_statements = (
            "foundational rust sada core is implemented",
            "49 feature modules remain specifications",
            "no python zyrix adapter",
            "no discord bot token",
        )
        for statement in required_statements:
            if statement not in implementation_text:
                errors.append(f"root README implementation status must state: {statement}")

    excluded_dirs = {".git", "node_modules", "target", "graphify-out"}
    markdown_files = sorted(
        path
        for path in ROOT.rglob("*.md")
        if not excluded_dirs.intersection(path.parts)
    )
    for path in markdown_files:
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(ROOT)
        if not text.strip():
            errors.append(f"empty Markdown file: {relative}")
        if not text.endswith("\n"):
            errors.append(f"missing final newline: {relative}")
        if any(line.rstrip("\r\n").endswith((" ", "\t")) for line in text.splitlines(keepends=True)):
            errors.append(f"trailing whitespace: {relative}")

        for match in INLINE_LINK.finditer(text):
            destination = match.group(1) or match.group(2) or ""
            parsed = urlsplit(destination)
            if parsed.scheme or parsed.netloc or not parsed.path:
                continue
            target = (path.parent / unquote(parsed.path)).resolve()
            if not target.exists():
                errors.append(f"broken local link in {relative}: {destination}")

    if errors:
        for error in errors:
            fail(error)
        return 1

    print(
        f"Repository validation passed: {len(indexed)} indexed and status-tracked feature modules; "
        f"{len(markdown_files)} non-empty Markdown files; local links resolve."
    )
    print("External URL availability is not checked by this script.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
