#!/usr/bin/env python3
"""Extract a version section from CHANGELOG.md for GitHub release notes."""

from __future__ import annotations

import argparse
import pathlib
import re
import sys


def extract_section(changelog_text: str, version_or_tag: str) -> str | None:
    """Return the stripped body for the matching Keep a Changelog heading."""
    version = version_or_tag.strip()
    if version.startswith("v"):
        version = version[1:]
    if not version:
        return None

    escaped = re.escape(version)
    heading_re = re.compile(
        rf"^##[ \t]+(?:\[{escaped}\]|{escaped})(?:[ \t]+.*)?$",
        re.MULTILINE,
    )
    match = heading_re.search(changelog_text)
    if match is None:
        return None

    start = match.end()
    next_heading = re.search(r"^##\s+", changelog_text[start:], re.MULTILINE)
    end = start + next_heading.start() if next_heading else len(changelog_text)
    body = changelog_text[start:end].strip()
    return body + "\n" if body else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("changelog", type=pathlib.Path, help="Path to CHANGELOG.md")
    parser.add_argument("version", help="Release tag or version (e.g. v2026.12.8)")
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        help="Write extracted notes to this file instead of stdout",
    )
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help="Exit 0 and write empty output when the section is absent",
    )
    args = parser.parse_args(argv)

    text = args.changelog.read_text(encoding="utf-8")
    body = extract_section(text, args.version)

    if body is None:
        if args.allow_missing:
            if args.output is not None:
                args.output.write_text("", encoding="utf-8")
            return 0
        print(
            f"error: no changelog section found for {args.version!r} in {args.changelog}",
            file=sys.stderr,
        )
        return 1

    if args.output is not None:
        args.output.write_text(body, encoding="utf-8")
    else:
        sys.stdout.write(body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
