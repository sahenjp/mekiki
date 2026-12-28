import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))

import extract_changelog  # noqa: E402

SAMPLE = """# Changelog

## [Unreleased]

### Added

- Unreleased feature.

## 2026.12.8

### Added

- Feature A.

### Fixed

- Fix B.

## [2026.12.7] - 2026-12-14

### Changed

- Change C.

## 2026.12.6

### Fixed

- Fix D.
"""


class ExtractChangelogTest(unittest.TestCase):
    def test_fenced_headings_are_literal(self):
        for fence in ("```", "~~~"):
            example = f"{fence}md\n## 1.2.3\n## other\n{fence}"
            text = f"{example}\n## 1.2.3\nstart\n{example}\nend\n## older\n"
            self.assertEqual(extract_changelog.extract_section(text, "1.2.3"),
                             f"start\n{example}\nend\n")

    def test_extracts_version_with_v_prefix(self) -> None:
        body = extract_changelog.extract_section(SAMPLE, "v2026.12.8")
        self.assertEqual(
            body,
            "### Added\n\n- Feature A.\n\n### Fixed\n\n- Fix B.\n",
        )

    def test_extracts_bracketed_heading_with_date(self) -> None:
        body = extract_changelog.extract_section(SAMPLE, "2026.12.7")
        self.assertEqual(body, "### Changed\n\n- Change C.\n")

    def test_extracts_last_section(self) -> None:
        body = extract_changelog.extract_section(SAMPLE, "v2026.12.6")
        self.assertEqual(body, "### Fixed\n\n- Fix D.\n")

    def test_missing_section_returns_none(self) -> None:
        self.assertIsNone(extract_changelog.extract_section(SAMPLE, "v2099.1.0"))

    def test_does_not_partial_match_prefix(self) -> None:
        self.assertIsNone(extract_changelog.extract_section(SAMPLE, "v2026.12"))

    def test_cli_allow_missing_writes_empty_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            changelog = pathlib.Path(tmp) / "CHANGELOG.md"
            out = pathlib.Path(tmp) / "notes.md"
            changelog.write_text(SAMPLE, encoding="utf-8")
            rc = extract_changelog.main(
                [str(changelog), "v2099.1.0", "--output", str(out), "--allow-missing"]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out.read_text(encoding="utf-8"), "")

    def test_cli_missing_without_flag_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            changelog = pathlib.Path(tmp) / "CHANGELOG.md"
            changelog.write_text(SAMPLE, encoding="utf-8")
            rc = extract_changelog.main([str(changelog), "v2099.1.0"])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
