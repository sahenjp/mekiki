## Why

<!-- What problem does this change solve? Link the issue if one exists. -->

## Changes

<!-- What did you change, and why this approach? -->

## Verification

<!-- Check every item that applies. CI runs these too, but run them locally first. -->

- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes
- [ ] `cargo test` passes
- [ ] `python -m unittest discover -s tests -p "test_*.py" -v` passes (bridge changes)
- [ ] `README.md`, `README.en.md`, and `CHANGELOG.md` updated when user-facing behavior changed
- [ ] No local paths, secrets, or Unicode en/em dashes in changed files (hygiene check)

## Notes

<!-- Anything reviewers should know: breaking changes, migration steps, follow-ups. -->
