## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## Checklist

- [ ] `uv run ruff check . && uv run black --check . && uv run mypy src` are clean
- [ ] `uv run pytest --cov` passes; new code has happy-path, edge and error tests
- [ ] No secrets are logged, printed or written unencrypted
- [ ] Functions ≤ 20 lines, files ≤ 300 lines, no magic values
- [ ] README, `docs/` and `CHANGELOG.md` (Unreleased) are updated for user-visible changes
