# Contributing

Thanks for helping. Oyster handles CA keys, so the bar is "boring, explicit and tested".

## Set up

```bash
git clone https://github.com/abysss-io/Oyster-PKI.git && cd Oyster-PKI
uv sync                         # Python ≥ 3.10; creates .venv with the dev tools
uv run oyster --help
```

## Before you open a pull request

```bash
uv run ruff check .             # includes bandit (S) rules
uv run black --check .
uv run mypy src                 # strict
uv run pytest --cov             # coverage gate: 80 %
```

CI runs the same checks on Python 3.10 to 3.13.

## Code rules

- **Layers:** `domain/` is pure (no I/O). `features/<feature>/` holds the use cases. `cli/`, `tui/` and `gui/` are thin adapters with no crypto or business rules. The TUI and the GUI talk only to `facade/controller.py`.
- **Crypto:** use the `cryptography` package only. Never shell out to `openssl` in product code (tests may, for interop).
- **Secrets:** never log, print or persist passphrases. The only exception is a generated bundle password, which is shown once. Private keys are always written encrypted unless the user explicitly asks otherwise. Files are 0600 and directories 0700.
- **SQL:** stdlib `sqlite3` with `?` placeholders only.
- **Size:** functions ≤ 20 lines, files ≤ 300 lines, cyclomatic complexity ≤ 10.
- **No magic values:** add them to `domain/constants.py`.
- **Types:** full type hints; `mypy --strict` must stay clean.
- **Comments:** only where the *why* isn't obvious.

## Tests

- Every public function gets a happy path, an edge case and an error case.
- Structure tests as arrange, act, assert, with no shared state (use `tmp_path`).
- Integration tests use a real workspace (`tests/conftest.py::make_ws`), not mocks.
- Vault tests get a cheap scrypt cost automatically through the `_fast_kdf` fixture.

## Commits and branches

- Branches: `feature/…`, `fix/…`, `chore/…`, `docs/…`.
- Conventional commits: `feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`.
- User-visible changes go in `CHANGELOG.md` under *Unreleased*. Update the README or `docs/` when behaviour changes.

## Security issues

Please follow [SECURITY.md](SECURITY.md) and report privately.

## Contact

ABYSSS · [abysss.io](https://abysss.io) · [contact@abysss.io](mailto:contact@abysss.io)
