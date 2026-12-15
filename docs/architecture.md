# Architecture

Oyster is a single-user, offline Python application for Linux and Windows. The only network access is **Analyse → server**, an outbound TLS connection the user starts to read and check a remote certificate chain; nothing listens and nothing connects on its own. A CLI (Typer), a TUI (Textual) and a desktop app (Qt 6 via PySide6) sit on the same feature layer, which uses a pure domain core and an on-disk store.

```
cli/  ──────────┐              thin adapters: parse input, render output
tui/  ──┐       │
gui/  ──┴► facade/             controller + mixins shared by the TUI and the GUI
                ▼
features/                      use cases; file and DB I/O
  ca/ leaf/ export/ lifecycle/ config/ session/ inventory/ vault/ analyse/
        ▼
domain/                        pure logic, no I/O
  constants · models · keys · builder · extensions · policy · hierarchy · profiles · vault
  records · passwords · journal · inspect · lint
```

Dependencies only point down. `facade/` (controller, CA and vault actions, detail text, help topics) is the only thing the TUI and the GUI call. The domain layer is pure: X.509 building, key generation, validation rules and vault cryptography (`domain/vault.py`) touch no files.

## Feature modules

| Module | Responsibility |
|---|---|
| `features/ca` | Bootstrap (`init`), create CAs, default issuer, offline export/import |
| `features/leaf` | Plan (layered settings resolution) and issue server/client certificates, sign CSRs |
| `features/export` | Deploy folders, PKCS#12 bundles, PEM/DER, `INSTALL.md` |
| `features/lifecycle` | Renew, rekey, revoke + CRL, verify, doctor |
| `features/inventory` | Folder store (0700/0600, `O_NOFOLLOW` where the OS has it, atomic writes, shred), portable file lock (`flock` / `msvcrt.locking`), SQLite index, workspace |
| `features/session` | Passphrase resolution (cache → env → kernel keyring → prompt), unlock/lock |
| `features/vault` | `Vault` container (`EntryStore` over an `ObjectStore`), the vault registry (several vaults), sealing CA keys, records with attachments and history, the journal |
| `features/analyse` | Remote chain fetch (TLS, optional STARTTLS), local file parsing (PEM/DER/PKCS#7/PKCS#12/CSR), trust path building and RFC 5280 verification, the analysis report |
| `features/issuance.py` | `PassphraseProvider` port, unlocking CA keys (from the store or the vault), the common issue path |

## Key protection states

Each certificate records where its private key is:

| State | Meaning |
|---|---|
| `own` | `key.pem` in the store, encrypted with the CA's own passphrase |
| `vault` | Sealed in the encrypted vault (still PKCS#8-encrypted inside) |
| `offline` | Moved to removable media with `ca offline-export` |
| `issuer` | Leaf key encrypted with its issuing CA's passphrase |
| `none` | Leaf key stored unencrypted (`--no-encrypt-key`) |
| `external` | Key never seen (CSR signing) |

`issuance.unlock_key` is the single place that turns a record into a private key. For `vault` it opens the vault that holds the key (the `vault_keys` table; no row means `default`) through the same `PassphraseProvider`, using the reserved slot `:vault` for the default vault and `:vault:<name>` for the others. Those slot names can't collide with a CA, because `:` is not allowed in slugs.

## Store layout

```
<workspace>/
├── oyster.db                  SQLite: certificates, history, revocations, crl_numbers, vault_keys, audit (append-only)
├── oyster.toml presets.toml   workspace defaults and presets (TOML, values JSON-escaped)
├── root/ intermediate/ issuing/ leaves/server/ leaves/client/
│   └── <slug>/{cert.pem, key.pem, meta.json}
├── crl/<ca>.crl.pem
├── archive/<slug>/<serial>/   previous versions after renewal
├── exports/<slug>/            deploy folders and bundles
├── vault/                     the default vault, see docs/vault.md
└── vaults/<name>/             further vaults, same layout
```

The PEM folders are the source of truth for certificates. The database is an index that `doctor --fix` can rebuild from `meta.json`.

## Desktop app threading

The GUI runs each use case on a single background worker (`gui/runner.py`) so key generation and scrypt never freeze the window. Only one job runs at a time, and the window is disabled meanwhile. That is why the SQLite connection is opened with `check_same_thread=False`: it is shared, but never used concurrently. A `PassphraseNeeded` raised by the worker comes back to the UI thread, which prompts, caches the answer and re-runs the job. Every use case is safe to re-run after that exception, because it is raised before anything is written.

## Platforms

| Concern | Linux | Windows |
|---|---|---|
| Default workspace | `$XDG_DATA_HOME/oyster/default` | `%LOCALAPPDATA%\oyster\default` |
| File protection | 0700 directories, 0600 keys, `O_NOFOLLOW` | Per-user profile ACL; files opened `O_BINARY` |
| Vault write lock | `fcntl.flock` | `msvcrt.locking` |
| Passphrase cache across commands | Kernel keyring (`oyster unlock`) | None; the TUI and GUI cache for the session, scripts use env vars |
| Distribution | wheel, single-file CLI, desktop bundle + `install.sh` | Inno Setup installer, portable zip, single-file CLI |

## Secure defaults

What a new certificate gets when you pass no flags (`domain/profiles.py`, `features/export/bundles.py`). Defaults only affect new issuance; stored certificates, `oyster.toml` values and file formats are never rewritten. Workspace defaults (`oyster defaults set`) and flags override them.

| Setting | Default | Why |
|---|---|---|
| CA key (root, intermediate, issuing) | ECDSA P-384 | ~192-bit security, CNSA-style policies accept it, supported by every current OS, browser and TLS library; RSA-3072 stays available for RSA-only estates |
| Leaf key (server, client) | ECDSA P-256 | 128-bit, fastest handshakes and smallest certificates, universal browser/OS/device support |
| Signature hash | SHA-384 for CAs, SHA-256 for leaves | Matches the curve strength; SHA-1 and MD5 are not offered |
| Post-quantum (ML-DSA) | Opt-in only (`--pq` / profile) | Not yet trusted by browsers or OS stores; hybrid key exchange is offered separately for servers |
| Root validity | 20 years (7300 d) | Root is offline and rarely replaced; redistributing a root is the costly step |
| Intermediate validity | 10 years | Half the root, so rotation never outlives it |
| Issuing CA validity | 5 years | Online key; shorter exposure |
| Server validity | 397 days | At most 398 d: browsers and Apple platforms reject longer, even for private CAs |
| Client validity | 365 days | One yearly rotation limits the life of a lost laptop or phone; revocation is the backstop |
| Path length | root 2, intermediate 1, issuing 0 | Exactly the three-tier hierarchy Oyster builds; an issuing CA cannot mint further CAs |
| Key usage / EKU | CA: keyCertSign + cRLSign; servers serverAuth only; clients clientAuth only; keyEncipherment only for RSA | Least privilege; issuing CAs are separated by purpose |
| Private-key encryption | PKCS#8 `BestAvailableEncryption` (the strongest scheme the cryptography library offers) | Keys are never written unencrypted unless `--no-encrypt` |
| PKCS#12 bundle | AES-256-CBC, PBKDF2-SHA-256 (200 000 rounds), HMAC-SHA-256 | Legacy 3DES/SHA-1 is available as `--p12 legacy` for Android < 10, Windows < 10, Java 8 |
| CRL lifetime | 30 days | Short enough to propagate revocations, long enough for offline distribution |

The desktop app and the TUI preselect these values and label them "(recommended)".

## Design decisions

The main design decisions, in short:

- **ADR-001** Build our own toolkit instead of wrapping `openssl`.
- **ADR-002** Folder tree plus a SQLite index.
- **ADR-003** Typer CLI plus Textual TUI over one core.
- **ADR-004** PKCS#12 modern (AES-256/PBKDF2) by default, legacy (3DES) on request.
- **ADR-005** Encrypted keys always; offline root.
- **ADR-006** Python ≥ 3.10, stdlib `sqlite3`.
- **ADR-007** Quantum-safe ML-DSA hierarchies.
- **ADR-008** Minimal input, full control: flag → preset → workspace → role → built-in.
- **ADR-009** Encrypted certificate vault; root keys sealed by default.
- **ADR-010** Qt desktop app (PySide6) over the shared facade; Windows support with PyInstaller binaries.
- **ADR-011** One brand module (`brand.py`) feeds the CLI, TUI and desktop app: name, tagline, URLs and palette.
- **ADR-012** Vault unlock factors: split passphrase, key file, authenticator.
- **ADR-013** Several vaults per workspace and KeePassXC-style records, without changing the vault format id or header version.
- **ADR-014** Certificate analysis, with one user-initiated outbound connection as the only network access.

## Code rules

Functions ≤ 20 lines, files ≤ 300 lines, cyclomatic complexity ≤ 10, no magic values (they go in `domain/constants.py`), `mypy --strict`, `ruff` (including the bandit `S` rules) and `black`. See [CONTRIBUTING.md](../CONTRIBUTING.md).
