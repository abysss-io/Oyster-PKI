# Threat Model: Oyster

| Asset | Threat | Mitigation |
|---|---|---|
| Root/intermediate private keys | Disk theft, backup leak | PKCS#8 encrypted (passphrase required for CAs), 0600 files, 0700 store, offline export/removal of root key |
| Passphrases | Shoulder-surfing, shell history, logs | `getpass`/masked TUI input, env vars only for automation, never logged or stored |
| PKCS#12 bundles | Interception while carried to device | Password-protected (AES-256 modern by default), generated high-entropy passwords shown once |
| Issued cert inventory | Tampering with DB | Folder PEMs are source of truth; `doctor` reconciles; append-only audit table |
| Over-broad CA | Compromised issuing CA mints certs for any name | pathLen constraints, optional name constraints, EKU-scoped issuing CAs |
| Weak crypto choices | User selects weak params | Allowed set excludes < RSA 2048 and SHA-1; warnings for weak-but-allowed combos |
| Revoked client still trusted | Lost device | `revoke` + per-CA CRL generation for servers (`ssl_crl`) |
| Input injection | Malicious subject/SAN/profile values | pydantic validation; sqlite parameterized queries; slugs restricted to `[a-z0-9-]` (no path traversal) |
| Long-lived CA signatures | Future quantum forgery (Shor) | Optional ML-DSA (FIPS 204) parallel hierarchy via `--profile pq` / `--key ml-dsa-*` |
| Recorded TLS traffic | Harvest-now-decrypt-later | Install guide emits hybrid `X25519MLKEM768` key-exchange config (OpenSSL 3.5+) |
| Cached CA passphrase | Read by other users | Linux kernel *user* keyring (other UIDs cannot read it), TTL expiry, `oyster lock`; nothing written to disk |
| Env-var passphrases | Leak via process listing | Only readable by the same UID (`/proc/<pid>/environ`); intended for CI/scripts, interactive prompts preferred |
| Store files | Symlink planted to redirect a secret write | Files opened with `O_NOFOLLOW`; dirs forced to 0700 |
| Config/presets | TOML injection via names containing newlines/quotes | Values JSON-escaped on write; control characters rejected in config and X.509 subject fields |
| CSR signing | CSR asks for CA:TRUE or extra extensions | Only CN and SAN are taken from a CSR; extensions are rebuilt from the role profile |
| Index tampering | Parent loop causes hang | Chain walking detects loops and aborts with an error |
| Clipboard copy of generated secrets | Secret persists in clipboard history or leaks via OSC 52 to a hostile terminal | Copy is explicit (button), secret passed via stdin (not argv), user told to clear the clipboard; OSC 52 only reaches the terminal the user is already typing secrets into |
| Expired issuer | Silent issuance of unusable certs | Issuance from expired or revoked CAs is refused |
| Root CA key at rest | Theft of the store or a backup; offline guessing of the CA passphrase | Sealed in the vault by `init`: PKCS#8-encrypted key inside AES-256-GCM, data key wrapped by scrypt (n=2^17, r=8, p=1). An attacker needs both passphrases; the original file is overwritten before unlink |
| Vault ciphertext | Bit-flips, truncation, swapping objects between entries | AES-GCM tags; AAD binds vault id + object id; per-entry SHA-256 in the authenticated index; `oyster vault check` |
| Vault header | Downgrading KDF parameters to speed up guessing | KDF name, salt, n, r, p are in the AAD of the wrapped key; pydantic bounds (n ≥ 2^14, power of two) |
| Vault metadata | Entry names reveal what is stored | Names live only in the encrypted index; object files have random 128-bit ids |
| Concurrent vault writes | Two processes lose an entry or corrupt the index | Exclusive `flock` around read-modify-write; temp file + fsync + atomic rename |
| Vault passphrase | Same leaks as CA passphrases | Same resolution path (prompt, `OYSTER_VAULT_PASSPHRASE`, kernel keyring with TTL); separate `:vault` keyring slot cleared by `oyster lock` and `vault passwd` |
| Desktop app session | Passphrases left in a running app; secrets left on the clipboard | Asked for only when a key is needed; **Lock** (`Ctrl+L`) and quitting forget them; copied secrets are cleared from the clipboard after 45 s unless something else was copied since |
| Single vault passphrase | One insider, or one leaked passphrase, opens the vault | Optional split passphrase: Shamir M-of-N over GF(256), each share AES-256-GCM-wrapped under its custodian's own scrypt key; fewer than M shares reveal nothing |
| Passphrase phished or guessed | The passphrase alone opens a copied vault | Optional key file: 32 random bytes mixed into the HKDF-SHA256 key that wraps the data key, so a copy of the vault plus the passphrase is not enough |
| Factor stripping | Editing `vault.json` to drop the key-file, split or authenticator requirement | The factor configuration is part of the AES-GCM AAD of the wrapped data key; any change makes the unlock fail (or the header invalid) |
| Desktop app concurrency | Two operations writing the store at once from the UI | One background job at a time, with the window disabled while it runs; the vault keeps its own exclusive file lock |
| Windows store files | No POSIX modes; another local account reads keys | Workspace under `%LOCALAPPDATA%` (per-user profile ACL); keys are PKCS#8-encrypted and the root key is sealed in the vault, so file access alone does not expose them |
| Several vaults | Opening the password vault exposes a root CA key, or one passphrase opens every root | Each vault has its own data key, passphrase, unlock factors, session slot (`:vault:<name>`) and journal; a sealed key records which vault holds it, and only that vault is opened to sign |
| Record history and attachments | Old passwords or files kept after an edit or removal | Every version and attachment is its own AES-256-GCM object; history is capped at 10 versions and unreferenced objects are overwritten and deleted on the next write |
| Vault journal | The journal leaks secrets or can be edited to hide a change | It stores only action, entry name, time and non-secret detail, encrypted and authenticated with the data key (AAD `…/journal`); capped at 2000 events |
| Record URLs | A stored URL launches a local program or file | The desktop app opens only `http` and `https` URLs |
| Analyse (remote) | Oyster used as a scanner or made to connect somewhere unexpected | Outbound only and never automatic. Every connection goes to the host the user typed: two to read and verify the chain, one per TLS version for the protocol scan, one per cipher group with `--deep` (8 in all), one `HEAD /` for HSTS (port 443 or HTTP ALPN only; `--no-http` skips it). 10 s timeout for the chain, 5 s per probe, at most 12 certificates and 16 KiB of HTTP headers read |
| Analyse (revocation) | A certificate's OCSP/CRL URL used to reach a local file, an internal service or exhaust memory | Off unless `--revocation` / *Check revocation* is chosen. Only `http` and `https` URLs, also after redirects; OCSP answers capped at 64 KiB and CRLs at 10 MiB, 10 s timeout. An OCSP answer counts only if signed by the issuer or a delegated responder with id-kp-OCSPSigning, for the right serial, and fresh (5 min skew); a CRL only if signed by the issuer and current. Anything else is *unverified*, never *good* |
| Analyse (grade) | A server rated better than it is because a check could not run here | Probes the local OpenSSL cannot offer (e.g. RC4, export, TLS 1.0 under a strict crypto policy) are *not tested*, counted next to the grade, and never count as a pass |
| Vault backups | A backup leaks secrets, or a crafted backup writes outside the workspace or swaps in a forged vault | The copy is the encrypted vault files only (0600, created with `O_EXCL`); it opens only with the vault's passphrase and factors. Restore never extracts with `tarfile`: names must match the vault layout (no `..`, absolute paths or links), sizes and member count are capped, every file must match the manifest's SHA-256, and it goes into a new folder only. A forged vault would need the data key to pass the AES-GCM checks on unlock |
| Certificate notes | Notes leak into logs | Notes live only in the workspace database; the audit log records that a note was set or cleared, never its text |
| Untrusted text in the UIs | A certificate field, server answer, OCSP/CRL URL or note containing HTML or Rich/Textual markup changes what is displayed or loads a resource | Shown as plain text everywhere: Rich markup escaped in the CLI, Qt labels, chips and message boxes forced to `PlainText`, note tooltips HTML-escaped, Textual widgets and every notification with `markup=False`. Host names and SNI with spaces or control characters are refused before any request is built |
| Analyse (hostile server or file) | Malformed certificates, huge files or STARTTLS banners exhaust memory or crash the parser | Parsing by `cryptography` (Rust); files over 4 MiB are refused; STARTTLS lines are read up to 4 KiB; any parse error becomes a finding or a one-line error |
| Analyse (trust result) | A broken chain reported as fine | Two independent verdicts: the path built from signatures to a trusted anchor, checked by `cryptography`'s RFC 5280 / CA/B verifier, and the platform TLS stack's own verification; a disagreement is shown as a warning |
| Downloaded binaries | Tampered installer or archive | Built only in GitHub Actions from the tagged commit; Windows binaries Authenticode-signed and timestamped once signing is enabled; a Sigstore build-provenance attestation and a `SHA256SUMS` entry for every file |

## Residual risks
- Analyse reads the system trust store as the OS provides it; a tampered store (an extra root added by malware or an employer proxy) makes a chain look trusted. The report names the anchor and its source.
- Analyse reveals the target host to the network path and DNS like any client connection. With revocation checking on, the CA's OCSP responder or CRL host also learns which certificate was checked (OCSP requests are not signed or nonced; the CertID uses SHA-1 as RFC 5019 responders expect).
- The protocol and cipher probes are ordinary handshakes; an IDS may still flag them as a scan. Stapled OCSP responses and the key-exchange group are not visible through Python's `ssl` module and are not reported.
- Vault rollback: restoring an older `index.bin` together with its objects is not detected (no monotonic counter). Back up and restore the workspace as a whole.
- Secrets decrypted from the vault live in Python memory, which can't be reliably zeroed; a process memory dump during use exposes them.
- `vault put --shred` and sealing overwrite the original once before unlinking. On SSDs, copy-on-write filesystems and snapshots the old blocks may survive.
- With `oyster init` in a non-interactive shell and no `OYSTER_VAULT_PASSPHRASE`, the vault reuses the CA passphrase. Change it with `oyster vault passwd`.
- `offline-export` deletes the root key with `unlink`; on SSDs this is not a secure wipe. Use full-disk encryption on the CA host.
- Leaf keys protected with the issuing CA passphrase share its fate: compromise of that passphrase exposes stored leaf keys.
- Linux binaries and Python packages carry provenance attestations, not a publisher signature; verify them with `gh attestation verify`. Windows has no kernel keyring, so `unlock` is unavailable there and `O_NOFOLLOW` symlink protection does not apply (creating symlinks needs elevated rights or developer mode).
- The desktop app keeps passphrases in process memory for the session (like the TUI). Lock it before leaving the machine unattended.
- The authenticator (TOTP) check is enforced by Oyster, not by encryption: its secret is sealed with the data key, so someone who already has the passphrase, the key file and a modified client can skip it. Recovery codes are stored as SHA-256 hashes and are consumed on use. A cached session (in memory or the kernel keyring) does not ask for a fresh code until it is locked.
- Losing the key file, or more than N − M custodians, makes the vault unrecoverable by design.
- Generated passwords are shown once on the terminal (shoulder-surfing, scrollback); batch sheets are 0600 files that must be deleted after delivery.

## Verification (2026-12-27, 0.9.0 and the unreleased desktop changes)
- `ruff` incl. bandit rules (S), `mypy --strict`: clean. `pip-audit` on runtime deps: no known vulnerabilities.
- Tests cover: wrong passphrase leaves no partial state, TOML injection, symlink refusal, control characters, expired issuer, chain loop, name-constraint violations, revoked client rejected in a real TLS handshake via CRL.
