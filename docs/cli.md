# CLI reference

Run `oyster <command> --help` for the authoritative list of options. Commands are grouped the way `oyster --help` shows them.

## Global options

| Option | Meaning |
|---|---|
| `--store PATH` | Workspace directory (env `OYSTER_STORE`). Default `~/.local/share/oyster/default` on Linux, `%LOCALAPPDATA%\oyster\default` on Windows |
| `-y`, `--yes` | Never prompt: accept defaults and skip confirmations |
| `--install-completion` | Install tab completion for bash, zsh, fish or PowerShell |
| `--version` | Print the version |

## Everyday

| Command | Purpose |
|---|---|
| `init [--org --country --profile classical\|pq\|both --permit-dns D --no-intermediate --crl-url URL --key ALGO --separate-root-passphrase --no-vault]` | Create the workspace, the whole CA hierarchy and the vault |
| `server NAME… [--issuer --preset --key --pq --hash --days --slug --org --ou --country --locality --no-encrypt-key --encrypt-export --pq-kex --dry-run]` | Issue a TLS server certificate and write a deploy folder |
| `client IDENTITY… [… --p12 modern\|legacy --password-prompt --password-length N --from users.csv]` | Issue an mTLS client certificate and export a `.p12` (or PEM for ML-DSA) |
| `list [--tree]` | All certificates, or the hierarchy as a tree |
| `expiry [--days N]` | What expires within N days (default 30); exit code 3 if anything does |
| `renew [SLUG] [--expiring 30d] [--rekey] [--days N]` | Renew one certificate, or every one that is due |
| `revoke SLUG [--reason R] [--no-crl]` | Revoke and regenerate the issuer's CRL |
| `unlock [--ttl 15m] [--ca SLUG]` | Cache the CA (and vault) passphrase in the kernel keyring (Linux only) |
| `vault …` | Encrypted vault and password manager, see below |
| `vaults list\|create NAME\|delete NAME` | Several independent vaults per workspace |
| `analyse url ADDRESS [-p PORT --starttls smtp\|imap\|pop3\|ftp\|postgres --sni NAME --no-system --json -d]` | Connect to a server (outbound, on request), fetch its chain and check it; exit code 1 on problems |
| `analyse file PATH [--host NAME --password --json -d]` | Analyse a PEM, DER, PKCS#7, PKCS#12 or CSR file offline; a key in the file is matched against the leaf |
| `tui` | Terminal UI |
| `gui` | Desktop app (needs the `gui` extra; also installed as `oyster-gui`) |

### `vault`

Every `vault` command takes `--vault/-V NAME` to work on another vault than `default`.

| Command | Purpose |
|---|---|
| `vault init [--no-seal-roots]` | Create the vault (`init` already does this) |
| `vault status` | Path, cipher, KDF parameters, sealed CAs and unlock factors; no passphrase needed |
| `vault list` | List entries |
| `vault put FILE [--name NAME] [--shred]` | Encrypt a file; `--shred` wipes the original |
| `vault put-secret NAME` | Store a text secret (prompted, or from stdin) |
| `vault get NAME (--to PATH \| --stdout) [--force]` | Decrypt to a 0600 file or to stdout |
| `vault rm NAME` | Delete an entry |
| `vault seal (CA… \| --roots)` | Move CA keys into the vault |
| `vault unseal CA` | Restore a CA key to the store |
| `vault check` | Verify every entry; exit code 1 on any problem |
| `vault passwd` | Change the vault passphrase (or turn a split vault back into one) |
| `vault split -c NAME… -t M` | Split the passphrase: any M of the named custodians unlock together |
| `vault key-file add PATH` / `vault key-file remove` | Require a key file (something you have), or stop requiring it |
| `vault totp enable` / `vault totp disable` | Require an authenticator code; prints one-time recovery codes |
| `vault unlock [--ttl 15m]` | Cache only the vault passphrase (Linux only) |
| `vault record add NAME [-u --url --notes -t TAG --field K=V --secret-field K=V --otp SECRET\|URI --expires DATE -g --length N]` | Add a record; the password is prompted, piped, or generated with `-g` |
| `vault record edit NAME [same options, --rename NEW, --password]` | Change a record; the old version goes into its history |
| `vault record show NAME [--reveal]` · `record password NAME` · `record otp NAME` | Show a record, print only its password, or its current one-time code |
| `vault record attach NAME FILE` · `detach NAME FILE` · `save-attachment NAME FILE PATH` | Files inside a record |
| `vault record history NAME` · `record restore NAME NUMBER` | Saved versions, and bringing one back |
| `vault search QUERY` | Match name, username, URL and tags |
| `vault log [-n N]` | The encrypted change journal |
| `vault generate [-l N --no-symbols --no-digits --allow-ambiguous]` | Generate a password and show its strength |
| `vault expired` | Records past their expiry date |

## Manage

| Command | Purpose |
|---|---|
| `show SLUG [--pem]` | Details: subject, issuer, SANs, validity, key storage, fingerprint |
| `verify SLUG` | Verify the chain: signatures, validity, constraints, revocation |
| `lock` | Forget every cached passphrase, including the vault's |
| `use CA` | Make a server- or client-issuing CA the default issuer |
| `doctor [--fix]` | Check that the files, the index and the vault agree; `--fix` re-indexes orphan folders |
| `audit [--limit N]` | Show the append-only audit log |
| `algorithms` | Compare algorithms, hashes and bundle formats (pearl ratings) |
| `preset save NAME [--key --hash --days --p12 --issuer --org --ou --country]` · `preset list` · `preset delete NAME` | Named option sets for `--preset` |
| `defaults show` · `defaults set KEY VALUE` · `defaults unset KEY` | Workspace defaults |

## Advanced

| Command | Purpose |
|---|---|
| `ca add-hierarchy NAME [--profile] [--permit-dns]` | Another root → intermediate → server/client CA chain; the new root is sealed when a vault exists |
| `ca create-root --name N [--key --hash --days --path-len --slug]` | Stand-alone root (sealed when a vault exists) |
| `ca create-intermediate --name N --issuer CA [--permit-dns …]` | Intermediate CA |
| `ca create-issuing --name N --issuer CA --kind server\|client` | Issuing CA (path length 0, EKU-scoped) |
| `ca offline-export CA --to DIR` | Move a CA key from the store or the vault onto removable media |
| `ca offline-import CA KEYFILE` | Bring it back (it is sealed again when a vault exists) |
| `leaf issue-server` · `leaf issue-client` | Issue without exporting |
| `leaf sign-csr REQUEST.csr` | Sign an external CSR; only CN and SANs are taken from it |
| `export pem\|der\|ca-bundle\|p12\|server SLUG` | Export again in other formats; `p12` sets a new password |
| `crl generate CA` | Regenerate a CRL |

## Algorithms

`--key rsa-2048 | rsa-3072 | rsa-4096 | ec-p256 | ec-p384 | ec-p521 | ed25519 | ed448 | ml-dsa-44 | ml-dsa-65 | ml-dsa-87`
`--hash sha256 | sha384 | sha512` (ignored for Ed25519, Ed448 and ML-DSA, whose hash is built in)
`--pq` is a shortcut for `--key ml-dsa-65`. `--pq-kex` adds hybrid `X25519MLKEM768` key-exchange settings to `INSTALL.md`.

## Environment variables

| Variable | Used for |
|---|---|
| `OYSTER_STORE` | Workspace directory |
| `OYSTER_PASSPHRASE` | Passphrase for **new** CAs (`init`, `ca create-*`, `ca add-hierarchy`) |
| `OYSTER_ISSUER_PASSPHRASE` | Unlocks **existing** CAs |
| `OYSTER_VAULT_PASSPHRASE` | Creates or unlocks the vault |
| `OYSTER_VAULT_KEY_FILE` | Path to the vault key file, when the vault requires one |
| `OYSTER_P12_PASSWORD` | Bundle password instead of a generated one |

Interactive prompts are preferred. Environment variables are readable by the same user (`/proc/<pid>/environ` on Linux) and are meant for CI and scripts. On Windows, where there is no kernel keyring, they are the way to avoid repeated prompts in scripts.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error (one line on stderr) or a failed check |
| 3 | `expiry`: at least one certificate is due |
