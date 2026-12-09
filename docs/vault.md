# Certificate vault

<img src="assets/vault.svg" alt="Vault crypto: passphrase → scrypt → unwrap a random 256-bit data key → AES-256-GCM index and objects" width="100%">

Oyster keeps a vault in every workspace. It is where root CA keys live, and you can store any other sensitive file or secret in it: exported `.p12` bundles, `passwords.csv` sheets from batch runs, API tokens, SSH keys, recovery codes.

## What happens during `oyster init`

1. The CA hierarchy is created as before (root → intermediate → server CA + client CA).
2. A vault is created in `<workspace>/vault/` with the **vault passphrase**. You can press Enter to reuse the CA passphrase, but a different one is better (see [Two passphrases](#two-passphrases)).
3. Each root CA key is **sealed**. The PKCS#8-encrypted `key.pem` is copied into the vault and read back to check it, then the file is overwritten with random bytes and deleted. The index records the key protection as `vault`.

Pass `--no-vault` to skip this. You can create the vault later with `oyster vault init`.

The sealed root keeps working. When it has to sign something (a new intermediate, a CRL, renewal), Oyster asks for the vault passphrase, decrypts the key in memory and never writes it to disk.

## Commands

| Command | What it does |
|---|---|
| `oyster vault status` | Shows the path, cipher, KDF parameters, sealed CAs and what unlocking needs. Doesn't need the passphrase. |
| `oyster vault list` | Lists entries: name, kind (`ca-key`, `file`, `secret`), size, date, original path. |
| `oyster vault put FILE [--name NAME] [--shred]` | Encrypts a file. `--shred` overwrites and deletes the original once the copy is verified. |
| `oyster vault put-secret NAME` | Stores a text secret. It is prompted twice, or read from stdin when piped. |
| `oyster vault get NAME --to PATH` | Decrypts to a file (mode 0600). Refuses to overwrite unless you pass `--force`. |
| `oyster vault get NAME --stdout` | Decrypts to stdout for piping (`… --stdout \| ssh-add -`). |
| `oyster vault rm NAME` | Removes an entry and overwrites its ciphertext. A live sealed CA key is refused; use `unseal`. |
| `oyster vault seal CA… \| --roots` | Seals CA keys. Any CA can be sealed, not only roots. |
| `oyster vault unseal CA` | Restores the key to the store as an encrypted `key.pem`. |
| `oyster vault check` | Decrypts every entry and compares its SHA-256. It also reports missing and orphan objects. |
| `oyster vault passwd` | Changes the vault passphrase (also turns a split vault back into one passphrase). Only the data key is re-wrapped, which takes about a second. |
| `oyster vault split -c alice -c bob -c carol -t 2` | Splits the passphrase between custodians; each types their own. See [Unlock factors](#unlock-factors). |
| `oyster vault key-file add /media/usb/vault.oysterkey` | Creates a key file and requires it from now on. `vault key-file remove` stops requiring it. |
| `oyster vault totp enable` | Pairs an authenticator app and prints eight one-time recovery codes. `vault totp disable` asks for a current code. |
| `oyster vault unlock --ttl 15m` | Caches the vault passphrase in the Linux kernel keyring. `oyster lock` forgets it. |
| `oyster vault init [--no-seal-roots]` | Creates the vault for a workspace that was set up with `--no-vault`. |

Entry names may contain letters, digits, `._@+-` and `/` for grouping, for example `bundles/alice.p12` or `ci/deploy-token`. The `ca-key/` prefix is reserved for sealed CA keys.

### Interaction with other commands

| Command | Behaviour with a sealed key |
|---|---|
| `server`, `client`, `ca create-*`, `crl generate`, `revoke` | Read the issuing key from the vault when that CA is sealed. |
| `renew <ca> --rekey` | Stores the new key in the vault and archives the old one as `ca-key/<slug>@<old-serial>`. |
| `unlock` | Also unlocks the vault and caches both passphrases for the TTL. |
| `ca offline-export <ca> --to /media/usb` | Moves the key straight from the vault onto the media. |
| `ca offline-import` | Restores the key and seals it again when a vault exists. |
| `doctor` | Reports a sealed CA whose vault is missing, or a leftover `key.pem` next to a sealed key. |
| TUI | **Certificate vault** (`v` on the home screen) unlocks, lists, checks and seals roots. **Browse → Seal/unseal** (`l`) toggles the selected CA. |

## Two passphrases

The vault wraps keys that are already encrypted:

```
vault passphrase ─scrypt→ data key ─AES-256-GCM→ entry: PKCS#8 key ─CA passphrase→ private key
```

With different passphrases, someone who learns your CA passphrase (shoulder-surfing, a leaked `OYSTER_ISSUER_PASSPHRASE`) still can't use the root key without the vault passphrase, and the reverse is also true. With the same passphrase, you still get tamper detection, hidden metadata and a slow, memory-hard KDF in front of the key.

Non-interactive `oyster init` without `OYSTER_VAULT_PASSPHRASE` reuses the CA passphrase. Change it afterwards with `oyster vault passwd`.

## Unlock factors

By default one passphrase opens the vault. Three optional factors make it harder to open, and can be combined. Set them up in the desktop app (**Settings → Vault security**) or with the CLI commands above. Every change re-wraps only the data key; entries are not re-encrypted.

| Factor | What it protects against | How it works |
|---|---|---|
| **Split passphrase** (M-of-N custodians) | One person, or one leaked passphrase, opening the vault alone | A random 256-bit secret is split with Shamir's secret sharing over GF(256) into N shares (2–16). Each share is encrypted with AES-256-GCM under a key derived from that custodian's own passphrase (scrypt, own salt). Any M shares rebuild the secret; fewer reveal nothing about it. |
| **Key file** (something you have) | A stolen or guessed passphrase alone | 32 random bytes in a small text file (`.oysterkey`, mode 0600). They are mixed into the key that wraps the data key, so without the file the vault cannot be decrypted. Keep it on removable media, and keep a backup: a lost key file cannot be rebuilt. Oyster refuses to write it inside the workspace. |
| **Authenticator** (TOTP, RFC 6238) | Someone who has the passphrase and key file, but not your phone | Six-digit codes, 30-second steps, SHA-1 (what every authenticator app supports). Eight single-use recovery codes are shown once. |

The key that wraps the data key is `HKDF-SHA256(passphrase-or-combined-secret ‖ key-file secret)`, with the vault ID as salt. The configured factors (threshold, custodian list, key-file ID, authenticator on or off) are bound into the authenticated data of the wrapped key, so removing a factor from `vault.json` makes the vault fail to open instead of weakening it.

**What the authenticator does and does not do.** Its secret is stored inside the vault header, encrypted with the data key. Oyster checks the code before it hands out the unlocked vault, which stops anyone using the app or the CLI with only the passphrase and key file. It is an app-enforced check, not encryption: someone with the passphrase, the key file and their own code to decrypt `vault.json` can skip it. The split passphrase and the key file are cryptographic.

**Sessions.** After a factor unlock, the derived key is cached for the session (and, with `oyster vault unlock`, in the Linux kernel keyring for the TTL), so you are not asked again until you lock. A cached session does not ask for a new authenticator code.

**Scripts.** `OYSTER_VAULT_PASSPHRASE` and `OYSTER_VAULT_KEY_FILE` (a path) unlock a passphrase vault with a key file non-interactively. Split vaults and authenticator codes always need a person at a terminal or in the desktop app.

A vault without factors keeps the version 1 header format. Turning on any factor writes a version 2 header, which older Oyster releases cannot open.

## Format

```
vault/
├── vault.json              header: format, version, vault id, KDF params, wrapped data key (0600)
├── index.bin               AES-256-GCM: entry names → {object id, kind, size, sha256, created, origin}
├── objects/<id>.bin        AES-256-GCM: one per entry, random 128-bit id (0600, dir 0700)
└── .lock                   flock target for writers
```

| Element | Construction |
|---|---|
| Key derivation | scrypt, n = 2¹⁷, r = 8, p = 1 (128 MiB, about 1 s), 16-byte random salt |
| Data key | 32 random bytes, wrapped with AES-256-GCM under the scrypt output |
| Header AAD | `oyster-vault/1/<vault id>/scrypt/<salt>/<n>/<r>/<p>`, so the KDF can't be downgraded |
| Index AAD | `oyster-vault/<vault id>/index` |
| Object AAD | `oyster-vault/<vault id>/object/<object id>`, so objects can't be swapped or moved between vaults |
| Nonces | 96-bit random per encryption; a fresh nonce on every write |
| Integrity | The GCM tag on each blob, plus the SHA-256 of the plaintext in the authenticated index |
| Writes | Temp file (`O_EXCL \| O_NOFOLLOW`), `fsync`, atomic `rename`, under an exclusive `flock` |
| Validation | The header and index are parsed with pydantic. Unknown fields, a KDF other than scrypt, and n outside 2¹⁴–2²² or not a power of two are rejected. |

All cryptography comes from the `cryptography` package. Nothing shells out to `openssl`.

## Backups

- Run `oyster vault check` first.
- Back up the **whole workspace** as one archive: `tar czf oyster-backup.tgz -C ~/.local/share oyster`. The vault is encrypted at rest, but the PEM tree next to it holds certificates and (encrypted) leaf keys.
- Keep the vault passphrase somewhere other than the backup. It can't be recovered, and without it sealed keys are gone.
- With a key file, back it up separately (a second USB stick in a safe). With an authenticator, store the recovery codes offline. With a split passphrase, losing more than N − M custodians locks the vault for good.
- Restore by extracting the whole archive, then run `oyster doctor` and `oyster vault check`.

## Limits

- **Rollback isn't detected.** If someone restores an older `index.bin` together with its objects, the vault opens normally and shows the old state. Treat backups as sensitive.
- **Memory.** Decrypted secrets live in Python memory, which can't be reliably zeroed.
- **Shredding is best effort.** SSDs, copy-on-write filesystems (btrfs, ZFS) and snapshots can keep old blocks. Use full-disk encryption on the CA host.
- **Size.** Entries are limited to 64 MiB each. The vault is meant for keys and secrets, not bulk storage.

See also the [threat model](threat-model.md).
