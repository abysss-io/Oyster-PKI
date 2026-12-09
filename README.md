<div align="center">

<img src="docs/assets/banner.svg" alt="Oyster: Zero-Trust PKI, private CA and mTLS manager with an encrypted vault, by ABYSSS" width="100%">

# Oyster — Zero-Trust PKI, Private CA &amp; mTLS Manager with Encrypted Vault

<p>
  <a href="https://github.com/abysss-io/Oyster-PKI/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/abysss-io/Oyster-PKI/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/abysss-io/Oyster-PKI/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/abysss-io/Oyster-PKI?color=A78BFA"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-67E8F9?logo=python&logoColor=white">
  <img alt="Linux and Windows" src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-A78BFA">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-F59E0B"></a>
  <img alt="mypy strict" src="https://img.shields.io/badge/types-mypy%20strict-6D28D9">
  <a href="https://abysss.io/tools"><img alt="Website: abysss.io/tools" src="https://img.shields.io/badge/website-abysss.io%2Ftools-0EA5E9"></a>
</p>

**Oyster is an open-source, offline PKI toolkit: run your own private certificate authority (CA) and issue TLS server and mTLS client certificates for zero-trust networks.**<br>
Root CA → intermediate → issuing CAs → server and client certificates, with the root key sealed in an AES-256-GCM vault.
CLI, terminal UI and desktop app for Linux and Windows. No daemon, no network, no cloud.

[Website](https://abysss.io/tools) ·
[Use cases](#use-cases) ·
[Install](#install) ·
[Quick start](#quick-start) ·
[Desktop app](#desktop-app) ·
[Vault](#the-certificate-vault) ·
[Docs](#documentation) ·
[Security](SECURITY.md) ·
[Contributing](CONTRIBUTING.md)

<sub>An open-source project by <a href="https://abysss.io"><b>ABYSSS</b></a> · product page and downloads at <a href="https://abysss.io/tools">abysss.io/tools</a> · <a href="mailto:contact@abysss.io">contact@abysss.io</a></sub>

</div>

---

## Why Oyster

Zero-trust networking means every service and every client proves its identity with a certificate: mutual TLS (mTLS) instead of network location. That needs a private PKI, and running one usually means a pile of `openssl` one-liners, a root key in a home directory and a spreadsheet of expiry dates. Oyster replaces that with one tool that does the right thing by default. Like its namesake, it keeps what matters (your root key) sealed inside a hard shell:

| | |
|---|---|
| 🛡️ **Vault by default** | `oyster init` seals the root CA key in an AES-256-GCM vault behind an scrypt-hardened passphrase. Bundles, password sheets and API tokens can go in too. |
| 🔐 **Split passphrase and MFA** | Optionally require any M of N custodians (Shamir secret sharing), a key file on removable media, and an authenticator code to open the vault. |
| ⚡ **Two commands for daily work** | `oyster server api.lan 10.0.0.5` and `oyster client alice@lan` issue and export in one step: deploy folder with `INSTALL.md`, or a password-protected `.p12`. |
| 🧭 **Correct PKI out of the box** | Path lengths, name constraints, EKU-scoped issuing CAs, CRLs, chain verification, and refusal to issue from expired or revoked CAs. |
| 🔮 **Quantum-safe when you want it** | ML-DSA (FIPS 204) certificates and hybrid `X25519MLKEM768` TLS snippets, side by side with classical ECDSA. |
| 🖥️ **CLI, TUI and desktop app** | Scriptable CLI with tab completion, a terminal UI, and a Qt desktop app for Linux and Windows. All three share one core. |
| 📴 **Offline** | No server, no telemetry, no network access. Copy files to servers and devices yourself. |

<div align="center">
<img src="docs/assets/hierarchy.svg" alt="Hierarchy: the root CA lives in the encrypted vault and signs an intermediate, which signs a server CA and a client CA. They issue server certificates and mTLS client bundles." width="88%">
</div>

## Use cases

Oyster is for teams and individuals who need certificates they control, for systems that never face the public internet, or that must not depend on a public CA.

| You want to… | With Oyster |
|---|---|
| **Secure service-to-service traffic with mTLS** (microservices, APIs, message brokers, databases) | Issue a server certificate per service and a client certificate per caller from separate issuing CAs, so a client certificate can never be used as a server identity. Deploy folders include `fullchain.pem`, `key.pem` and install notes with nginx and Apache examples. |
| **Replace VPN or IP allow-lists with zero-trust device access** | Give each laptop, phone or user a password-protected `.p12` client certificate. Revoke one device without touching the rest; the CRL is regenerated automatically. |
| **Run TLS on an internal network, homelab or air-gapped site** | Issue certificates for `*.lan` names and private IPs that public CAs refuse. Everything works offline; the root can live on removable media (`ca offline-export`). |
| **Provide certificates for IoT, OT and lab devices** | Bulk-issue from a CSV, sign CSRs generated on the device, choose RSA for old firmware or ECDSA for modern stacks. |
| **Prepare for post-quantum cryptography** | Build an ML-DSA (FIPS 204) hierarchy next to the classical one and test hybrid `X25519MLKEM768` TLS without changing production. |
| **Keep PKI secrets out of home directories and spreadsheets** | The root key, bundles, password sheets and API tokens live in an encrypted vault that can require several custodians, a key file and an authenticator code. |
| **Never miss an expiry** | `oyster expiry` exits non-zero when something is due (cron- and CI-friendly); `oyster renew --expiring 30d` renews in bulk; the dashboard lists what expires soon. |

Oyster is **not** a public CA, an ACME server or an online certificate service: it has no network component. Distribute certificates with the tools you already use (configuration management, MDM, `scp`).

## Install

| Platform | Desktop app | Command line |
|---|---|---|
| **Windows 10/11** (x64) | `Oyster-PKI-<version>-windows-x64-installer.exe` installs the app and the CLI per user, with an optional PATH entry. `…-desktop-portable.zip` runs without installing. | `Oyster-PKI-<version>-windows-x64-cli.exe`, a single file with no Python needed |
| **Linux** (x86_64, glibc 2.35+) | `Oyster-PKI-<version>-linux-x86_64-desktop.tar.gz`: extract it, then run `./install.sh` to add a menu entry. | `Oyster-PKI-<version>-linux-x86_64-cli`, a single file |
| **Any platform with Python 3.10+** | `pipx install "oyster-pki[gui] @ git+https://github.com/abysss-io/Oyster-PKI.git"`, then `oyster-gui` | Same command without `[gui]`; or `uv tool install` |

Download the binaries from [abysss.io/tools](https://abysss.io/tools) or the [releases page](https://github.com/abysss-io/Oyster-PKI/releases). Signed Windows releases show ABYSSS as the publisher (*Properties → Digital Signatures*). Every file has a `SHA256SUMS` entry and a GitHub build-provenance attestation (`gh attestation verify <file> --repo abysss-io/Oyster-PKI`), and every binary is built and smoke-tested in CI. `cryptography` bundles its own OpenSSL, so nothing else is needed. Run `oyster --install-completion` to get tab completion in bash, zsh, fish or PowerShell.

## Quick start

```bash
oyster init                          # ~5 questions → root, intermediate, server CA, client CA + vault
oyster server api.acme.lan 10.0.0.5  # → exports/api-acme-lan/{fullchain.pem,key.pem,INSTALL.md}
oyster client alice@acme.lan         # → exports/alice-acme-lan/alice-acme-lan.p12 (+ password shown once)
oyster expiry                        # what's due; exit code 3 if anything is (cron-friendly)
oyster tui                           # the same flows in a terminal UI
oyster gui                           # …or in the desktop app (oyster-gui, or the Start menu)
```

`init` asks for a **CA passphrase** and a **vault passphrase** (press Enter to reuse the CA passphrase; use a different one for defence in depth). Your answers become workspace defaults, so later commands only need a name.

<div align="center">
<img src="docs/assets/cli-vault.svg" alt="Terminal: oyster list --tree shows the hierarchy; oyster vault status and vault list show the root key sealed in the vault" width="88%">
</div>

## The certificate vault

Every workspace has an encrypted vault. The root CA key is sealed into it during `init`: the key file is overwritten and removed, and the root keeps working because Oyster reads the key from the vault in memory when it needs to sign.

```bash
oyster vault status                         # where it is, cipher, which CAs are sealed
oyster vault list                           # entries (asks for the vault passphrase)
oyster vault put passwords.csv --shred      # encrypt a file and wipe the original
echo "$TOKEN" | oyster vault put-secret ci/deploy-token
oyster vault get ci/deploy-token --stdout   # or: --to ~/out/ (written 0600)
oyster vault seal acme-intermediate-ca      # seal any CA key; unseal to restore it
oyster vault check                          # decrypt + checksum every entry
oyster vault unlock --ttl 15m               # cache the passphrase in the kernel keyring
oyster vault split -c alice -c bob -c carol -t 2   # any 2 of 3 custodians unlock together
oyster vault key-file add /media/usb/vault.oysterkey  # require a key file too
oyster vault totp enable                    # and a code from an authenticator app
```

<div align="center">
<img src="docs/assets/vault.svg" alt="Vault crypto: passphrase → scrypt → unwrap a random 256-bit data key → AES-256-GCM index and objects bound to the vault id and object id" width="88%">
</div>

A sealed root key is still PKCS#8-encrypted inside the vault, so an attacker needs **both** passphrases. Tampered, truncated or swapped files are detected. File names reveal nothing. Read [docs/vault.md](docs/vault.md) for the unlock factors, format, threat model and backup advice.

## Desktop app

The desktop app is for when you would rather click than type. First run walks you through creating the hierarchy and the vault. After that, the dashboard shows what is about to expire. You can issue server and client certificates with a preview of every resolved setting. The certificate tree lets you renew, verify, export, revoke, seal or add sub-CAs. The vault page adds, extracts and checks entries, and the **Settings** page splits the passphrase between custodians, adds a key file or pairs an authenticator app. A searchable **Guide** explains every page and the PKI and security concepts behind it. Passphrases are asked for only when a key is needed and stay in memory until you lock or quit. Copied secrets are cleared from the clipboard after 45 seconds.

<div align="center">
<img src="docs/assets/gui-dashboard-dark.png" alt="Desktop app dashboard: sidebar navigation, certificate counts, quick actions, security posture and certificates expiring soon" width="88%">
</div>

<table>
<tr>
<td width="50%"><img src="docs/assets/gui-certificates-dark.png" alt="Certificates page: hierarchy tree with details of the root CA and action buttons"></td>
<td width="50%"><img src="docs/assets/gui-issue-light.png" alt="Issue page in the light theme: server certificate form with a preview of the resolved settings"></td>
</tr>
<tr>
<td width="50%"><img src="docs/assets/gui-vault-dark.png" alt="Vault page: overview, security factors (split passphrase, key file, authenticator) and entries"></td>
<td width="50%"><img src="docs/assets/gui-guide-dark.png" alt="Guide page: searchable topics and the welcome section"></td>
</tr>
</table>

It starts in a light theme; **Settings → Appearance** switches to Dark, Solarized Light, Nord, Dracula or High contrast. Every field has a `?` with an explanation. See [docs/desktop-app.md](docs/desktop-app.md).

## Terminal UI

`oyster tui` covers the everyday flows, CA management and the vault. Every field and action has a `?` with a tooltip and a detailed explanation (F1 explains the current screen, `g` opens the Guide), and every algorithm choice is rated with pearls (●) for strength, speed, size and compatibility.

<div align="center">
<img src="docs/assets/tui-browse.svg" alt="TUI browse screen: certificate tree on the left; details of the root CA, whose key file is in the vault, with renew, verify, export, default issuer, new sub-CA, seal/unseal and revoke actions" width="88%">
</div>

## Typing less without losing control

Every value is asked once and remembered, derived from context, or defaulted. Settings resolve **flag → preset → workspace default → role profile → built-in**, and every command shows the resolved settings and their source before writing anything (`--dry-run` stops there, `-y` skips the confirmation).

| Mechanism | What you don't have to type |
|---|---|
| Workspace defaults (`oyster defaults set …`) | organization, country, key/validity/bundle format, CRL URL |
| Subject inheritance | O / OU / C / L copied from the issuing CA |
| Role profiles | key usage, EKU, path length, recommended algorithm and validity |
| Issuer auto-selection | the only matching issuing CA is picked; `oyster use <ca>` sets the default |
| Smart names | `oyster server a.lan 10.0.0.5 URI:spiffe://x` detects DNS / IP / email / URI |
| Presets | `oyster preset save laptop --key ec-p384 --days 365 --p12 legacy`, then `--preset laptop` |
| Batch and bulk | `oyster client --from users.csv` · `oyster renew --expiring 30d` |

## Commands

| Everyday | Manage | Advanced |
|---|---|---|
| `init` `server` `client` `list [--tree]` `expiry` `renew` `revoke` `unlock` `vault …` `tui` `gui` | `show` `verify` `lock` `use` `doctor [--fix]` `audit` `algorithms` `preset …` `defaults …` | `ca add-hierarchy / create-root / create-intermediate / create-issuing / offline-export / offline-import` · `leaf issue-server / issue-client / sign-csr` · `export p12 / server / pem / der / ca-bundle` · `crl generate` |

Every command accepts `--key rsa-2048…rsa-4096 | ec-p256 | ec-p384 | ec-p521 | ed25519 | ed448 | ml-dsa-44 | ml-dsa-65 | ml-dsa-87`, `--hash`, `--days` and `--issuer`. The full reference is in [docs/cli.md](docs/cli.md), or run `oyster <command> --help`.

## Documentation

| Guide | What's inside |
|---|---|
| [Getting started](docs/getting-started.md) | Install, first hierarchy, deploy a server cert, install a client bundle |
| [Desktop app](docs/desktop-app.md) | Install on Windows and Linux, a tour of the pages, building the binaries |
| [Certificate vault](docs/vault.md) | How sealing works, commands, crypto format, backups, limits |
| [CLI reference](docs/cli.md) | Every command and option, environment variables, exit codes |
| [Architecture](docs/architecture.md) | Layers, store layout, database, design decisions |
| [Threat model](docs/threat-model.md) | Assets, threats, mitigations and residual risks |

## Storage

```
~/.local/share/oyster/default/        Linux   (override: --store PATH or OYSTER_STORE)
%LOCALAPPDATA%\oyster\default\        Windows
├── oyster.db         SQLite index, revocations, append-only audit log
├── oyster.toml       workspace defaults          presets.toml   saved presets
├── root/ intermediate/ issuing/ leaves/{server,client}/<name>/{cert.pem,key.pem,meta.json}
├── crl/  archive/  exports/
└── vault/            vault.json · index.bin · objects/<random-id>.bin   (encrypted)
```

On Linux, directories are 0700 and keys 0600. On Windows, the workspace sits in your profile, whose ACL already limits it to your account. CA keys are always PKCS#8-encrypted, and leaf keys use their issuing CA's passphrase unless you pass `--no-encrypt-key`. For an air-gapped root, `oyster ca offline-export <root> --to /media/usb` moves the key straight out of the vault onto removable media.

## Development

```bash
uv sync
uv run pytest --cov                 # unit, integration (OpenSSL interop, real mTLS handshake), CLI, TUI and GUI e2e
uv run ruff check . && uv run black --check . && uv run mypy src
uv sync --extra gui --group package && uv run python scripts/build_binaries.py gui   # or: cli
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the code rules (functions ≤ 20 lines, files ≤ 300 lines, `mypy --strict`, no magic values) and the pull request checklist.

## Security

Oyster is a local tool, but it handles your most sensitive keys. Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Contact

ABYSSS · [abysss.io](https://abysss.io) · Oyster and other ABYSSS tools: [abysss.io/tools](https://abysss.io/tools) · [contact@abysss.io](mailto:contact@abysss.io). Questions and ideas are welcome in [GitHub issues](https://github.com/abysss-io/Oyster-PKI/issues).

## License

[MIT](LICENSE) © [ABYSSS](https://abysss.io) and Oyster contributors.

<div align="center"><sub>Oyster is an open-source project by <a href="https://abysss.io">ABYSSS</a>. Topics: PKI · private certificate authority · mTLS · zero trust · X.509 · TLS certificates · ML-DSA post-quantum · encrypted secrets vault.</sub></div>
