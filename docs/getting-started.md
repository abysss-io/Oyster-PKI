# Getting started

This guide takes you from nothing to a working private PKI: a server with a trusted TLS certificate, and a laptop that authenticates to it with an mTLS client certificate.

## 1. Install

**Windows 10/11:** run `Oyster-PKI-<version>-windows-x64-installer.exe` from the [releases page](https://github.com/abysss-io/Oyster-PKI/releases). It installs the desktop app and the `oyster` CLI, and the "Add to PATH" option is ticked by default. No Python is needed.

**Linux:** use the desktop bundle (`Oyster-PKI-<version>-linux-x86_64-desktop.tar.gz`, then `./install.sh`) or the single-file `Oyster-PKI-<version>-linux-x86_64-cli`, or install with Python 3.10+:

```bash
pipx install "oyster-pki[gui] @ git+https://github.com/abysss-io/Oyster-PKI.git"   # drop [gui] for CLI + TUI only
# or
uv tool install "oyster-pki[gui] @ git+https://github.com/abysss-io/Oyster-PKI.git"

oyster --install-completion     # bash, zsh, fish or PowerShell; completes CA names, presets and slugs
```

CI covers Ubuntu 22.04/24.04 and Windows Server 2025, and the container matrix adds Fedora. The [desktop app guide](desktop-app.md) has the details.

`cryptography` ships its own OpenSSL, so you don't need any system crypto libraries. You only need OpenSSL 3.5+ on your *servers* if you choose quantum-safe ML-DSA certificates.

## 2. Create your hierarchy

```bash
oyster init
```

In the desktop app, the first start shows the same questions as a form. The wizard asks for:

| Question | Example | Notes |
|---|---|---|
| Organization | `Acme` | Goes into every subject; CA names become "Acme Root CA" and so on |
| Country | `DE` | Optional |
| Profile | `classical` | `pq` = ML-DSA only, `both` = two hierarchies side by side |
| Domain restriction | `acme.lan` | Optional name constraint: the CAs can only issue for this domain |
| CA passphrase | at least 12 characters | Encrypts every CA private key |
| Vault passphrase | at least 12 characters | Protects the [vault](vault.md); press Enter to reuse the CA passphrase |

You get four CAs, and the root key is sealed in the encrypted vault:

```
acme-root-ca              (sealed in the vault)
└── acme-intermediate-ca
    ├── acme-server-ca     issues TLS server certificates
    └── acme-client-ca     issues mTLS client certificates
```

Scripted install: set `OYSTER_PASSPHRASE` and `OYSTER_VAULT_PASSPHRASE`, then run `oyster -y init --org Acme --country DE`.

## 3. Issue a server certificate

```bash
oyster server api.acme.lan 10.0.0.5
```

The first name becomes the common name, and every name becomes a SAN (DNS, IP, email or URI are detected automatically). Before anything is written, Oyster shows the resolved settings and where each came from. The deploy folder `exports/api-acme-lan/` contains:

| File | Use |
|---|---|
| `fullchain.pem` | Server certificate + intermediates; configure it as the certificate |
| `key.pem` | Private key; copy it to the server with mode 0600 |
| `client-ca-bundle.pem` | CAs to trust when the server requires client certificates |
| `root-ca.pem` | Your root, to install as a trust anchor on clients |
| `INSTALL.md` | nginx and Apache snippets for exactly these files |

```nginx
ssl_certificate     /etc/nginx/tls/fullchain.pem;
ssl_certificate_key /etc/nginx/tls/key.pem;
# mTLS
ssl_client_certificate /etc/nginx/tls/client-ca-bundle.pem;
ssl_verify_client on;
```

## 4. Issue a client certificate

```bash
oyster client alice@acme.lan
```

This writes `exports/alice-acme-lan/alice-acme-lan.p12` and shows a generated password **once**. Send the bundle and the password over different channels. Old Android or Windows devices need `--p12 legacy`. If you would rather not leave bundles lying around, keep them in the vault:

```bash
oyster vault put exports/alice-acme-lan/alice-acme-lan.p12 --name bundles/alice.p12 --shred
```

## 5. Trust the root on your devices

```bash
# Fedora / RHEL
sudo cp root-ca.pem /etc/pki/ca-trust/source/anchors/acme-root.pem && sudo update-ca-trust
# Ubuntu / Debian
sudo cp root-ca.pem /usr/local/share/ca-certificates/acme-root.crt && sudo update-ca-certificates
```

On phones and desktops, import the `.p12` and trust `root-ca.pem` in the system certificate settings.

## 6. Keep it running

```bash
oyster expiry               # exit code 3 when something expires within 30 days: put it in cron
oyster renew --expiring 30d # renew everything that is due
oyster revoke alice-acme-lan --reason key-compromise   # also regenerates the CRL
oyster unlock --ttl 15m     # type passphrases once per session (kernel keyring)
oyster doctor               # check that the files and the index agree
oyster vault check          # check that the vault is intact
```

Prefer a UI? `oyster gui` (the desktop app) and `oyster tui` (in the terminal) cover the same flows, with a `?` explanation next to every field.

## Next steps

- [Desktop app](desktop-app.md): install on Windows and Linux, a tour of the pages
- [Certificate vault](vault.md): what is sealed, the two-passphrase model, backups
- [CLI reference](cli.md): every command and option
- [Architecture](architecture.md): how the code is organized
- [Threat model](threat-model.md)
