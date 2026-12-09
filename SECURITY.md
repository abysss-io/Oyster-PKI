# Security policy

Oyster creates and stores private keys for certificate authorities, so security reports get priority.

## Supported versions

| Version | Supported |
|---|---|
| 0.6.x (latest) | ✅ |
| older | ❌ Please upgrade. |

## Reporting a vulnerability

**Please don't open a public issue.** Use GitHub's private reporting (**Security → Report a vulnerability** on this repository, [direct link](https://github.com/abysss-io/Oyster-PKI/security/advisories/new)) or email [contact@abysss.io](mailto:contact@abysss.io).

Please include:

- the Oyster version (`pip show oyster-pki`), Python version and distribution
- what an attacker needs (local user, read access to the store, a backup copy, …)
- steps to reproduce, or a proof of concept that uses a throwaway workspace
- the impact you expect

You can expect an acknowledgement within 3 working days and an assessment within 10. Fixes are released as a patch version with a GitHub security advisory that credits you, unless you prefer not to be named.

## Scope

In scope: anything that exposes private keys, passphrases or vault contents; ways around vault integrity checks; issuing certificates that violate the configured constraints (path length, name constraints, EKU); injection through names, CSRs or config; unsafe file handling (permissions, symlinks, temp files).

Out of scope: attacks that need root on the CA host or an unlocked session of the same user; the residual risks already listed in [docs/threat-model.md](docs/threat-model.md); vulnerabilities in dependencies with no Oyster-specific impact (report those upstream).

## Hardening checklist for operators

- Use different CA and vault passphrases, each at least 12 characters (longer is better).
- Run the CA on a machine with full-disk encryption. Consider `oyster ca offline-export` for the root.
- Back up the whole workspace and keep the vault passphrase somewhere else.
- Prefer interactive prompts or `oyster unlock --ttl` to `OYSTER_*_PASSPHRASE` environment variables.
- Run `oyster doctor` and `oyster vault check` after restoring a backup.
