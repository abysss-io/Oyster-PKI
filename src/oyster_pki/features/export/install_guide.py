from __future__ import annotations

PQ_KEX_GROUPS = "X25519MLKEM768:X25519:prime256v1"

_TRUST = """## Trust the root CA on Linux hosts

Fedora / RHEL:

```bash
sudo cp root-ca.pem /etc/pki/ca-trust/source/anchors/{root}.pem
sudo update-ca-trust
```

Ubuntu / Debian:

```bash
sudo cp root-ca.pem /usr/local/share/ca-certificates/{root}.crt
sudo update-ca-certificates
```
"""

_SERVER = """# Install: {cn}

Files: `fullchain.pem` (certificate + intermediates), `key.pem` (private key, keep 0600),
`chain.pem`, `cert.pem`, `root-ca.pem`{client_bundle_file}.

## Copy to the server

```bash
scp fullchain.pem key.pem root-ca.pem{client_bundle_scp} admin@{cn}:/tmp/
sudo install -d -m 0750 /etc/ssl/{slug}
sudo install -m 0644 /tmp/fullchain.pem /etc/ssl/{slug}/fullchain.pem
sudo install -m 0600 /tmp/key.pem /etc/ssl/{slug}/key.pem
```

## nginx

```nginx
ssl_certificate     /etc/ssl/{slug}/fullchain.pem;
ssl_certificate_key /etc/ssl/{slug}/key.pem;
ssl_protocols       TLSv1.3 TLSv1.2;
{mtls_nginx}{kex_nginx}```

## Apache httpd

```apache
SSLCertificateFile    /etc/ssl/{slug}/fullchain.pem
SSLCertificateKeyFile /etc/ssl/{slug}/key.pem
{mtls_apache}{kex_apache}```

Test: `openssl s_client -connect {cn}:443 -CAfile root-ca.pem </dev/null`
"""

_MTLS_NGINX = """# mutual TLS: require client certificates from the client-issuing CA
ssl_client_certificate /etc/ssl/{slug}/client-ca-bundle.pem;
ssl_verify_client      on;
ssl_verify_depth       3;
# ssl_crl              /etc/ssl/{slug}/client-ca.crl.pem;   # after: oyster crl generate <client-ca>
"""
_MTLS_APACHE = """SSLCACertificateFile /etc/ssl/{slug}/client-ca-bundle.pem
SSLVerifyClient      require
SSLVerifyDepth       3
"""
_KEX_NGINX = f"""# quantum-safe hybrid key exchange (needs nginx built with OpenSSL 3.5+)
ssl_ecdh_curve {PQ_KEX_GROUPS};
"""
_KEX_APACHE = f"""# quantum-safe hybrid key exchange (needs OpenSSL 3.5+)
SSLOpenSSLConfCmd Groups {PQ_KEX_GROUPS}
"""

_CLIENT = """# Install client certificate: {cn}

{bundle_text}

Deliver the password over a different channel than the file.

## Linux (Firefox / Chrome / NSS)
- Firefox: Settings → Privacy & Security → Certificates → View Certificates → Your Certificates → Import.
- Chrome/Chromium: Settings → Privacy and security → Security → Manage certificates → Import.
- Command line: `pk12util -i {bundle} -d sql:$HOME/.pki/nssdb`

## Windows
Double-click `{bundle}` → Current User → enter the password → automatic store.

## macOS / iOS
Open `{bundle}` (AirDrop or Mail on iOS) → enter the password → install the profile.
On iOS also enable full trust for the root: Settings → General → About → Certificate Trust Settings.

## Android
Settings → Security → Encryption & credentials → Install a certificate → VPN & app user certificate.
Android 11 and older may need a bundle made with `--p12 legacy`.

## curl test
```bash
curl --cert-type P12 --cert {bundle}:'<password>' --cacert root-ca.pem https://server.example/
```
"""

_CLIENT_PQ = """# Install quantum-safe client certificate: {cn}

`{slug}.key.pem` holds the ML-DSA private key, encrypted (PKCS#8) with the generated password.
`fullchain.pem` holds the certificate and its chain. PKCS#12 is not used because ML-DSA keys
cannot go into PKCS#12 bundles yet.

ML-DSA certificates are accepted only by software built on OpenSSL 3.5+ (Fedora 42+,
curl/openssl/nginx on such systems). Browsers and Windows/macOS/iOS/Android keychains reject them.

```bash
curl --cert fullchain.pem --key {slug}.key.pem --pass '<password>' --cacert root-ca.pem \\
     https://server.example/
```
"""


def server_guide(cn: str, slug: str, root: str, client_bundle: bool, pq_kex: bool) -> str:
    body = _SERVER.format(
        cn=cn,
        slug=slug,
        client_bundle_file=", `client-ca-bundle.pem`" if client_bundle else "",
        client_bundle_scp=" client-ca-bundle.pem" if client_bundle else "",
        mtls_nginx=_MTLS_NGINX.format(slug=slug) if client_bundle else "",
        mtls_apache=_MTLS_APACHE.format(slug=slug) if client_bundle else "",
        kex_nginx=_KEX_NGINX if pq_kex else "",
        kex_apache=_KEX_APACHE if pq_kex else "",
    )
    return body + "\n" + _TRUST.format(root=root)


def client_guide(cn: str, slug: str, root: str, bundle: str, pq: bool) -> str:
    if pq:
        body = _CLIENT_PQ.format(cn=cn, slug=slug)
    else:
        text = f"`{bundle}` is a password-protected PKCS#12 bundle (key, certificate and chain)."
        body = _CLIENT.format(cn=cn, bundle=bundle, bundle_text=text)
    return body + "\n" + _TRUST.format(root=root)
