# acme-freeipa-certs

Modern ACME certificate management for FreeIPA deployments powered by **`akamu-cli`** (from the `akamu-client` package).

`acme-freeipa-certs` replaces the legacy `freeipa/freeipa-letsencrypt` scripts and addresses their long-standing issues:

- **Dynamic CA chain synchronization**: Extracts intermediate CAs directly from the issued `fullchain.pem` and resolves/verifies the issuing root CA from the system trust store — no hardcoded Let's Encrypt CA URLs that break when intermediates rotate.
- **Split Apache VirtualHost support**: Run a public website (e.g. `https://example.com`) with an externally provisioned ACME certificate on the **same Apache server** as FreeIPA (`https://id.example.com`), while FreeIPA continues using its own IPA-issued certificate untouched.
- **Integrated FreeIPA mode**: Install external ACME certificates into FreeIPA `httpd` (`-w`), 389ds LDAP (`-d`), and/or KDC PKINIT (`-k`) via `ipa-server-certinstall`.
- **Multiple independent certificates**: Declarative per-certificate configs under `/etc/acme-freeipa-certs/certs.d/*.toml` let one host manage any combination of IPA and public VirtualHost certificates.
- **Zero-downtime `http-01` & FreeIPA `dns-01`**:
  - `http-01` proxies `/.well-known/acme-challenge/` through Apache to `akamu-cli --http-port 8880` before `ipa-rewrite.conf` runs, so `httpd` never needs to stop.
  - `dns-01` / `dns-persist-01` supports any custom `--dns-hook` plus a built-in FreeIPA DNS hook (`acme-ipa-dns-hook`) with Kerberos keytab auth.
- **ARI-aware renewals (RFC 9773)**: Delegates renewal timing to `akamu-cli renew` and only deploys/reloads services when the leaf certificate fingerprint actually changes.
- **Migration from Certbot / `freeipa-letsencrypt`**: Wraps `akamu-cli import certbot` and generates declarative `certs.d/*.toml` configs.

---

## Requirements

- `akamu-client` (provides `/usr/bin/akamu-cli`, available in Fedora COPR `abbra/pqc`):
  ```bash
  dnf copr enable abbra/pqc
  dnf install akamu-client
  ```
- `openssl`
- Python 3.11+ (no external Python runtime dependencies)
- FreeIPA server tools (`ipa-server-certinstall`, `ipa-cacert-manage`, `ipa-certupdate`) for `mode = "ipa"`
- Apache `httpd` + `mod_ssl` for `mode = "split-vhost"` and `http-01` proxying

---

## Quick Start

### 0. Inspect an existing host (read-only)

Before changing anything on an existing FreeIPA server, run `inspect` to detect the current IPA/Apache/VirtualHost/Certbot/SELinux state and see what needs changes:

```bash
acme-ipa-cert inspect --suggest-config
# Or machine-readable JSON:
acme-ipa-cert inspect --json
```

### 1. Configure global defaults

Copy `config/config.toml.example` to `/etc/acme-freeipa-certs/config.toml` and set your ACME server and contact email, then register your account:

```bash
acme-ipa-cert account register
```

### 2. Enable zero-downtime HTTP-01 challenge proxying (if using `http-01`)

Install the challenge proxy snippet so Apache forwards `/.well-known/acme-challenge/` to `akamu-cli` before `ipa-rewrite.conf` runs:

```bash
acme-ipa-cert render-apache challenge --out /etc/httpd/conf.d/00-acme-freeipa-challenge.conf
httpd -t && systemctl reload httpd
```

For SELinux Enforcing hosts, install the `acme-freeipa-certs-selinux` subpackage (recommended — it binds `8880/tcp` to `acme_freeipa_http_port_t` so `httpd_t` can connect only to that port without enabling `httpd_can_network_connect`), or run `setsebool -P httpd_can_network_connect on`.

### 3A. Split Apache VirtualHost Setup (e.g. `https://example.com` + `https://id.example.com`)

Create `/etc/acme-freeipa-certs/certs.d/public-site.toml`:

```toml
name = "public-site"
mode = "split-vhost"
domains = ["example.com", "www.example.com"]

[challenge]
type = "http-01"
http_port = 8880

[vhost]
cert_path = "/etc/pki/acme-freeipa-certs/public-site/fullchain.pem"
key_path = "/etc/pki/acme-freeipa-certs/public-site/privkey.pem"
ipa_hostname = "id.example.com"
# Encrypts the deployed key and stores its passphrase in
# /var/lib/ipa/passwds/example.com-443-<ECC|RSA> for FreeIPA's global
# mod_ssl SSLPassPhraseDialog (/usr/libexec/ipa/ipa-httpd-pwdreader)
encrypt_key = true
test_httpd_config = true
reload_httpd = true
```

Issue the certificate and generate the VirtualHost configuration:

```bash
acme-ipa-cert issue --cert public-site --no-deploy
acme-ipa-cert deploy --cert public-site
acme-ipa-cert render-apache split-vhost --cert public-site --out /etc/httpd/conf.d/vhost-example.com.conf
httpd -t && systemctl reload httpd
```

FreeIPA on `https://id.example.com` continues using its IPA-issued certificate and its CA store is not modified.

### 3B. Integrated FreeIPA Setup (HTTPS, optionally LDAP & PKINIT)

Create `/etc/acme-freeipa-certs/certs.d/ipa.toml`:

```toml
name = "ipa"
mode = "ipa"
domains = ["id.example.com"]

[challenge]
type = "http-01"
http_port = 8880

[ipa]
services = ["http"]          # or ["http", "dirsrv", "pkinit"]
sync_ca_chain = true
restart_services = true
```

Issue and deploy:

```bash
acme-ipa-cert issue --cert ipa
```

### 4. Automated Renewals via systemd

```bash
systemctl enable --now acme-freeipa-certs-renew.timer
```

Check system health and certificate status at any time:

```bash
acme-ipa-cert doctor
acme-ipa-cert status
```

---

## Using DNS-01 with FreeIPA DNS

Configure a certificate to use the built-in `acme-ipa-dns-hook`:

```toml
[challenge]
type = "dns-01"
dns_hook = "/usr/bin/acme-ipa-dns-hook"

[challenge.dns_hook_env]
ACME_IPA_KEYTAB = "/etc/acme-freeipa-certs/dns.keytab"
ACME_IPA_PRINCIPAL = "acme-dns/id.example.com@EXAMPLE.COM"
ACME_IPA_DNS_TTL = "60"
ACME_IPA_DNS_PROPAGATION_WAIT = "5"
```

---

## Migrating from Certbot / `freeipa-letsencrypt`

Inspect existing Certbot accounts and lineages:

```bash
acme-ipa-cert migrate certbot --list
```

Import them via `akamu-cli import certbot` and generate `certs.d/*.toml` configs:

```bash
acme-ipa-cert migrate certbot --mode ipa --dry-run
acme-ipa-cert migrate certbot --mode ipa
```

---

## End-to-End QEMU Testing (with Akāmu & Merkle Tree Certificates)

An automated `ci-freeipa` QEMU Fedora 45 test suite is included in `tests/e2e/` using COPRs `abbra/pqc` (Akāmu server/client) and `abbra/openssl3.5-mtc` (OpenSSL & `httpd` MTC backports) with SELinux Enforcing:

```bash
./tests/e2e/run-mtc-e2e.sh --ci-freeipa ~/src/ci-freeipa
```

The test requests MTCs from Akāmu with three ACME clients:

- `akamu-client`, through `acme-ipa-cert`; this certificate is deployed to Apache.
- `certbot` and `acme.sh`, with ML-DSA-65 keys. certbot cannot create ML-DSA keys, and neither can acme.sh 3.1.8, so `openssl req` creates the key and the CSR, and the client gets it with `--csr` (certbot) or `--sign-csr --csr` (acme.sh). Neither client can renew such a certificate with a new key by itself.

certbot needs an Akāmu server that returns the MTC CA certificate after the MTC. certbot rejects a chain of one certificate.

---

## License

GPL-3.0-or-later
