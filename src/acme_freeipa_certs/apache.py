"""Split Apache VirtualHost deployment and httpd configuration helpers."""

from __future__ import annotations

import logging
import os
import secrets
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

from .config import CertConfig
from .x509 import detect_mod_ssl_key_type, encrypt_private_key

logger = logging.getLogger(__name__)


class ApacheError(RuntimeError):
    """Raised when Apache certificate deployment or config validation fails."""


def atomic_write_bytes(
    data: bytes,
    dst: Path,
    mode: int,
    dry_run: bool = False,
) -> None:
    """Atomically write `data` to `dst` with specific permissions and SELinux restorecon."""
    logger.info("Writing %s (mode %04o)", dst, mode)
    if dry_run:
        return

    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", dir=str(dst.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, dst)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    restorecon = shutil.which("restorecon")
    if restorecon:
        proc = subprocess.run([restorecon, str(dst)], text=True, capture_output=True, check=False)
        if proc.returncode != 0:
            logger.debug("restorecon %s returned %d: %s", dst, proc.returncode, proc.stderr.strip())


def atomic_install_file(
    src: Path,
    dst: Path,
    mode: int,
    dry_run: bool = False,
) -> None:
    """Atomically copy `src` to `dst` with specific permissions and SELinux restorecon."""
    logger.info("Installing %s -> %s (mode %04o)", src, dst, mode)
    if dry_run:
        return

    if not src.exists():
        raise ApacheError(f"Source file does not exist: {src}")

    atomic_write_bytes(src.read_bytes(), dst, mode=mode, dry_run=False)


def ensure_ipa_vhost_passphrase(
    cert: CertConfig,
    key_type: str,
    dry_run: bool = False,
) -> tuple[Path, str]:
    """Ensure passphrase file(s) exist in `/var/lib/ipa/passwds/` for FreeIPA's
    global `SSLPassPhraseDialog exec:/usr/libexec/ipa/ipa-httpd-pwdreader`.

    Note: Apache mod_ssl inspects the PEM header before decrypting; for PKCS#8
    encrypted keys (`BEGIN ENCRYPTED PRIVATE KEY`), mod_ssl passes `RSA` as
    the algorithm argument even when the underlying key is ECDSA or ML-DSA.
    We therefore always provision `<server>-<port>-RSA` (without trailing
    newline, matching FreeIPA's convention) and, when `key_type != "RSA"`,
    also provision `<server>-<port>-<key_type>` with the same passphrase.
    """
    assert cert.vhost is not None
    server_name = cert.vhost.server_name or cert.domains[0]
    rsa_passwd_file = cert.vhost.ipa_passwds_dir / f"{server_name}-{cert.vhost.port}-RSA"
    alg_passwd_file = cert.vhost.ipa_passwds_dir / f"{server_name}-{cert.vhost.port}-{key_type}"

    target_files = [rsa_passwd_file]
    if alg_passwd_file != rsa_passwd_file:
        target_files.append(alg_passwd_file)

    passphrase = ""
    if not cert.vhost.rotate_passphrase:
        for candidate in target_files:
            if candidate.exists():
                existing = candidate.read_text(encoding="utf-8").strip()
                if existing:
                    passphrase = existing
                    logger.debug("Reusing existing IPA httpd passphrase file: %s", candidate)
                    break

    if not passphrase:
        passphrase = secrets.token_urlsafe(32)

    raw_bytes = passphrase.encode("utf-8")
    for target in target_files:
        if not target.exists() or cert.vhost.rotate_passphrase or target.read_bytes() != raw_bytes:
            logger.info("Provisioning IPA httpd passphrase file: %s", target)
            atomic_write_bytes(raw_bytes, target, mode=0o600, dry_run=dry_run)

    return rsa_passwd_file, passphrase


def _run_httpd_cmd(cmd: list[str], dry_run: bool = False) -> None:
    logger.info("Running: %s", shlex.join(cmd))
    if dry_run:
        return
    proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise ApacheError(f"Command failed (rc={proc.returncode}): {shlex.join(cmd)}: {detail}")


def deploy_split_vhost(cert: CertConfig, dry_run: bool = False) -> None:
    """Deploy a certificate for a split Apache VirtualHost without modifying IPA certs.

    When `cert.vhost.encrypt_key` is True (the default), the private key is encrypted
    with AES-256-CBC and its passphrase is stored in
    `<ipa_passwds_dir>/<server_name>-<port>-<KEY_TYPE>` so FreeIPA's global
    `SSLPassPhraseDialog exec:/usr/libexec/ipa/ipa-httpd-pwdreader` unlocks it
    automatically for `mod_ssl`.
    """
    if cert.vhost is None:
        raise ApacheError(f"Certificate {cert.name!r} is missing vhost configuration")

    atomic_install_file(cert.out_cert, cert.vhost.cert_path, mode=0o644, dry_run=dry_run)

    if cert.vhost.encrypt_key:
        if dry_run:
            server_name = cert.vhost.server_name or cert.domains[0]
            logger.info(
                "[dry-run] Would encrypt %s -> %s and manage passphrase under %s/%s-%d-<ALG>",
                cert.out_key,
                cert.vhost.key_path,
                cert.vhost.ipa_passwds_dir,
                server_name,
                cert.vhost.port,
            )
        else:
            key_type = cert.vhost.key_type_override or detect_mod_ssl_key_type(cert.out_key)
            _, passphrase = ensure_ipa_vhost_passphrase(cert, key_type, dry_run=False)
            encrypted_pem = encrypt_private_key(cert.out_key, passphrase)
            atomic_write_bytes(encrypted_pem, cert.vhost.key_path, mode=0o600, dry_run=False)
    else:
        atomic_install_file(cert.out_key, cert.vhost.key_path, mode=0o600, dry_run=dry_run)

    if cert.vhost.test_httpd_config:
        httpd_bin = shutil.which("httpd") or shutil.which("apachectl") or "httpd"
        test_args = [httpd_bin, "-t"] if Path(httpd_bin).name == "httpd" else [httpd_bin, "configtest"]
        _run_httpd_cmd(test_args, dry_run=dry_run)

    if cert.vhost.reload_httpd:
        _run_httpd_cmd(["systemctl", "reload-or-restart", "httpd"], dry_run=dry_run)


def render_challenge_proxy_conf(http_port: int = 8880) -> str:
    """Render an Apache httpd config snippet proxying ACME http-01 challenges.

    Install as /etc/httpd/conf.d/00-acme-freeipa-challenge.conf so it is
    evaluated before FreeIPA's ipa-rewrite.conf.
    """
    return f"""# Generated by acme-freeipa-certs
# Place at /etc/httpd/conf.d/00-acme-freeipa-challenge.conf so it runs
# before /etc/httpd/conf.d/ipa-rewrite.conf.
#
# Ensure SELinux allows httpd to proxy to localhost:{http_port}:
#   setsebool -P httpd_can_network_connect on
#   (or: semanage port -a -t http_port_t -p tcp {http_port})

<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteRule ^/\\.well-known/acme-challenge/(.*)$ http://127.0.0.1:{http_port}/.well-known/acme-challenge/$1 [P,L]
</IfModule>

<Location "/.well-known/acme-challenge/">
    Require all granted
    ProxyPassReverse "http://127.0.0.1:{http_port}/.well-known/acme-challenge/"
</Location>
"""


def render_split_vhost_conf(
    domains: list[str],
    cert_path: Path,
    key_path: Path,
    ipa_hostname: str | None = None,
    http_port: int = 8880,
    docroot: str = "/var/www/html",
) -> str:
    """Render an Apache split-setup VirtualHost template for a public site on an IPA host."""
    primary = domains[0]
    aliases = domains[1:]
    alias_line = f"    ServerAlias {' '.join(aliases)}\n" if aliases else ""
    ipa_note = (
        f"# FreeIPA remains served on https://{ipa_hostname} using its own IPA certificate.\n"
        if ipa_hostname
        else "# FreeIPA remains served on its own hostname using its own IPA certificate.\n"
    )
    return f"""# Generated by acme-freeipa-certs (split Apache VirtualHost mode)
# Public site: https://{primary} (ACME external certificate)
{ipa_note}#
# Note: FreeIPA's /etc/httpd/conf.d/ipa-rewrite.conf defines global RewriteRules
# that redirect non-IPA hostnames to the IPA server. Inside a VirtualHost with
# `RewriteEngine On` (without `RewriteOptions Inherit`), those global rules are
# NOT inherited, keeping {primary} cleanly isolated from IPA.

<VirtualHost *:80>
    ServerName {primary}
{alias_line}
    RewriteEngine On
    # Proxy ACME HTTP-01 challenges directly to akamu-cli
    RewriteRule ^/\\.well-known/acme-challenge/(.*)$ http://127.0.0.1:{http_port}/.well-known/acme-challenge/$1 [P,L]
    # Redirect all other HTTP traffic to HTTPS on this public hostname
    RewriteRule ^/(.*)$ https://{primary}/$1 [R=301,L]
</VirtualHost>

<VirtualHost *:443>
    ServerName {primary}
{alias_line}
    DocumentRoot {docroot}

    # Prevent inheriting global FreeIPA rewrite rules
    RewriteEngine On

    SSLEngine on
    SSLCertificateFile {cert_path}
    SSLCertificateKeyFile {key_path}

    <Directory "{docroot}">
        AllowOverride None
        Require all granted
    </Directory>
</VirtualHost>
"""
