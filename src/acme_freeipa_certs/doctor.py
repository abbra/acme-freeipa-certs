"""Environment and configuration diagnostics (`acme-ipa-cert doctor`)."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .akamu import AkamuClient
from .config import CertConfig, ConfigError, GlobalConfig, load_all_certs, load_global_config


@dataclass
class CheckResult:
    """Single diagnostic check outcome."""

    status: str  # "OK", "WARN", "FAIL"
    name: str
    message: str


def _is_port_labeled_for_httpd(port: int) -> bool:
    semanage = shutil.which("semanage")
    if not semanage:
        return False
    proc = subprocess.run([semanage, "port", "-l", "-n"], text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        return False
    port_str = str(port)
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[1] != "tcp":
            continue
        if parts[0] not in ("acme_freeipa_http_port_t", "http_port_t"):
            continue
        tokens = [t.strip(",") for t in parts[2:]]
        if port_str in tokens:
            return True
    return False


def _check_selinux_httpd_connect(http_port: int = 8880) -> CheckResult:
    getenforce = shutil.which("getenforce")
    if not getenforce:
        return CheckResult("OK", "selinux", "SELinux tools not installed (skipping)")

    proc = subprocess.run([getenforce], text=True, capture_output=True, check=False)
    mode = proc.stdout.strip().lower()
    if mode != "enforcing":
        return CheckResult("OK", "selinux", f"SELinux mode is {mode or 'unknown'}")

    if _is_port_labeled_for_httpd(http_port):
        return CheckResult(
            "OK",
            "selinux",
            f"Port {http_port}/tcp is labeled for httpd (acme_freeipa_http_port_t / http_port_t)",
        )

    getsebool = shutil.which("getsebool")
    if not getsebool:
        return CheckResult("WARN", "selinux", "SELinux is Enforcing but getsebool is unavailable")

    bproc = subprocess.run(
        [getsebool, "httpd_can_network_connect"],
        text=True,
        capture_output=True,
        check=False,
    )
    if "--> on" in bproc.stdout:
        return CheckResult("OK", "selinux", "httpd_can_network_connect is on")
    return CheckResult(
        "WARN",
        "selinux",
        f"SELinux is Enforcing and port {http_port}/tcp is not labeled for httpd; "
        "install acme-freeipa-certs-selinux (recommended) or run `setsebool -P httpd_can_network_connect on`",
    )


def run_doctor(config_dir: Path) -> list[CheckResult]:
    """Run diagnostic checks on the system and configuration."""
    results: list[CheckResult] = []

    try:
        global_cfg = load_global_config(config_dir)
        results.append(CheckResult("OK", "global-config", f"Loaded config from {config_dir}"))
    except ConfigError as exc:
        results.append(CheckResult("FAIL", "global-config", str(exc)))
        return results

    client = AkamuClient(binary=global_cfg.akamu_cli)
    resolved_akamu = client.check_available()
    if resolved_akamu:
        results.append(CheckResult("OK", "akamu-cli", f"Found {resolved_akamu}"))
    else:
        results.append(
            CheckResult(
                "FAIL",
                "akamu-cli",
                f"{global_cfg.akamu_cli} not found (install akamu-client from COPR abbra/pqc)",
            )
        )

    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        results.append(CheckResult("OK", "openssl", f"Found {openssl_bin}"))
    else:
        results.append(CheckResult("FAIL", "openssl", "openssl binary not found in PATH"))

    try:
        certs = load_all_certs(config_dir, global_cfg)
    except ConfigError as exc:
        results.append(CheckResult("FAIL", "cert-configs", str(exc)))
        return results

    if not certs:
        results.append(
            CheckResult(
                "WARN",
                "cert-configs",
                f"No certificate configs found in {config_dir / 'certs.d'}",
            )
        )
    else:
        results.append(
            CheckResult("OK", "cert-configs", f"Loaded {len(certs)} certificate config(s)")
        )

    _check_cert_requirements(certs, results)
    return results


def _check_cert_requirements(certs: list[CertConfig], results: list[CheckResult]) -> None:
    uses_ipa = any(c.enabled and c.mode == "ipa" for c in certs)
    uses_vhost = any(c.enabled and c.mode == "split-vhost" for c in certs)
    uses_http01 = any(c.enabled and c.challenge == "http-01" for c in certs)

    if uses_ipa:
        for tool in ("ipa-server-certinstall", "ipa-cacert-manage", "ipa-certupdate"):
            path = shutil.which(tool)
            if path:
                results.append(CheckResult("OK", tool, f"Found {path}"))
            else:
                results.append(CheckResult("FAIL", tool, f"{tool} not found (required for mode=ipa)"))

        for cert in certs:
            if cert.enabled and cert.mode == "ipa" and cert.ipa.dirman_password_file is None:
                results.append(
                    CheckResult(
                        "WARN",
                        f"ipa-dirman-pw:{cert.name}",
                        "ipa.dirman_password_file is not set; non-interactive ipa-server-certinstall requires it",
                    )
                )

    if uses_vhost:
        httpd_bin = shutil.which("httpd") or shutil.which("apachectl")
        if httpd_bin:
            results.append(CheckResult("OK", "httpd", f"Found {httpd_bin}"))
        else:
            results.append(CheckResult("FAIL", "httpd", "httpd/apachectl not found (required for mode=split-vhost)"))

        uses_encrypted_vhost = any(
            c.enabled and c.mode == "split-vhost" and c.vhost is not None and c.vhost.encrypt_key
            for c in certs
        )
        if uses_encrypted_vhost:
            pwdreader = Path("/usr/libexec/ipa/ipa-httpd-pwdreader")
            if pwdreader.exists() and os.access(pwdreader, os.X_OK):
                results.append(CheckResult("OK", "ipa-httpd-pwdreader", f"Found {pwdreader}"))
            else:
                results.append(
                    CheckResult(
                        "WARN",
                        "ipa-httpd-pwdreader",
                        f"{pwdreader} not found; set vhost.encrypt_key = false if not sharing FreeIPA's Apache",
                    )
                )

    if uses_http01:
        challenge_conf = Path("/etc/httpd/conf.d/00-acme-freeipa-challenge.conf")
        if challenge_conf.exists():
            results.append(CheckResult("OK", "apache-challenge-proxy", f"Found {challenge_conf}"))
        else:
            results.append(
                CheckResult(
                    "WARN",
                    "apache-challenge-proxy",
                    f"{challenge_conf} not found; run `acme-ipa-cert render-apache challenge` to install it",
                )
            )
        for port in sorted({c.http_port for c in certs if c.enabled and c.challenge == "http-01"}):
            results.append(_check_selinux_httpd_connect(port))

    for cert in certs:
        if not cert.enabled:
            continue
        if cert.challenge in ("dns-01", "dns-persist-01") and cert.dns_hook:
            hook_path = Path(cert.dns_hook)
            resolved = shutil.which(cert.dns_hook) or (str(hook_path) if hook_path.exists() else None)
            if resolved and os.access(resolved, os.X_OK):
                results.append(CheckResult("OK", f"dns-hook:{cert.name}", f"Executable: {resolved}"))
            else:
                results.append(
                    CheckResult(
                        "FAIL",
                        f"dns-hook:{cert.name}",
                        f"DNS hook not found or not executable: {cert.dns_hook}",
                    )
                )
