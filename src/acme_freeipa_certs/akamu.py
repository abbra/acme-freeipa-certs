"""Subprocess wrapper around /usr/bin/akamu-cli (from the akamu-client package)."""

from __future__ import annotations

import logging
import os
import shlex
import shutil
import subprocess
from pathlib import Path

from .config import CertConfig, GlobalConfig

logger = logging.getLogger(__name__)


class AkamuError(RuntimeError):
    """Raised when an akamu-cli invocation fails."""


def _common_acme_args(cert: CertConfig) -> list[str]:
    args: list[str] = ["--server", cert.server]
    if cert.ca:
        args.extend(["--ca", cert.ca])
    if cert.server_ca:
        args.extend(["--server-ca", str(cert.server_ca)])
    for domain in cert.domains:
        args.extend(["-d", domain])
    args.extend(["--key-type", cert.account_key_type])
    args.extend(["--account-key", str(cert.account_key)])
    args.extend(["--cert-key-type", cert.cert_key_type])
    args.extend(["--challenge", cert.challenge])
    if cert.challenge == "http-01":
        args.extend(["--http-port", str(cert.http_port)])
    if cert.dns_hook:
        args.extend(["--dns-hook", cert.dns_hook])
    if cert.profile:
        args.extend(["--profile", cert.profile])
    args.extend(["--poll-timeout", str(cert.poll_timeout)])
    args.extend(["--cert-key", str(cert.out_key)])
    args.extend(["--out", str(cert.out_cert)])
    if cert.gssapi_keytab:
        args.extend(["--gssapi-keytab", str(cert.gssapi_keytab)])
    elif cert.eab_kid and cert.eab_key:
        args.extend(["--eab-kid", cert.eab_kid, "--eab-key", cert.eab_key, "--eab-alg", cert.eab_alg])
    return args


class AkamuClient:
    """Thin wrapper around the `akamu-cli` executable."""

    def __init__(self, binary: str = "/usr/bin/akamu-cli", verbose: int = 0) -> None:
        self.binary = binary
        self.verbose = verbose

    def check_available(self) -> str | None:
        """Return resolved binary path if akamu-cli is executable, else None."""
        return shutil.which(self.binary)

    def _run(
        self,
        subargs: list[str],
        extra_env: dict[str, str] | None = None,
        dry_run: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [self.binary]
        if self.verbose > 0:
            cmd.append("-" + "v" * min(self.verbose, 2))
        cmd.extend(subargs)

        logger.info("Running: %s", shlex.join(cmd))
        if dry_run:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)

        proc = subprocess.run(cmd, env=env, text=True, capture_output=True, check=False)
        if proc.stdout:
            logger.debug("akamu-cli stdout:\n%s", proc.stdout.rstrip())
        if proc.stderr:
            logger.debug("akamu-cli stderr:\n%s", proc.stderr.rstrip())
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise AkamuError(f"akamu-cli failed (rc={proc.returncode}): {detail}")
        return proc

    def register_account(
        self,
        global_cfg: GlobalConfig,
        agree_tos: bool = True,
        dry_run: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Register an ACME account using `akamu-cli account register`."""
        global_cfg.account_key.parent.mkdir(parents=True, exist_ok=True)
        args = [
            "account",
            "register",
            "--server",
            global_cfg.server,
            "--account-key",
            str(global_cfg.account_key),
            "--key-type",
            global_cfg.account_key_type,
        ]
        if global_cfg.ca:
            args.extend(["--ca", global_cfg.ca])
        if global_cfg.server_ca:
            args.extend(["--server-ca", str(global_cfg.server_ca)])
        for contact in global_cfg.contact:
            args.extend(["--contact", contact])
        if agree_tos:
            args.append("--agree-tos")
        if global_cfg.gssapi_keytab:
            args.extend(["--gssapi-keytab", str(global_cfg.gssapi_keytab)])
        elif global_cfg.eab_kid and global_cfg.eab_key:
            args.extend(
                [
                    "--eab-kid",
                    global_cfg.eab_kid,
                    "--eab-key",
                    global_cfg.eab_key,
                    "--eab-alg",
                    global_cfg.eab_alg,
                ]
            )
        return self._run(args, dry_run=dry_run)

    def issue(self, cert: CertConfig, dry_run: bool = False) -> subprocess.CompletedProcess[str]:
        """Issue a new certificate via `akamu-cli issue`."""
        if not dry_run:
            cert.out_cert.parent.mkdir(parents=True, exist_ok=True)
            cert.out_key.parent.mkdir(parents=True, exist_ok=True)
            cert.account_key.parent.mkdir(parents=True, exist_ok=True)
        args = ["issue", *_common_acme_args(cert)]
        return self._run(args, extra_env=cert.dns_hook_env or None, dry_run=dry_run)

    def renew(
        self,
        cert: CertConfig,
        force: bool = False,
        dry_run: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Renew an existing certificate via `akamu-cli renew` (ARI-aware)."""
        if not dry_run:
            cert.out_cert.parent.mkdir(parents=True, exist_ok=True)
            cert.out_key.parent.mkdir(parents=True, exist_ok=True)

        if cert.renewal_config and cert.renewal_config.exists():
            args = ["renew", "--renewal-config", str(cert.renewal_config)]
            if force:
                args.append("--force")
        else:
            args = ["renew", *_common_acme_args(cert)]
            if cert.out_cert.exists():
                args.extend(["--cert", str(cert.out_cert)])
            if force:
                args.append("--force")

        return self._run(args, extra_env=cert.dns_hook_env or None, dry_run=dry_run)

    def revoke(
        self,
        cert: CertConfig,
        reason: int | None = None,
        dry_run: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Revoke an issued certificate via `akamu-cli revoke`."""
        args = [
            "revoke",
            "--server",
            cert.server,
            "--account-key",
            str(cert.account_key),
            "--cert",
            str(cert.out_cert),
        ]
        if cert.ca:
            args.extend(["--ca", cert.ca])
        if reason is not None:
            args.extend(["--reason", str(reason)])
        return self._run(args, dry_run=dry_run)

    def import_certbot(
        self,
        certbot_dir: Path,
        account_key: Path,
        cert_dir: Path | None = None,
        server: str | None = None,
        domains: list[str] | None = None,
        dns_challenge: str = "dns-01",
        dns_hook: str | None = None,
        list_only: bool = False,
        dry_run: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Invoke `akamu-cli import certbot`."""
        args = ["import", "certbot", "--certbot-dir", str(certbot_dir)]
        if list_only:
            args.append("--list")
            return self._run(args, dry_run=False)

        args.extend(["--account-key", str(account_key)])
        if cert_dir:
            args.extend(["--cert-dir", str(cert_dir)])
        if server:
            args.extend(["--server", server])
        for domain in domains or []:
            args.extend(["-d", domain])
        if dns_challenge:
            args.extend(["--dns-challenge", dns_challenge])
        if dns_hook:
            args.extend(["--dns-hook", dns_hook])
        if dry_run:
            args.append("--dry-run")
        return self._run(args, dry_run=False)
