"""FreeIPA certificate and CA trust store integration."""

from __future__ import annotations

import json
import logging
import shlex
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from .config import CertConfig, GlobalConfig
from .x509 import ca_nickname, extract_ca_chain

logger = logging.getLogger(__name__)


class IpaError(RuntimeError):
    """Raised when a FreeIPA certificate or CA operation fails."""


def _run_cmd(
    cmd: list[str],
    dry_run: bool = False,
    redacted_cmd: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    shown = redacted_cmd if redacted_cmd is not None else cmd
    logger.info("Running: %s", shlex.join(shown))
    if dry_run:
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, text=True, capture_output=True, check=False)
    if proc.stdout:
        logger.debug("stdout:\n%s", proc.stdout.rstrip())
    if proc.stderr:
        logger.debug("stderr:\n%s", proc.stderr.rstrip())
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise IpaError(f"Command failed (rc={proc.returncode}): {shlex.join(shown)}: {detail}")
    return proc


def _load_ca_state(state_file: Path) -> dict[str, str]:
    if not state_file.exists():
        return {}
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items()}
    except Exception as exc:
        logger.warning("Ignoring unreadable CA state file %s: %s", state_file, exc)
    return {}


def _save_ca_state(state_file: Path, state: dict[str, str]) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(state_file)


def list_ipa_ca_nicknames() -> set[str]:
    """Return the set of CA nicknames currently reported by `ipa-cacert-manage list`."""
    if not shutil.which("ipa-cacert-manage"):
        return set()
    proc = subprocess.run(
        ["ipa-cacert-manage", "list"],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        logger.debug("ipa-cacert-manage list failed: %s", proc.stderr.strip())
        return set()
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def sync_ca_chain(
    fullchain_path: Path,
    global_cfg: GlobalConfig,
    force: bool = False,
    dry_run: bool = False,
) -> list[str]:
    """Ensure all CA certificates in fullchain (plus verified root) are trusted by IPA.

    Returns the list of CA nicknames newly installed into FreeIPA.
    """
    ca_entries = extract_ca_chain(
        fullchain_path,
        system_ca_bundle=global_cfg.system_ca_bundle,
    )
    if not ca_entries:
        logger.warning("No CA certificates found for %s", fullchain_path)
        return []

    state_file = global_cfg.state_dir / "installed_cas.json"
    installed_state = _load_ca_state(state_file)
    ipa_nicknames = set() if dry_run else list_ipa_ca_nicknames()

    newly_installed: list[str] = []
    with tempfile.TemporaryDirectory(prefix="acme-ipa-ca-") as tmpdir:
        for idx, (pem_block, info) in enumerate(ca_entries):
            nick = ca_nickname(info)
            already_present = (
                info.sha256_fingerprint in installed_state
                and (not ipa_nicknames or installed_state[info.sha256_fingerprint] in ipa_nicknames)
            ) or (nick in ipa_nicknames)

            if already_present and not force:
                logger.debug("CA already trusted in IPA: %s (%s)", nick, info.cn)
                continue

            ca_file = Path(tmpdir) / f"ca-{idx}.pem"
            ca_file.write_text(pem_block, encoding="utf-8")
            _run_cmd(
                ["ipa-cacert-manage", "install", str(ca_file), "-n", nick, "-t", "C,,"],
                dry_run=dry_run,
            )
            newly_installed.append(nick)
            installed_state[info.sha256_fingerprint] = nick

    if newly_installed or force:
        _run_cmd(["ipa-certupdate"], dry_run=dry_run)
        if not dry_run:
            _save_ca_state(state_file, installed_state)

    return newly_installed


def _read_dirman_password(password_file: Path) -> str:
    if not password_file.exists():
        raise IpaError(f"Directory Manager password file not found: {password_file}")
    mode = stat.S_IMODE(password_file.stat().st_mode)
    if mode & 0o077:
        logger.warning(
            "Password file %s has overly permissive mode %04o; recommend 0600",
            password_file,
            mode,
        )
    pw = password_file.read_text(encoding="utf-8").strip()
    if not pw:
        raise IpaError(f"Directory Manager password file is empty: {password_file}")
    return pw


def _detect_dirsrv_units() -> list[str]:
    if not shutil.which("systemctl"):
        return ["dirsrv.target"]
    proc = subprocess.run(
        [
            "systemctl",
            "list-units",
            "--type=service",
            "--state=active",
            "dirsrv@*",
            "--no-legend",
            "--plain",
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return ["dirsrv.target"]
    units = [line.split()[0] for line in proc.stdout.splitlines() if line.strip()]
    return units or ["dirsrv.target"]


def restart_ipa_services(cert: CertConfig, dry_run: bool = False) -> None:
    """Restart or reload FreeIPA services affected by the installed certificate."""
    if not cert.ipa.restart_services:
        logger.info("Skipping service restart (restart_services = false)")
        return

    if cert.ipa.restart_via_ipactl:
        _run_cmd(["ipactl", "restart"], dry_run=dry_run)
        return

    if "http" in cert.ipa.services:
        _run_cmd(["systemctl", "reload-or-restart", "httpd"], dry_run=dry_run)
    if "dirsrv" in cert.ipa.services:
        for unit in _detect_dirsrv_units():
            _run_cmd(["systemctl", "restart", unit], dry_run=dry_run)
    if "pkinit" in cert.ipa.services:
        _run_cmd(["systemctl", "restart", "krb5kdc"], dry_run=dry_run)


def deploy_ipa_cert(
    cert: CertConfig,
    global_cfg: GlobalConfig,
    force_ca_sync: bool = False,
    dry_run: bool = False,
) -> list[str]:
    """Install certificate into FreeIPA services and sync CA chain if enabled."""
    installed_cas: list[str] = []
    if cert.ipa.sync_ca_chain:
        installed_cas = sync_ca_chain(
            cert.out_cert,
            global_cfg,
            force=force_ca_sync,
            dry_run=dry_run,
        )

    cmd = ["ipa-server-certinstall"]
    redacted = ["ipa-server-certinstall"]

    service_flags = {"http": "-w", "dirsrv": "-d", "pkinit": "-k"}
    for svc in cert.ipa.services:
        flag = service_flags[svc]
        cmd.append(flag)
        redacted.append(flag)

    cmd.append("--pin=")
    redacted.append("--pin=")

    if cert.ipa.dirman_password_file is not None:
        pw = _read_dirman_password(cert.ipa.dirman_password_file)
        cmd.extend(["--dirman-password", pw])
        redacted.extend(["--dirman-password", "***"])

    cmd.extend([str(cert.out_key), str(cert.out_cert)])
    redacted.extend([str(cert.out_key), str(cert.out_cert)])

    _run_cmd(cmd, dry_run=dry_run, redacted_cmd=redacted)
    restart_ipa_services(cert, dry_run=dry_run)
    return installed_cas
