"""FreeIPA DNS-01 / DNS-PERSIST-01 hook for akamu-cli (`acme-ipa-dns-hook`).

Invoked by `akamu-cli` as:
    acme-ipa-dns-hook add
    acme-ipa-dns-hook remove

Environment variables provided by akamu-cli:
    AKAMU_DOMAIN    Domain being validated (may start with "*.")
    AKAMU_TXT       TXT record value to add/remove
    AKAMU_TOKEN     ACME challenge token (optional)
    AKAMU_KEY_AUTH  Key authorization string (optional)

Optional hook configuration environment variables:
    ACME_IPA_KEYTAB                 Kerberos keytab for non-interactive auth
    ACME_IPA_PRINCIPAL              Kerberos principal to kinit with keytab
    ACME_IPA_DNS_ZONE               Explicit FreeIPA DNS zone (skips auto-discovery)
    ACME_IPA_DNS_TTL                TTL in seconds for TXT record (default: 60)
    ACME_IPA_DNS_PROPAGATION_WAIT   Seconds to sleep after `add` (default: 5)
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

logger = logging.getLogger("acme-ipa-dns-hook")


class DnsHookError(RuntimeError):
    """Raised when FreeIPA DNS challenge management fails."""


def compute_record_name(domain: str, zone: str) -> str:
    """Compute the relative `_acme-challenge` record name within `zone`."""
    clean_domain = domain.strip().lower().rstrip(".")
    if clean_domain.startswith("*."):
        clean_domain = clean_domain[2:]

    clean_zone = zone.strip().lower().rstrip(".")
    if clean_domain == clean_zone:
        return "_acme-challenge"
    suffix = "." + clean_zone
    if not clean_domain.endswith(suffix):
        raise DnsHookError(f"Domain {domain!r} is not inside DNS zone {zone!r}")
    rel = clean_domain[: -len(suffix)]
    return f"_acme-challenge.{rel}"


def find_matching_zone(domain: str, zones: list[str]) -> str:
    """Select the longest matching DNS zone for `domain`."""
    clean_domain = domain.strip().lower().rstrip(".")
    if clean_domain.startswith("*."):
        clean_domain = clean_domain[2:]

    candidates: list[str] = []
    for raw_zone in zones:
        z = raw_zone.strip().lower().rstrip(".")
        if not z:
            continue
        if clean_domain == z or clean_domain.endswith("." + z):
            candidates.append(z)

    if not candidates:
        raise DnsHookError(f"No FreeIPA DNS zone matches domain {domain!r}")
    return max(candidates, key=len)


def discover_ipa_zones(env: dict[str, str]) -> list[str]:
    """Query FreeIPA for authoritative DNS zones via `ipa dnszone-find --raw`."""
    proc = subprocess.run(
        ["ipa", "dnszone-find", "--raw"],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise DnsHookError(f"ipa dnszone-find failed: {detail}")

    zones: list[str] = []
    for line in proc.stdout.splitlines():
        match = re.match(r"^\s*idnsname:\s*(\S+)\s*$", line, re.IGNORECASE)
        if match:
            zones.append(match.group(1))
    return zones


def _kinit_keytab(keytab: str, principal: str | None, env: dict[str, str]) -> None:
    cmd = ["kinit", "-k", "-t", keytab]
    if principal:
        cmd.append(principal)
    proc = subprocess.run(cmd, env=env, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise DnsHookError(f"kinit failed for keytab {keytab}: {detail}")


def run_dns_hook(action: str, env: dict[str, str] | None = None) -> None:
    """Execute the FreeIPA DNS hook for `add` or `remove`."""
    if action not in ("add", "remove"):
        raise DnsHookError(f"Action must be 'add' or 'remove', got {action!r}")

    work_env = dict(os.environ if env is None else env)
    domain = work_env.get("AKAMU_DOMAIN", "").strip()
    txt_value = work_env.get("AKAMU_TXT", "").strip()
    if not domain:
        raise DnsHookError("AKAMU_DOMAIN environment variable is required")
    if not txt_value:
        raise DnsHookError("AKAMU_TXT environment variable is required")

    keytab = work_env.get("ACME_IPA_KEYTAB", "").strip()
    principal = work_env.get("ACME_IPA_PRINCIPAL", "").strip() or None
    explicit_zone = work_env.get("ACME_IPA_DNS_ZONE", "").strip()
    ttl = work_env.get("ACME_IPA_DNS_TTL", "60").strip()
    wait_seconds = float(work_env.get("ACME_IPA_DNS_PROPAGATION_WAIT", "5"))

    ccache_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if keytab:
            ccache_dir = tempfile.TemporaryDirectory(prefix="acme-ipa-krb5-")
            ccache_path = Path(ccache_dir.name) / "ccache"
            work_env["KRB5CCNAME"] = f"FILE:{ccache_path}"
            _kinit_keytab(keytab, principal, work_env)

        zone = explicit_zone or find_matching_zone(domain, discover_ipa_zones(work_env))
        record_name = compute_record_name(domain, zone)

        if action == "add":
            cmd = [
                "ipa",
                "dnsrecord-add",
                zone,
                record_name,
                f"--txt-rec={txt_value}",
                f"--ttl={ttl}",
            ]
            proc = subprocess.run(cmd, env=work_env, text=True, capture_output=True, check=False)
            if proc.returncode != 0 and "no modifications to be performed" not in proc.stderr.lower():
                detail = (proc.stderr or proc.stdout).strip()
                raise DnsHookError(f"ipa dnsrecord-add failed: {detail}")
            if wait_seconds > 0:
                time.sleep(wait_seconds)
        else:
            cmd = [
                "ipa",
                "dnsrecord-del",
                zone,
                record_name,
                f"--txt-rec={txt_value}",
            ]
            proc = subprocess.run(cmd, env=work_env, text=True, capture_output=True, check=False)
            if proc.returncode != 0 and "not found" not in proc.stderr.lower():
                detail = (proc.stderr or proc.stdout).strip()
                raise DnsHookError(f"ipa dnsrecord-del failed: {detail}")
    finally:
        if ccache_dir is not None:
            ccache_dir.cleanup()


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(levelname)s: %(message)s")
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in ("add", "remove"):
        print("Usage: acme-ipa-dns-hook <add|remove>", file=sys.stderr)
        return 2
    try:
        run_dns_hook(args[0])
    except DnsHookError as exc:
        logger.error("%s", exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
