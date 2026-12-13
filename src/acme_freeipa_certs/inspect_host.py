"""Read-only host inspection and change-planning (`acme-ipa-cert inspect`).

Never modifies files, never restarts services, and never prints secret contents
(such as passphrases from /var/lib/ipa/passwds/).
"""

from __future__ import annotations

import configparser
import json
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .config import GlobalConfig, load_all_certs, load_global_config
from .migrate import render_cert_toml
from .x509 import X509Error, detect_mod_ssl_key_type, file_leaf_info

VHOST_BLOCK_RE = re.compile(
    r"<VirtualHost\s+([^>]+)>(.*?)</VirtualHost>",
    re.IGNORECASE | re.DOTALL,
)


@dataclass
class VhostFinding:
    """Discovered Apache VirtualHost block."""

    source_file: str
    listen: str
    server_name: str | None = None
    server_aliases: list[str] = field(default_factory=list)
    ssl_engine: bool = False
    cert_file: str | None = None
    key_file: str | None = None
    cert_cn: str | None = None
    cert_issuer: str | None = None
    cert_not_after: str | None = None
    key_encrypted: bool | None = None
    key_type: str | None = None
    role: str = "http"  # "ipa-https", "external-https", "http"


@dataclass
class HostInspection:
    """Complete read-only snapshot of a FreeIPA / Apache host."""

    ipa_host: str | None = None
    ipa_realm: str | None = None
    ipa_domain: str | None = None
    ipa_httpd_cert: dict[str, Any] | None = None
    ipa_passwds: list[str] = field(default_factory=list)
    ipa_pwdreader_present: bool = False
    ssl_passphrase_dialog: str | None = None
    vhosts: list[VhostFinding] = field(default_factory=list)
    has_ipa_rewrite: bool = False
    has_acme_challenge_conf: bool = False
    ipa_rewrite_exempts_acme: bool = False
    certbot_domains: list[str] = field(default_factory=list)
    certmonger_tracks_httpd: bool | None = None
    configured_certs: list[str] = field(default_factory=list)
    selinux_mode: str | None = None
    httpd_can_network_connect: bool | None = None
    akamu_cli_path: str | None = None
    active_timers: dict[str, str] = field(default_factory=dict)
    recommendations: list[str] = field(default_factory=list)
    suggested_configs: dict[str, str] = field(default_factory=dict)


def _strip_apache_comments(text: str) -> str:
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        lines.append(line)
    return "\n".join(lines)


def _is_key_encrypted(key_path: Path) -> bool | None:
    if not key_path.exists():
        return None
    try:
        head = key_path.read_text(encoding="utf-8", errors="ignore")[:512]
    except OSError:
        return None
    if "BEGIN ENCRYPTED PRIVATE KEY" in head or "Proc-Type: 4,ENCRYPTED" in head:
        return True
    if "BEGIN " in head and "PRIVATE KEY" in head:
        return False
    return None


def parse_ipa_default_conf(path: Path = Path("/etc/ipa/default.conf")) -> dict[str, str]:
    """Read host/realm/domain from /etc/ipa/default.conf if present."""
    if not path.exists():
        return {}
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(path, encoding="utf-8")
    except Exception:
        return {}
    if not parser.has_section("global"):
        return {}
    g = parser["global"]
    return {
        k: g[k].strip()
        for k in ("host", "realm", "domain", "server")
        if k in g and g[k].strip()
    }


def parse_apache_vhosts(httpd_conf_dir: Path, ipa_host: str | None = None) -> tuple[list[VhostFinding], str | None]:
    """Parse VirtualHost blocks and global SSLPassPhraseDialog from Apache conf.d/*.conf."""
    vhosts: list[VhostFinding] = []
    passphrase_dialog: str | None = None

    if not httpd_conf_dir.exists():
        return vhosts, passphrase_dialog

    for conf_file in sorted(httpd_conf_dir.glob("*.conf")):
        try:
            raw = conf_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        cleaned = _strip_apache_comments(raw)

        ppd = re.search(r"^\s*SSLPassPhraseDialog\s+(.+?)\s*$", cleaned, re.IGNORECASE | re.MULTILINE)
        if ppd:
            passphrase_dialog = ppd.group(1).strip()

        for match in VHOST_BLOCK_RE.finditer(cleaned):
            listen = match.group(1).strip()
            body = match.group(2)

            sn_m = re.search(r"^\s*ServerName\s+(\S+)", body, re.IGNORECASE | re.MULTILINE)
            server_name = sn_m.group(1).strip() if sn_m else None

            aliases: list[str] = []
            for al_m in re.finditer(r"^\s*ServerAlias\s+(.+)$", body, re.IGNORECASE | re.MULTILINE):
                aliases.extend(al_m.group(1).split())

            ssl_on = bool(re.search(r"^\s*SSLEngine\s+on\b", body, re.IGNORECASE | re.MULTILINE))
            cert_m = re.search(r"^\s*SSLCertificateFile\s+\"?([^\"\s]+)\"?", body, re.IGNORECASE | re.MULTILINE)
            key_m = re.search(r"^\s*SSLCertificateKeyFile\s+\"?([^\"\s]+)\"?", body, re.IGNORECASE | re.MULTILINE)

            cert_file = cert_m.group(1) if cert_m else None
            key_file = key_m.group(1) if key_m else None

            finding = VhostFinding(
                source_file=str(conf_file),
                listen=listen,
                server_name=server_name,
                server_aliases=aliases,
                ssl_engine=ssl_on,
                cert_file=cert_file,
                key_file=key_file,
            )

            if cert_file:
                try:
                    info = file_leaf_info(Path(cert_file))
                except (X509Error, OSError):
                    info = None
                if info:
                    finding.cert_cn = info.cn
                    finding.cert_issuer = info.issuer
                    finding.cert_not_after = info.not_after

            if key_file:
                kp = Path(key_file)
                finding.key_encrypted = _is_key_encrypted(kp)
                if finding.key_encrypted is False:
                    try:
                        finding.key_type = detect_mod_ssl_key_type(kp)
                    except (X509Error, OSError):
                        pass

            if ssl_on or cert_file:
                is_ipa_cert_path = cert_file == "/var/lib/ipa/certs/httpd.crt"
                is_ipa_host = bool(ipa_host and server_name and server_name.lower() == ipa_host.lower())
                if is_ipa_cert_path or (is_ipa_host and not cert_file):
                    finding.role = "ipa-https"
                else:
                    finding.role = "external-https"
            else:
                finding.role = "http"

            vhosts.append(finding)

    return vhosts, passphrase_dialog


def _check_certmonger_httpd() -> bool | None:
    if not shutil.which("ipa-getcert"):
        return None
    proc = subprocess.run(["ipa-getcert", "list"], text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        return None
    return "/var/lib/ipa/certs/httpd.crt" in proc.stdout


def _check_selinux() -> tuple[str | None, bool | None]:
    getenforce = shutil.which("getenforce")
    if not getenforce:
        return None, None
    mode = subprocess.run([getenforce], text=True, capture_output=True, check=False).stdout.strip()
    getsebool = shutil.which("getsebool")
    if not getsebool:
        return mode, None
    bproc = subprocess.run([getsebool, "httpd_can_network_connect"], text=True, capture_output=True, check=False)
    if bproc.returncode != 0:
        return mode, None
    return mode, ("--> on" in bproc.stdout)


def _check_timers() -> dict[str, str]:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return {}
    states: dict[str, str] = {}
    for unit in ("acme-freeipa-certs-renew.timer", "certbot-renew.timer"):
        proc = subprocess.run([systemctl, "is-enabled", unit], text=True, capture_output=True, check=False)
        out = (proc.stdout or proc.stderr).strip().splitlines()
        states[unit] = out[0] if out else "unknown"
    return states


def inspect_host(
    config_dir: Path,
    httpd_conf_dir: Path = Path("/etc/httpd/conf.d"),
    ipa_default_conf: Path = Path("/etc/ipa/default.conf"),
    ipa_httpd_cert_path: Path = Path("/var/lib/ipa/certs/httpd.crt"),
    ipa_passwds_dir: Path = Path("/var/lib/ipa/passwds"),
    ipa_pwdreader_path: Path = Path("/usr/libexec/ipa/ipa-httpd-pwdreader"),
    certbot_dir: Path = Path("/etc/letsencrypt"),
) -> HostInspection:
    """Inspect the host read-only and build a change plan without modifying anything."""
    report = HostInspection()

    try:
        global_cfg = load_global_config(config_dir)
    except Exception:
        global_cfg = GlobalConfig()

    report.akamu_cli_path = shutil.which(global_cfg.akamu_cli)

    try:
        report.configured_certs = [c.name for c in load_all_certs(config_dir, global_cfg)]
    except Exception:
        report.configured_certs = []

    ipa_meta = parse_ipa_default_conf(ipa_default_conf)
    report.ipa_host = ipa_meta.get("host")
    report.ipa_realm = ipa_meta.get("realm")
    report.ipa_domain = ipa_meta.get("domain")

    if ipa_httpd_cert_path.exists():
        try:
            info = file_leaf_info(ipa_httpd_cert_path)
            if info:
                report.ipa_httpd_cert = {
                    "path": str(ipa_httpd_cert_path),
                    "cn": info.cn,
                    "issuer": info.issuer,
                    "not_after": info.not_after,
                    "sha256": info.sha256_fingerprint[:16],
                }
        except (X509Error, OSError):
            pass

    if ipa_passwds_dir.exists():
        try:
            report.ipa_passwds = sorted(p.name for p in ipa_passwds_dir.iterdir() if p.is_file())
        except OSError:
            pass
    report.ipa_pwdreader_present = ipa_pwdreader_path.exists()

    report.vhosts, report.ssl_passphrase_dialog = parse_apache_vhosts(httpd_conf_dir, report.ipa_host)

    ipa_rewrite = httpd_conf_dir / "ipa-rewrite.conf"
    report.has_ipa_rewrite = ipa_rewrite.exists()
    if ipa_rewrite.exists():
        try:
            rw_text = ipa_rewrite.read_text(encoding="utf-8", errors="ignore")
            report.ipa_rewrite_exempts_acme = "acme-challenge" in rw_text
        except OSError:
            pass

    report.has_acme_challenge_conf = (httpd_conf_dir / "00-acme-freeipa-challenge.conf").exists()

    live_dir = certbot_dir / "live"
    if live_dir.exists():
        try:
            report.certbot_domains = sorted(
                p.name for p in live_dir.iterdir() if p.is_dir() and not p.name.startswith(".")
            )
        except OSError:
            pass

    report.certmonger_tracks_httpd = _check_certmonger_httpd()
    report.selinux_mode, report.httpd_can_network_connect = _check_selinux()
    report.active_timers = _check_timers()

    _build_recommendations(report)
    return report


def _build_recommendations(report: HostInspection) -> None:
    recs = report.recommendations

    if not report.akamu_cli_path:
        recs.append("Install akamu-client from COPR abbra/pqc (`dnf copr enable abbra/pqc && dnf install akamu-client`).")

    if not report.has_acme_challenge_conf and not report.ipa_rewrite_exempts_acme:
        recs.append(
            "Install `/etc/httpd/conf.d/00-acme-freeipa-challenge.conf` via "
            "`acme-ipa-cert render-apache challenge --out /etc/httpd/conf.d/00-acme-freeipa-challenge.conf` "
            "so HTTP-01 challenges are proxied before `ipa-rewrite.conf` (not needed if using DNS-01 only)."
        )

    if report.selinux_mode and report.selinux_mode.lower() == "enforcing" and report.httpd_can_network_connect is False:
        recs.append(
            "SELinux is Enforcing and `httpd_can_network_connect` is off; run "
            "`setsebool -P httpd_can_network_connect on` if using HTTP-01 ProxyPass."
        )

    external_vhosts = [v for v in report.vhosts if v.role == "external-https"]
    ipa_vhosts = [v for v in report.vhosts if v.role == "ipa-https"]
    uses_ipa_pwdreader = bool(
        report.ssl_passphrase_dialog and "ipa-httpd-pwdreader" in report.ssl_passphrase_dialog
    )

    if external_vhosts and (ipa_vhosts or report.ipa_httpd_cert):
        recs.append(
            f"Detected split-setup: FreeIPA ({report.ipa_host or 'default vhost'}) uses its own IPA certificate "
            f"while {len(external_vhosts)} external HTTPS VirtualHost(s) run on the same Apache instance. "
            "Use `mode = \"split-vhost\"` for the external vhost(s) so FreeIPA's cert and CA store stay untouched."
        )

    for v in external_vhosts:
        if not v.server_name:
            continue
        domains = [v.server_name, *v.server_aliases]
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", v.server_name)
        if uses_ipa_pwdreader:
            has_pw = any(p.startswith(f"{v.server_name}-") for p in report.ipa_passwds)
            if v.key_encrypted is False:
                recs.append(
                    f"VirtualHost `{v.server_name}` currently uses an unencrypted key ({v.key_file}). "
                    "With `encrypt_key = true` (default), `acme-ipa-cert` will encrypt it and provision "
                    f"`/var/lib/ipa/passwds/{v.server_name}-443-<ALG>` for `ipa-httpd-pwdreader`."
                )
            elif v.key_encrypted is True and not has_pw:
                recs.append(
                    f"VirtualHost `{v.server_name}` uses an encrypted key but no matching entry was found in "
                    f"`/var/lib/ipa/passwds/{v.server_name}-*`; `acme-ipa-cert deploy` will create one."
                )
        if safe_name not in report.configured_certs:
            port_match = re.search(r":(\d+)$", v.listen)
            vhost_port = int(port_match.group(1)) if port_match else 443
            report.suggested_configs[f"{safe_name}.toml"] = render_cert_toml(
                name=safe_name,
                mode="split-vhost",
                domains=domains,
                challenge="http-01",
                vhost_cert_path=Path(v.cert_file) if v.cert_file else None,
                vhost_key_path=Path(v.key_file) if v.key_file else None,
                vhost_ipa_hostname=report.ipa_host,
                vhost_server_name=v.server_name,
                vhost_port=vhost_port,
            )
            if not report.certbot_domains:
                recs.append(
                    f"VirtualHost `{v.server_name}` appears to use a manually provisioned certificate "
                    f"({v.cert_file or 'unknown path'}, issuer={v.cert_issuer or 'unknown'}). "
                    f"After writing `/etc/acme-freeipa-certs/certs.d/{safe_name}.toml`, you can test "
                    f"ACME issuance without touching the live certificate via "
                    f"`acme-ipa-cert issue --cert {safe_name} --no-deploy`, then cut over atomically with "
                    f"`acme-ipa-cert deploy --cert {safe_name}`."
                )

    if report.certbot_domains:
        recs.append(
            f"Found existing Certbot lineage(s) in `/etc/letsencrypt/live`: {', '.join(report.certbot_domains)}. "
            "Preview migration with `acme-ipa-cert migrate certbot --list` and `--dry-run`."
        )

    if report.active_timers.get("certbot-renew.timer") == "enabled":
        recs.append(
            "Legacy `certbot-renew.timer` is enabled; disable it after cutting over to `acme-freeipa-certs-renew.timer`."
        )

    if report.active_timers.get("acme-freeipa-certs-renew.timer") not in ("enabled", "static"):
        recs.append("Enable automated ARI-aware renewals with `systemctl enable --now acme-freeipa-certs-renew.timer`.")

    if not report.configured_certs:
        recs.append("No certificates are configured in `/etc/acme-freeipa-certs/certs.d/` yet.")


def format_inspection_text(report: HostInspection, show_suggested_configs: bool = False) -> str:
    """Format a HostInspection as a readable plain-text audit report."""
    lines: list[str] = []
    lines.append("=== Host & FreeIPA State (read-only) ===")
    lines.append(f"  IPA host:             {report.ipa_host or '(not detected)'}")
    if report.ipa_realm:
        lines.append(f"  IPA realm / domain:   {report.ipa_realm} / {report.ipa_domain or '-'}")
    if report.ipa_httpd_cert:
        c = report.ipa_httpd_cert
        lines.append(f"  IPA httpd cert:       {c['path']} (CN={c['cn']}, issuer={c['issuer']}, expires={c['not_after']})")
    else:
        lines.append("  IPA httpd cert:       (not found)")
    lines.append(f"  certmonger httpd:     {report.certmonger_tracks_httpd}")
    lines.append(f"  ipa-httpd-pwdreader:  {'present' if report.ipa_pwdreader_present else 'not found'}")
    lines.append(f"  SSLPassPhraseDialog:  {report.ssl_passphrase_dialog or '(not found in conf.d)'}")
    lines.append(f"  /var/lib/ipa/passwds: {', '.join(report.ipa_passwds) if report.ipa_passwds else '(none)'}")

    lines.append("")
    lines.append("=== Apache VirtualHosts & Rewrite State ===")
    lines.append(f"  ipa-rewrite.conf:              {'present' if report.has_ipa_rewrite else 'not found'}")
    lines.append(f"  00-acme-freeipa-challenge.conf: {'present' if report.has_acme_challenge_conf else 'not found'}")
    if report.vhosts:
        for v in report.vhosts:
            aliases = f" (aliases: {', '.join(v.server_aliases)})" if v.server_aliases else ""
            enc = (
                "encrypted"
                if v.key_encrypted is True
                else ("plaintext" if v.key_encrypted is False else "unknown")
            )
            lines.append(f"  - [{v.role}] {v.server_name or '(no ServerName)'}{aliases} on {v.listen} ({v.source_file})")
            if v.cert_file:
                lines.append(
                    f"      cert: {v.cert_file} (CN={v.cert_cn or '?'}, issuer={v.cert_issuer or '?'}, expires={v.cert_not_after or '?'})"
                )
            if v.key_file:
                kt = f", type={v.key_type}" if v.key_type else ""
                lines.append(f"      key:  {v.key_file} ({enc}{kt})")
    else:
        lines.append("  (no VirtualHost blocks found in /etc/httpd/conf.d)")

    lines.append("")
    lines.append("=== ACME, SELinux & Timers ===")
    lines.append(f"  akamu-cli:            {report.akamu_cli_path or 'NOT FOUND'}")
    lines.append(f"  Configured certs.d:   {', '.join(report.configured_certs) if report.configured_certs else '(none)'}")
    lines.append(f"  Certbot lineages:     {', '.join(report.certbot_domains) if report.certbot_domains else '(none)'}")
    lines.append(f"  SELinux:              {report.selinux_mode or '(unavailable)'} (httpd_can_network_connect={report.httpd_can_network_connect})")
    if report.active_timers:
        for unit, state in report.active_timers.items():
            lines.append(f"  Timer {unit}: {state}")

    lines.append("")
    lines.append("=== What Needs Changes ===")
    if report.recommendations:
        for idx, rec in enumerate(report.recommendations, 1):
            lines.append(f"  {idx}. {rec}")
    else:
        lines.append("  No changes required.")

    if show_suggested_configs and report.suggested_configs:
        lines.append("")
        lines.append("=== Suggested certs.d Configs (preview only, not written) ===")
        for filename, content in report.suggested_configs.items():
            lines.append(f"--- /etc/acme-freeipa-certs/certs.d/{filename} ---")
            lines.append(content.rstrip())

    return "\n".join(lines) + "\n"


def format_inspection_json(report: HostInspection) -> str:
    """Serialize a HostInspection to formatted JSON."""
    return json.dumps(asdict(report), indent=2, sort_keys=True) + "\n"
