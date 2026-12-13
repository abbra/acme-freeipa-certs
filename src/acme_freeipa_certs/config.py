"""Configuration loading and validation for acme-freeipa-certs."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    import tomli as tomllib  # type: ignore[no-redef]


DEFAULT_CONFIG_DIR = Path("/etc/acme-freeipa-certs")
DEFAULT_STATE_DIR = Path("/var/lib/acme-freeipa-certs")
DEFAULT_PKI_DIR = Path("/etc/pki/acme-freeipa-certs")
DEFAULT_IPA_PASSWDS_DIR = Path("/var/lib/ipa/passwds")
DEFAULT_ACME_SERVER = "https://acme-v02.api.letsencrypt.org/directory"
DEFAULT_SYSTEM_CA_BUNDLE = Path("/etc/pki/tls/certs/ca-bundle.crt")
DEFAULT_AKAMU_CLI = "/usr/bin/akamu-cli"

VALID_MODES = ("ipa", "split-vhost")
VALID_CHALLENGES = ("http-01", "dns-01", "dns-persist-01")
VALID_IPA_SERVICES = ("http", "dirsrv", "pkinit")


class ConfigError(ValueError):
    """Raised when configuration is invalid or incomplete."""


@dataclass
class GlobalConfig:
    """Global settings loaded from config.toml."""

    akamu_cli: str = DEFAULT_AKAMU_CLI
    server: str = DEFAULT_ACME_SERVER
    ca: str | None = None
    server_ca: Path | None = None
    account_key: Path = DEFAULT_STATE_DIR / "account.key.pem"
    account_key_type: str = "ec:P-256"
    cert_key_type: str = "ec:P-256"
    contact: list[str] = field(default_factory=list)
    state_dir: Path = DEFAULT_STATE_DIR
    pki_dir: Path = DEFAULT_PKI_DIR
    http_port: int = 8880
    poll_timeout: int = 120
    eab_kid: str | None = None
    eab_key: str | None = None
    eab_alg: str = "HS256"
    gssapi_keytab: Path | None = None
    system_ca_bundle: Path = DEFAULT_SYSTEM_CA_BUNDLE


@dataclass
class IpaDeployConfig:
    """Deployment settings for integrated FreeIPA mode."""

    services: list[str] = field(default_factory=lambda: ["http"])
    sync_ca_chain: bool = True
    dirman_password_file: Path | None = None
    restart_services: bool = True
    restart_via_ipactl: bool = False


@dataclass
class VhostDeployConfig:
    """Deployment settings for split Apache VirtualHost mode."""

    cert_path: Path
    key_path: Path
    reload_httpd: bool = True
    test_httpd_config: bool = True
    ipa_hostname: str | None = None
    encrypt_key: bool = True
    server_name: str | None = None
    port: int = 443
    ipa_passwds_dir: Path = DEFAULT_IPA_PASSWDS_DIR
    rotate_passphrase: bool = False
    key_type_override: str | None = None


@dataclass
class CertConfig:
    """Configuration for a single managed ACME certificate."""

    name: str
    mode: str
    domains: list[str]
    enabled: bool = True
    challenge: str = "http-01"
    http_port: int = 8880
    dns_hook: str | None = None
    dns_hook_env: dict[str, str] = field(default_factory=dict)
    server: str = DEFAULT_ACME_SERVER
    ca: str | None = None
    server_ca: Path | None = None
    account_key: Path = DEFAULT_STATE_DIR / "account.key.pem"
    account_key_type: str = "ec:P-256"
    cert_key_type: str = "ec:P-256"
    profile: str | None = None
    poll_timeout: int = 120
    eab_kid: str | None = None
    eab_key: str | None = None
    eab_alg: str = "HS256"
    gssapi_keytab: Path | None = None
    renewal_config: Path | None = None
    out_cert: Path = DEFAULT_STATE_DIR / "certs/default/fullchain.pem"
    out_key: Path = DEFAULT_STATE_DIR / "certs/default/privkey.pem"
    ipa: IpaDeployConfig = field(default_factory=IpaDeployConfig)
    vhost: VhostDeployConfig | None = None
    post_deploy_hook: str | None = None
    source_path: Path | None = None


def _opt_path(value: Any) -> Path | None:
    if value is None or value == "":
        return None
    return Path(str(value))


def _validate_port(port: Any, label: str) -> int:
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise ConfigError(f"{label} must be an integer between 1 and 65535, got {port!r}")
    return port


def resolve_config_dir(config_dir: Path | str | None = None) -> Path:
    """Resolve the configuration directory from argument, env var, or default."""
    if config_dir is not None:
        return Path(config_dir)
    env_dir = os.environ.get("ACME_FREEIPA_CONFIG_DIR")
    if env_dir:
        return Path(env_dir)
    return DEFAULT_CONFIG_DIR


def load_global_config(config_dir: Path) -> GlobalConfig:
    """Load global configuration from <config_dir>/config.toml if present."""
    cfg_file = config_dir / "config.toml"
    if not cfg_file.exists():
        return GlobalConfig()

    try:
        raw = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ConfigError(f"Failed to parse {cfg_file}: {exc}") from exc

    acme = raw.get("acme", {})
    paths = raw.get("paths", {})
    challenge = raw.get("challenge", {})

    state_dir = Path(paths.get("state_dir", DEFAULT_STATE_DIR))
    pki_dir = Path(paths.get("pki_dir", DEFAULT_PKI_DIR))
    account_key = Path(acme.get("account_key", state_dir / "account.key.pem"))

    contacts = acme.get("contact", [])
    if isinstance(contacts, str):
        contacts = [contacts]
    if not isinstance(contacts, list) or not all(isinstance(c, str) for c in contacts):
        raise ConfigError(f"{cfg_file}: acme.contact must be a string or list of strings")

    http_port = _validate_port(challenge.get("http_port", 8880), f"{cfg_file}: challenge.http_port")

    eab_kid = acme.get("eab_kid")
    eab_key = acme.get("eab_key")
    gssapi_keytab = _opt_path(acme.get("gssapi_keytab"))
    if gssapi_keytab and (eab_kid or eab_key):
        raise ConfigError(f"{cfg_file}: gssapi_keytab is mutually exclusive with eab_kid/eab_key")

    return GlobalConfig(
        akamu_cli=str(paths.get("akamu_cli", DEFAULT_AKAMU_CLI)),
        server=str(acme.get("server", DEFAULT_ACME_SERVER)),
        ca=acme.get("ca"),
        server_ca=_opt_path(acme.get("server_ca")),
        account_key=account_key,
        account_key_type=str(acme.get("account_key_type", "ec:P-256")),
        cert_key_type=str(acme.get("cert_key_type", "ec:P-256")),
        contact=list(contacts),
        state_dir=state_dir,
        pki_dir=pki_dir,
        http_port=http_port,
        poll_timeout=int(acme.get("poll_timeout", 120)),
        eab_kid=eab_kid,
        eab_key=eab_key,
        eab_alg=str(acme.get("eab_alg", "HS256")),
        gssapi_keytab=gssapi_keytab,
        system_ca_bundle=Path(paths.get("system_ca_bundle", DEFAULT_SYSTEM_CA_BUNDLE)),
    )


def load_cert_config(cert_file: Path, global_cfg: GlobalConfig) -> CertConfig:
    """Load and validate a single certificate configuration TOML file."""
    try:
        raw = tomllib.loads(cert_file.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ConfigError(f"Failed to parse {cert_file}: {exc}") from exc

    name = str(raw.get("name", cert_file.stem)).strip()
    if not name or "/" in name or name in (".", ".."):
        raise ConfigError(f"{cert_file}: invalid certificate name {name!r}")

    enabled = bool(raw.get("enabled", True))

    mode = str(raw.get("mode", "")).strip()
    if mode not in VALID_MODES:
        raise ConfigError(
            f"{cert_file}: mode must be one of {', '.join(VALID_MODES)}, got {mode!r}"
        )

    domains = raw.get("domains")
    if not isinstance(domains, list) or not domains or not all(isinstance(d, str) and d.strip() for d in domains):
        raise ConfigError(f"{cert_file}: domains must be a non-empty list of domain names")
    domains = [d.strip() for d in domains]

    challenge_raw = raw.get("challenge", "http-01")
    if isinstance(challenge_raw, dict):
        challenge = str(challenge_raw.get("type", "http-01"))
        http_port = _validate_port(
            challenge_raw.get("http_port", global_cfg.http_port),
            f"{cert_file}: challenge.http_port",
        )
        dns_hook = challenge_raw.get("dns_hook")
        dns_hook_env = {
            str(k): str(v) for k, v in (challenge_raw.get("dns_hook_env") or {}).items()
        }
    else:
        challenge = str(challenge_raw)
        http_port = _validate_port(
            raw.get("http_port", global_cfg.http_port),
            f"{cert_file}: http_port",
        )
        dns_hook = raw.get("dns_hook")
        dns_hook_env = {
            str(k): str(v) for k, v in (raw.get("dns_hook_env") or {}).items()
        }

    if challenge not in VALID_CHALLENGES:
        raise ConfigError(
            f"{cert_file}: challenge must be one of {', '.join(VALID_CHALLENGES)}, got {challenge!r}"
        )
    if challenge in ("dns-01", "dns-persist-01") and not dns_hook:
        raise ConfigError(f"{cert_file}: challenge {challenge!r} requires dns_hook")

    acme = raw.get("acme", {})
    eab_kid = acme.get("eab_kid", global_cfg.eab_kid)
    eab_key = acme.get("eab_key", global_cfg.eab_key)
    gssapi_keytab = (
        _opt_path(acme["gssapi_keytab"])
        if "gssapi_keytab" in acme
        else global_cfg.gssapi_keytab
    )
    if gssapi_keytab and (eab_kid or eab_key):
        raise ConfigError(f"{cert_file}: gssapi_keytab is mutually exclusive with eab_kid/eab_key")

    cert_state_dir = global_cfg.state_dir / "certs" / name
    out_cert = Path(raw.get("out_cert", cert_state_dir / "fullchain.pem"))
    out_key = Path(raw.get("out_key", cert_state_dir / "privkey.pem"))

    ipa_raw = raw.get("ipa", {})
    services = ipa_raw.get("services", ["http"])
    if not isinstance(services, list) or not services:
        raise ConfigError(f"{cert_file}: ipa.services must be a non-empty list")
    invalid_svcs = [s for s in services if s not in VALID_IPA_SERVICES]
    if invalid_svcs:
        raise ConfigError(
            f"{cert_file}: unknown ipa.services {invalid_svcs!r}; valid: {', '.join(VALID_IPA_SERVICES)}"
        )
    ipa_cfg = IpaDeployConfig(
        services=list(services),
        sync_ca_chain=bool(ipa_raw.get("sync_ca_chain", True)),
        dirman_password_file=_opt_path(ipa_raw.get("dirman_password_file")),
        restart_services=bool(ipa_raw.get("restart_services", True)),
        restart_via_ipactl=bool(ipa_raw.get("restart_via_ipactl", False)),
    )

    vhost_cfg: VhostDeployConfig | None = None
    if mode == "split-vhost":
        vhost_raw = raw.get("vhost", {})
        default_vhost_dir = global_cfg.pki_dir / name
        vhost_port = _validate_port(vhost_raw.get("port", 443), f"{cert_file}: vhost.port")
        vhost_cfg = VhostDeployConfig(
            cert_path=Path(vhost_raw.get("cert_path", default_vhost_dir / "fullchain.pem")),
            key_path=Path(vhost_raw.get("key_path", default_vhost_dir / "privkey.pem")),
            reload_httpd=bool(vhost_raw.get("reload_httpd", True)),
            test_httpd_config=bool(vhost_raw.get("test_httpd_config", True)),
            ipa_hostname=vhost_raw.get("ipa_hostname"),
            encrypt_key=bool(vhost_raw.get("encrypt_key", True)),
            server_name=vhost_raw.get("server_name"),
            port=vhost_port,
            ipa_passwds_dir=Path(vhost_raw.get("ipa_passwds_dir", DEFAULT_IPA_PASSWDS_DIR)),
            rotate_passphrase=bool(vhost_raw.get("rotate_passphrase", False)),
            key_type_override=vhost_raw.get("key_type_override"),
        )

    return CertConfig(
        name=name,
        mode=mode,
        domains=domains,
        enabled=enabled,
        challenge=challenge,
        http_port=http_port,
        dns_hook=str(dns_hook) if dns_hook else None,
        dns_hook_env=dns_hook_env,
        server=str(acme.get("server", global_cfg.server)),
        ca=acme.get("ca", global_cfg.ca),
        server_ca=_opt_path(acme["server_ca"]) if "server_ca" in acme else global_cfg.server_ca,
        account_key=Path(acme.get("account_key", global_cfg.account_key)),
        account_key_type=str(acme.get("account_key_type", global_cfg.account_key_type)),
        cert_key_type=str(acme.get("cert_key_type", global_cfg.cert_key_type)),
        profile=acme.get("profile"),
        poll_timeout=int(acme.get("poll_timeout", global_cfg.poll_timeout)),
        eab_kid=eab_kid,
        eab_key=eab_key,
        eab_alg=str(acme.get("eab_alg", global_cfg.eab_alg)),
        gssapi_keytab=gssapi_keytab,
        renewal_config=_opt_path(acme.get("renewal_config")),
        out_cert=out_cert,
        out_key=out_key,
        ipa=ipa_cfg,
        vhost=vhost_cfg,
        post_deploy_hook=raw.get("post_deploy_hook"),
        source_path=cert_file,
    )


def load_all_certs(config_dir: Path, global_cfg: GlobalConfig) -> list[CertConfig]:
    """Load all certificate configurations from <config_dir>/certs.d/*.toml."""
    certs_dir = config_dir / "certs.d"
    if not certs_dir.exists():
        return []

    certs: list[CertConfig] = []
    seen_names: set[str] = set()
    for path in sorted(certs_dir.glob("*.toml")):
        cert = load_cert_config(path, global_cfg)
        if cert.name in seen_names:
            raise ConfigError(f"Duplicate certificate name {cert.name!r} in {path}")
        seen_names.add(cert.name)
        certs.append(cert)
    return certs
