"""Tests for configuration loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from acme_freeipa_certs.config import (
    ConfigError,
    load_all_certs,
    load_cert_config,
    load_global_config,
)


def test_load_global_defaults(tmp_path: Path) -> None:
    cfg = load_global_config(tmp_path)
    assert cfg.akamu_cli == "/usr/bin/akamu-cli"
    assert cfg.http_port == 8880
    assert cfg.server == "https://acme-v02.api.letsencrypt.org/directory"


def test_load_global_custom(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text(
        """
[acme]
server = "https://ca.internal.example"
ca = "corp"
contact = ["mailto:ops@example.com"]
account_key_type = "ml-dsa-65"

[challenge]
http_port = 9080

[paths]
state_dir = "/tmp/state"
pki_dir = "/tmp/pki"
""",
        encoding="utf-8",
    )
    cfg = load_global_config(tmp_path)
    assert cfg.server == "https://ca.internal.example"
    assert cfg.ca == "corp"
    assert cfg.contact == ["mailto:ops@example.com"]
    assert cfg.account_key_type == "ml-dsa-65"
    assert cfg.http_port == 9080
    assert cfg.state_dir == Path("/tmp/state")
    assert cfg.account_key == Path("/tmp/state/account.key.pem")


def test_global_eab_gssapi_mutually_exclusive(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text(
        """
[acme]
eab_kid = "kid1"
eab_key = "secret"
gssapi_keytab = "/etc/krb5.keytab"
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="mutually exclusive"):
        load_global_config(tmp_path)


def test_load_ipa_and_split_vhost_certs(tmp_path: Path) -> None:
    global_cfg = load_global_config(tmp_path)
    certs_d = tmp_path / "certs.d"
    certs_d.mkdir()

    (certs_d / "01-ipa.toml").write_text(
        """
name = "ipa"
mode = "ipa"
domains = ["id.example.com"]

[challenge]
type = "dns-01"
dns_hook = "/usr/bin/acme-ipa-dns-hook"

[ipa]
services = ["http", "dirsrv"]
sync_ca_chain = true
""",
        encoding="utf-8",
    )

    (certs_d / "02-public.toml").write_text(
        """
name = "public-site"
mode = "split-vhost"
domains = ["example.com", "www.example.com"]

[vhost]
ipa_hostname = "id.example.com"
""",
        encoding="utf-8",
    )

    certs = load_all_certs(tmp_path, global_cfg)
    assert [c.name for c in certs] == ["ipa", "public-site"]

    ipa_cert, pub_cert = certs
    assert ipa_cert.mode == "ipa"
    assert ipa_cert.challenge == "dns-01"
    assert ipa_cert.ipa.services == ["http", "dirsrv"]

    assert pub_cert.mode == "split-vhost"
    assert pub_cert.vhost is not None
    assert pub_cert.vhost.cert_path == global_cfg.pki_dir / "public-site/fullchain.pem"
    assert pub_cert.vhost.ipa_hostname == "id.example.com"


def test_dns_challenge_requires_hook(tmp_path: Path) -> None:
    global_cfg = load_global_config(tmp_path)
    cert_file = tmp_path / "bad.toml"
    cert_file.write_text(
        """
mode = "ipa"
domains = ["id.example.com"]
challenge = "dns-01"
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="requires dns_hook"):
        load_cert_config(cert_file, global_cfg)


def test_duplicate_cert_name_rejected(tmp_path: Path) -> None:
    global_cfg = load_global_config(tmp_path)
    certs_d = tmp_path / "certs.d"
    certs_d.mkdir()
    content = 'name = "dup"\nmode = "ipa"\ndomains = ["a.example.com"]\n'
    (certs_d / "a.toml").write_text(content, encoding="utf-8")
    (certs_d / "b.toml").write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError, match="Duplicate certificate name"):
        load_all_certs(tmp_path, global_cfg)
