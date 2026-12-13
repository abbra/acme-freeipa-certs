"""Tests for FreeIPA DNS-01 hook, Certbot migration, and CLI."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from acme_freeipa_certs.cli import main as cli_main
from acme_freeipa_certs.config import GlobalConfig, load_cert_config
from acme_freeipa_certs.dns_hook import DnsHookError, compute_record_name, find_matching_zone, run_dns_hook
from acme_freeipa_certs.migrate import migrate_certbot


def test_dns_record_and_zone_matching() -> None:
    assert compute_record_name("example.com", "example.com") == "_acme-challenge"
    assert compute_record_name("*.example.com", "example.com") == "_acme-challenge"
    assert compute_record_name("id.example.com", "example.com.") == "_acme-challenge.id"
    assert compute_record_name("*.app.id.example.com", "id.example.com") == "_acme-challenge.app"

    zone = find_matching_zone("sub.id.example.com", ["example.com.", "id.example.com.", "example.org."])
    assert zone == "id.example.com"

    with pytest.raises(DnsHookError):
        find_matching_zone("other.org", ["example.com."])


def test_dns_hook_add_and_remove_with_keytab() -> None:
    cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        cmds.append(cmd)
        if cmd[:2] == ["ipa", "dnszone-find"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="  idnsname: example.com.\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    env = {
        "AKAMU_DOMAIN": "id.example.com",
        "AKAMU_TXT": "token-value-123",
        "ACME_IPA_KEYTAB": "/etc/acme-freeipa-certs/dns.keytab",
        "ACME_IPA_PRINCIPAL": "acme-dns/id.example.com@EXAMPLE.COM",
        "ACME_IPA_DNS_PROPAGATION_WAIT": "0",
    }

    with patch("subprocess.run", side_effect=fake_run):
        run_dns_hook("add", env=env)
        run_dns_hook("remove", env=env)

    assert cmds[0][:4] == ["kinit", "-k", "-t", "/etc/acme-freeipa-certs/dns.keytab"]
    assert cmds[2] == [
        "ipa", "dnsrecord-add", "example.com", "_acme-challenge.id",
        "--txt-rec=token-value-123", "--ttl=60",
    ]
    assert cmds[5] == [
        "ipa", "dnsrecord-del", "example.com", "_acme-challenge.id",
        "--txt-rec=token-value-123",
    ]


def test_migrate_certbot_generates_valid_toml(tmp_path: Path) -> None:
    certbot_dir = tmp_path / "letsencrypt"
    (certbot_dir / "live/example.com").mkdir(parents=True)
    config_dir = tmp_path / "etc"
    gcfg = GlobalConfig(state_dir=tmp_path / "state", account_key=tmp_path / "state/account.key.pem")

    client = MagicMock()
    client.import_certbot.return_value = subprocess.CompletedProcess([], 0, stdout="Imported example.com\n", stderr="")

    out, written = migrate_certbot(
        config_dir=config_dir,
        global_cfg=gcfg,
        client=client,
        certbot_dir=certbot_dir,
        mode="split-vhost",
    )
    assert "Imported example.com" in out
    assert len(written) == 1
    loaded = load_cert_config(written[0], gcfg)
    assert loaded.name == "example.com"
    assert loaded.mode == "split-vhost"
    assert loaded.domains == ["example.com"]


def test_cli_status_and_render_apache(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    certs_d = tmp_path / "certs.d"
    certs_d.mkdir()
    (certs_d / "public.toml").write_text(
        """
name = "public-site"
mode = "split-vhost"
domains = ["example.com"]

[vhost]
ipa_hostname = "id.example.com"
""",
        encoding="utf-8",
    )

    rc = cli_main(["--config-dir", str(tmp_path), "status"])
    assert rc == 0
    captured = capsys.readouterr().out
    assert "public-site [split-vhost, enabled]" in captured

    rc = cli_main(["--config-dir", str(tmp_path), "render-apache", "split-vhost", "--cert", "public-site"])
    assert rc == 0
    vhost_out = capsys.readouterr().out
    assert "ServerName example.com" in vhost_out

    rc = cli_main(["--config-dir", str(tmp_path), "issue", "--dry-run"])
    assert rc == 0
