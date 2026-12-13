"""Tests for read-only host inspection (`acme-ipa-cert inspect`)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from acme_freeipa_certs.cli import main as cli_main
from acme_freeipa_certs.inspect_host import (
    format_inspection_json,
    format_inspection_text,
    inspect_host,
)


def _gen_self_signed(tmp_path: Path, prefix: str, cn: str) -> tuple[Path, Path]:
    key = tmp_path / f"{prefix}.key"
    cert = tmp_path / f"{prefix}.crt"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-new", "-key", str(key), "-sha256", "-days", "30",
            "-subj", f"/CN={cn}", "-out", str(cert),
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def test_inspect_split_setup_host_read_only(tmp_path: Path) -> None:
    ipa_cert, ipa_key = _gen_self_signed(tmp_path, "ipa", "id.example.com")
    pub_cert, pub_key = _gen_self_signed(tmp_path, "pub", "example.com")

    ipa_conf = tmp_path / "default.conf"
    ipa_conf.write_text(
        "[global]\nhost = id.example.com\nrealm = EXAMPLE.COM\ndomain = example.com\n",
        encoding="utf-8",
    )

    httpd_dir = tmp_path / "conf.d"
    httpd_dir.mkdir()
    (httpd_dir / "ssl.conf").write_text(
        f"""
SSLPassPhraseDialog exec:/usr/libexec/ipa/ipa-httpd-pwdreader
<VirtualHost _default_:443>
    ServerName id.example.com
    SSLEngine on
    SSLCertificateFile {ipa_cert}
    SSLCertificateKeyFile {ipa_key}
</VirtualHost>
""",
        encoding="utf-8",
    )
    (httpd_dir / "vhost-public.conf").write_text(
        f"""
<VirtualHost *:443>
    ServerName example.com
    ServerAlias www.example.com
    SSLEngine on
    SSLCertificateFile {pub_cert}
    SSLCertificateKeyFile {pub_key}
</VirtualHost>
""",
        encoding="utf-8",
    )
    (httpd_dir / "ipa-rewrite.conf").write_text("RewriteEngine on\n", encoding="utf-8")

    passwds_dir = tmp_path / "passwds"
    passwds_dir.mkdir()
    (passwds_dir / "id.example.com-443-RSA").write_text("SECRET_DO_NOT_PRINT\n", encoding="utf-8")

    certbot_dir = tmp_path / "letsencrypt"
    (certbot_dir / "live/example.com").mkdir(parents=True)

    pwdreader = tmp_path / "ipa-httpd-pwdreader"
    pwdreader.write_text("#!/bin/sh\n", encoding="utf-8")

    config_dir = tmp_path / "etc-acme"
    config_dir.mkdir()

    with patch("acme_freeipa_certs.inspect_host._check_certmonger_httpd", return_value=True), patch(
        "acme_freeipa_certs.inspect_host._check_selinux", return_value=("Enforcing", False)
    ), patch(
        "acme_freeipa_certs.inspect_host._check_timers",
        return_value={"acme-freeipa-certs-renew.timer": "disabled", "certbot-renew.timer": "enabled"},
    ):
        report = inspect_host(
            config_dir=config_dir,
            httpd_conf_dir=httpd_dir,
            ipa_default_conf=ipa_conf,
            ipa_httpd_cert_path=ipa_cert,
            ipa_passwds_dir=passwds_dir,
            ipa_pwdreader_path=pwdreader,
            certbot_dir=certbot_dir,
        )

    assert report.ipa_host == "id.example.com"
    assert report.ipa_realm == "EXAMPLE.COM"
    assert report.ipa_passwds == ["id.example.com-443-RSA"]
    assert report.certbot_domains == ["example.com"]
    assert len(report.vhosts) == 2

    text = format_inspection_text(report, show_suggested_configs=True)
    # Never leaks secret passphrase contents
    assert "SECRET_DO_NOT_PRINT" not in text
    assert "Detected split-setup" in text
    assert "00-acme-freeipa-challenge.conf" in text
    assert "httpd_can_network_connect" in text
    assert "certbot-renew.timer" in text
    assert 'mode = "split-vhost"' in text
    assert 'domains = ["example.com", "www.example.com"]' in text
    assert f'cert_path = "{pub_cert}"' in text
    assert f'key_path = "{pub_key}"' in text
    assert 'ipa_hostname = "id.example.com"' in text

    parsed_json = json.loads(format_inspection_json(report))
    assert parsed_json["ipa_host"] == "id.example.com"
    assert "example.com.toml" in parsed_json["suggested_configs"]


def test_cli_inspect_json(tmp_path: Path, capsys: object) -> None:
    rc = cli_main(["--config-dir", str(tmp_path), "inspect", "--json"])
    assert rc == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    data = json.loads(out)
    assert "recommendations" in data
    assert "vhosts" in data
