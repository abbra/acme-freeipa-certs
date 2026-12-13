"""Tests for akamu-cli subprocess wrapper."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

from acme_freeipa_certs.akamu import AkamuClient
from acme_freeipa_certs.config import CertConfig, GlobalConfig


def _ok_proc(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")


def test_register_account_command(tmp_path: Path) -> None:
    gcfg = GlobalConfig(
        account_key=tmp_path / "account.key.pem",
        contact=["mailto:admin@example.com"],
        eab_kid="kid1",
        eab_key="key1",
    )
    client = AkamuClient("/usr/bin/akamu-cli", verbose=1)

    with patch("subprocess.run", side_effect=lambda cmd, **kw: _ok_proc(cmd)) as mock_run:
        client.register_account(gcfg, agree_tos=True)

    cmd = mock_run.call_args[0][0]
    assert cmd[:4] == ["/usr/bin/akamu-cli", "-v", "account", "register"]
    assert "--agree-tos" in cmd
    assert "--contact" in cmd and "mailto:admin@example.com" in cmd
    assert "--eab-kid" in cmd and "kid1" in cmd


def test_issue_http01_and_renew_with_cert(tmp_path: Path) -> None:
    cert_path = tmp_path / "fullchain.pem"
    key_path = tmp_path / "privkey.pem"
    cert = CertConfig(
        name="public-site",
        mode="split-vhost",
        domains=["example.com", "www.example.com"],
        challenge="http-01",
        http_port=8880,
        account_key=tmp_path / "account.key.pem",
        out_cert=cert_path,
        out_key=key_path,
    )
    client = AkamuClient("/usr/bin/akamu-cli")

    with patch("subprocess.run", side_effect=lambda cmd, **kw: _ok_proc(cmd)) as mock_run:
        client.issue(cert)
    issue_cmd = mock_run.call_args[0][0]
    assert issue_cmd[:2] == ["/usr/bin/akamu-cli", "issue"]
    assert "--http-port" in issue_cmd and "8880" in issue_cmd
    assert "-d" in issue_cmd and "example.com" in issue_cmd and "www.example.com" in issue_cmd

    cert_path.write_text("dummy", encoding="utf-8")
    with patch("subprocess.run", side_effect=lambda cmd, **kw: _ok_proc(cmd)) as mock_run:
        client.renew(cert, force=True)
    renew_cmd = mock_run.call_args[0][0]
    assert renew_cmd[:2] == ["/usr/bin/akamu-cli", "renew"]
    assert "--cert" in renew_cmd and str(cert_path) in renew_cmd
    assert "--force" in renew_cmd


def test_renew_uses_renewal_config_when_present(tmp_path: Path) -> None:
    rcfg = tmp_path / "example.com.renewal.toml"
    rcfg.write_text("# renewal\n", encoding="utf-8")
    cert = CertConfig(
        name="public-site",
        mode="split-vhost",
        domains=["example.com"],
        renewal_config=rcfg,
        out_cert=tmp_path / "fullchain.pem",
        out_key=tmp_path / "privkey.pem",
    )
    client = AkamuClient("/usr/bin/akamu-cli")
    with patch("subprocess.run", side_effect=lambda cmd, **kw: _ok_proc(cmd)) as mock_run:
        client.renew(cert)
    cmd = mock_run.call_args[0][0]
    assert cmd == ["/usr/bin/akamu-cli", "renew", "--renewal-config", str(rcfg)]
