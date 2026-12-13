"""Tests for IPA, Apache split-vhost, and deploy orchestration."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from acme_freeipa_certs.apache import ApacheError, deploy_split_vhost, render_challenge_proxy_conf, render_split_vhost_conf
from acme_freeipa_certs.config import CertConfig, GlobalConfig, IpaDeployConfig, VhostDeployConfig
from acme_freeipa_certs.deploy import renew_and_deploy
from acme_freeipa_certs.ipa import deploy_ipa_cert, sync_ca_chain
from acme_freeipa_certs.x509 import CertInfo


def _ok_proc(cmd: list[str], stdout: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")


def test_split_vhost_atomic_deploy_and_reload(tmp_path: Path) -> None:
    src_cert = tmp_path / "src-fullchain.pem"
    src_key = tmp_path / "src-privkey.pem"
    src_cert.write_text("CERT-DATA\n", encoding="utf-8")
    src_key.write_text("KEY-DATA\n", encoding="utf-8")

    dst_cert = tmp_path / "pki/public-site/fullchain.pem"
    dst_key = tmp_path / "pki/public-site/privkey.pem"

    cert = CertConfig(
        name="public-site",
        mode="split-vhost",
        domains=["example.com"],
        out_cert=src_cert,
        out_key=src_key,
        vhost=VhostDeployConfig(
            cert_path=dst_cert,
            key_path=dst_key,
            ipa_hostname="id.example.com",
            encrypt_key=False,
        ),
    )

    cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        cmds.append(cmd)
        return _ok_proc(cmd)

    with patch("subprocess.run", side_effect=fake_run), patch(
        "shutil.which", side_effect=lambda x: f"/usr/sbin/{x}" if x in ("httpd", "restorecon") else None
    ):
        deploy_split_vhost(cert)

    assert dst_cert.read_text(encoding="utf-8") == "CERT-DATA\n"
    assert dst_key.read_text(encoding="utf-8") == "KEY-DATA\n"
    assert stat.S_IMODE(dst_cert.stat().st_mode) == 0o644
    assert stat.S_IMODE(dst_key.stat().st_mode) == 0o600
    assert ["/usr/sbin/httpd", "-t"] in cmds
    assert ["systemctl", "reload-or-restart", "httpd"] in cmds


def test_split_vhost_encrypted_key_with_ipa_pwdreader(tmp_path: Path) -> None:
    src_cert = tmp_path / "src-fullchain.pem"
    src_key = tmp_path / "src-privkey.pem"
    src_cert.write_text("CERT-DATA\n", encoding="utf-8")
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(src_key)],
        check=True,
        capture_output=True,
    )

    dst_cert = tmp_path / "pki/public-site/fullchain.pem"
    dst_key = tmp_path / "pki/public-site/privkey.pem"
    passwds_dir = tmp_path / "passwds"

    cert = CertConfig(
        name="public-site",
        mode="split-vhost",
        domains=["example.com", "www.example.com"],
        out_cert=src_cert,
        out_key=src_key,
        vhost=VhostDeployConfig(
            cert_path=dst_cert,
            key_path=dst_key,
            ipa_hostname="id.example.com",
            encrypt_key=True,
            ipa_passwds_dir=passwds_dir,
            test_httpd_config=False,
            reload_httpd=False,
        ),
    )

    deploy_split_vhost(cert)

    passwd_file = passwds_dir / "example.com-443-ECC"
    rsa_passwd_file = passwds_dir / "example.com-443-RSA"
    assert passwd_file.exists()
    assert rsa_passwd_file.exists()
    assert passwd_file.read_bytes() == rsa_passwd_file.read_bytes()
    assert not rsa_passwd_file.read_bytes().endswith(b"\n")
    assert stat.S_IMODE(passwd_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(dst_key.stat().st_mode) == 0o600
    assert dst_key.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")

    # Verify the deployed key decrypts with the passphrase file that ipa-httpd-pwdreader reads
    proc = subprocess.run(
        ["openssl", "pkey", "-in", str(dst_key), "-passin", f"file:{passwd_file}", "-noout"],
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0

    # Re-deploying reuses the existing passphrase when rotate_passphrase=False
    first_pw = passwd_file.read_text(encoding="utf-8")
    deploy_split_vhost(cert)
    assert passwd_file.read_text(encoding="utf-8") == first_pw


def test_split_vhost_encrypted_mldsa_key(tmp_path: Path) -> None:
    src_cert = tmp_path / "src-fullchain.pem"
    src_key = tmp_path / "src-mldsa65.key"
    src_cert.write_text("CERT-DATA\n", encoding="utf-8")
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", str(src_key)],
        check=True,
        capture_output=True,
    )

    dst_cert = tmp_path / "pki/public-site/fullchain.pem"
    dst_key = tmp_path / "pki/public-site/privkey.pem"
    passwds_dir = tmp_path / "passwds"

    cert = CertConfig(
        name="public-pq",
        mode="split-vhost",
        domains=["example.com"],
        out_cert=src_cert,
        out_key=src_key,
        vhost=VhostDeployConfig(
            cert_path=dst_cert,
            key_path=dst_key,
            encrypt_key=True,
            ipa_passwds_dir=passwds_dir,
            test_httpd_config=False,
            reload_httpd=False,
        ),
    )

    deploy_split_vhost(cert)

    passwd_file = passwds_dir / "example.com-443-ML-DSA-65"
    rsa_passwd_file = passwds_dir / "example.com-443-RSA"
    assert passwd_file.exists()
    assert rsa_passwd_file.exists()
    proc = subprocess.run(
        ["openssl", "pkey", "-in", str(dst_key), "-passin", f"file:{passwd_file}", "-noout"],
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0


def test_split_vhost_aborts_reload_on_httpd_test_failure(tmp_path: Path) -> None:
    src_cert = tmp_path / "c.pem"
    src_key = tmp_path / "k.pem"
    src_cert.write_text("C", encoding="utf-8")
    src_key.write_text("K", encoding="utf-8")
    cert = CertConfig(
        name="public-site",
        mode="split-vhost",
        domains=["example.com"],
        out_cert=src_cert,
        out_key=src_key,
        vhost=VhostDeployConfig(
            cert_path=tmp_path / "dst/c.pem",
            key_path=tmp_path / "dst/k.pem",
            encrypt_key=False,
        ),
    )

    def fake_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        if "-t" in cmd:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Syntax error")
        return _ok_proc(cmd)

    with patch("subprocess.run", side_effect=fake_run), patch(
        "shutil.which", side_effect=lambda x: "/usr/sbin/httpd" if x == "httpd" else None
    ):
        with pytest.raises(ApacheError, match="Syntax error"):
            deploy_split_vhost(cert)


def test_ipa_sync_ca_chain_idempotent(tmp_path: Path) -> None:
    gcfg = GlobalConfig(state_dir=tmp_path / "state")
    fake_ca = [
        (
            "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----\n",
            CertInfo("CN=Root", "CN=Root", "Root", "01", "", "", "a" * 64),
        ),
        (
            "-----BEGIN CERTIFICATE-----\nINT\n-----END CERTIFICATE-----\n",
            CertInfo("CN=Inter", "CN=Root", "Inter", "02", "", "", "b" * 64),
        ),
    ]
    cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        cmds.append(cmd)
        return _ok_proc(cmd)

    with patch("acme_freeipa_certs.ipa.extract_ca_chain", return_value=fake_ca), patch(
        "acme_freeipa_certs.ipa.list_ipa_ca_nicknames", return_value=set()
    ), patch("subprocess.run", side_effect=fake_run):
        installed1 = sync_ca_chain(tmp_path / "fullchain.pem", gcfg)
        assert len(installed1) == 2
        assert any(c[0] == "ipa-certupdate" for c in cmds)

        cmds.clear()
        installed2 = sync_ca_chain(tmp_path / "fullchain.pem", gcfg)
        assert installed2 == []
        assert cmds == []


def test_ipa_deploy_cert_with_services_and_dirman_pw(tmp_path: Path) -> None:
    gcfg = GlobalConfig(state_dir=tmp_path / "state")
    pw_file = tmp_path / "dm.pw"
    pw_file.write_text("s3cr3t\n", encoding="utf-8")
    os.chmod(pw_file, 0o600)

    cert = CertConfig(
        name="ipa",
        mode="ipa",
        domains=["id.example.com"],
        out_cert=tmp_path / "fullchain.pem",
        out_key=tmp_path / "privkey.pem",
        ipa=IpaDeployConfig(
            services=["http", "dirsrv", "pkinit"],
            sync_ca_chain=False,
            dirman_password_file=pw_file,
        ),
    )

    cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        cmds.append(cmd)
        if cmd[:2] == ["systemctl", "list-units"]:
            return _ok_proc(cmd, stdout="dirsrv@EXAMPLE-COM.service loaded active running\n")
        return _ok_proc(cmd)

    with patch("subprocess.run", side_effect=fake_run), patch("shutil.which", return_value="/usr/bin/systemctl"):
        deploy_ipa_cert(cert, gcfg)

    install_cmd = cmds[0]
    assert install_cmd[0] == "ipa-server-certinstall"
    assert "-w" in install_cmd and "-d" in install_cmd and "-k" in install_cmd
    assert "--dirman-password" in install_cmd and "s3cr3t" in install_cmd
    assert ["systemctl", "reload-or-restart", "httpd"] in cmds
    assert ["systemctl", "restart", "dirsrv@EXAMPLE-COM.service"] in cmds
    assert ["systemctl", "restart", "krb5kdc"] in cmds


def test_renew_and_deploy_skips_when_unchanged(tmp_path: Path) -> None:
    gcfg = GlobalConfig(state_dir=tmp_path)
    cert = CertConfig(
        name="public-site",
        mode="split-vhost",
        domains=["example.com"],
        out_cert=tmp_path / "fullchain.pem",
        out_key=tmp_path / "privkey.pem",
        vhost=VhostDeployConfig(cert_path=tmp_path / "d.pem", key_path=tmp_path / "k.pem"),
    )
    client = MagicMock()

    with patch("acme_freeipa_certs.deploy.file_leaf_fingerprint", side_effect=["fp1", "fp1"]), patch(
        "acme_freeipa_certs.deploy.deploy_cert"
    ) as mock_deploy:
        res = renew_and_deploy(cert, gcfg, client)
        assert not res.changed
        assert not res.deployed
        mock_deploy.assert_not_called()

    with patch("acme_freeipa_certs.deploy.file_leaf_fingerprint", side_effect=["fp1", "fp2"]), patch(
        "acme_freeipa_certs.deploy.deploy_cert", return_value=[]
    ) as mock_deploy:
        res = renew_and_deploy(cert, gcfg, client)
        assert res.changed
        assert res.deployed
        mock_deploy.assert_called_once()


def test_render_apache_templates(tmp_path: Path) -> None:
    chal = render_challenge_proxy_conf(8880)
    assert "http://127.0.0.1:8880/.well-known/acme-challenge/$1 [P,L]" in chal

    vhost = render_split_vhost_conf(
        domains=["example.com", "www.example.com"],
        cert_path=Path("/etc/pki/acme-freeipa-certs/public-site/fullchain.pem"),
        key_path=Path("/etc/pki/acme-freeipa-certs/public-site/privkey.pem"),
        ipa_hostname="id.example.com",
    )
    assert "ServerName example.com" in vhost
    assert "ServerAlias www.example.com" in vhost
    assert "https://id.example.com" in vhost
    assert "SSLCertificateFile /etc/pki/acme-freeipa-certs/public-site/fullchain.pem" in vhost
