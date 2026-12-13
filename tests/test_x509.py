"""Tests for X.509 PEM parsing, fingerprinting, and root CA chain resolution."""

from __future__ import annotations

import subprocess
from pathlib import Path

from acme_freeipa_certs.x509 import (
    ca_nickname,
    detect_mod_ssl_key_type,
    encrypt_private_key,
    extract_ca_chain,
    file_leaf_info,
    inspect_cert_pem,
    normalize_cert_to_pem,
    split_pem_chain,
)


def _openssl(args: list[str], cwd: Path) -> None:
    proc = subprocess.run(["openssl", *args], cwd=cwd, text=True, capture_output=True, check=False)
    assert proc.returncode == 0, f"openssl {' '.join(args)} failed: {proc.stderr}"


def _generate_three_tier_pki(tmp_path: Path) -> tuple[Path, Path]:
    """Generate Root CA -> Intermediate CA -> Leaf cert using OpenSSL.

    Returns (fullchain_without_root_path, root_bundle_path).
    """
    # Root CA
    _openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "root.key"], tmp_path)
    _openssl(
        [
            "req", "-x509", "-new", "-key", "root.key", "-sha256", "-days", "30",
            "-subj", "/CN=Test Root CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-out", "root.pem",
        ],
        tmp_path,
    )

    # Intermediate CA
    _openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "inter.key"], tmp_path)
    _openssl(["req", "-new", "-key", "inter.key", "-subj", "/CN=Test Intermediate R1", "-out", "inter.csr"], tmp_path)
    (tmp_path / "inter.ext").write_text(
        "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
        encoding="utf-8",
    )
    _openssl(
        [
            "x509", "-req", "-in", "inter.csr", "-CA", "root.pem", "-CAkey", "root.key",
            "-CAcreateserial", "-days", "20", "-sha256", "-extfile", "inter.ext",
            "-out", "inter.pem",
        ],
        tmp_path,
    )

    # Leaf cert
    _openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "leaf.key"], tmp_path)
    _openssl(["req", "-new", "-key", "leaf.key", "-subj", "/CN=id.example.com", "-out", "leaf.csr"], tmp_path)
    (tmp_path / "leaf.ext").write_text(
        "basicConstraints=CA:FALSE\nsubjectAltName=DNS:id.example.com\n",
        encoding="utf-8",
    )
    _openssl(
        [
            "x509", "-req", "-in", "leaf.csr", "-CA", "inter.pem", "-CAkey", "inter.key",
            "-CAcreateserial", "-days", "10", "-sha256", "-extfile", "leaf.ext",
            "-out", "leaf.pem",
        ],
        tmp_path,
    )

    fullchain = tmp_path / "fullchain.pem"
    fullchain.write_text(
        (tmp_path / "leaf.pem").read_text(encoding="utf-8")
        + (tmp_path / "inter.pem").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return fullchain, tmp_path / "root.pem"


def test_three_tier_chain_extraction_and_root_lookup(tmp_path: Path) -> None:
    fullchain, root_bundle = _generate_three_tier_pki(tmp_path)

    blocks = split_pem_chain(fullchain.read_text(encoding="utf-8"))
    assert len(blocks) == 2

    leaf = file_leaf_info(fullchain)
    assert leaf is not None
    assert leaf.cn == "id.example.com"
    assert not leaf.is_self_signed
    assert len(leaf.sha256_fingerprint) == 64

    ca_chain = extract_ca_chain(fullchain, system_ca_bundle=root_bundle)
    assert len(ca_chain) == 2
    # Root comes first, then intermediate
    assert ca_chain[0][1].cn == "Test Root CA"
    assert ca_chain[0][1].is_self_signed
    assert ca_chain[1][1].cn == "Test Intermediate R1"
    assert not ca_chain[1][1].is_self_signed

    nick = ca_nickname(ca_chain[0][1])
    assert nick.startswith("ACME-Test_Root_CA-")
    assert len(nick) <= 64

    # Verify single PEM inspection
    inter_info = inspect_cert_pem(blocks[1])
    assert inter_info.cn == "Test Intermediate R1"


def test_detect_mod_ssl_key_type_and_encrypt_roundtrip(tmp_path: Path) -> None:
    ec_key = tmp_path / "ec.key"
    rsa_key = tmp_path / "rsa.key"
    _openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ec_key)], tmp_path)
    _openssl(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(rsa_key)], tmp_path)

    assert detect_mod_ssl_key_type(ec_key) == "ECC"
    assert detect_mod_ssl_key_type(rsa_key) == "RSA"

    enc_bytes = encrypt_private_key(ec_key, "my-secret-passphrase")
    assert enc_bytes.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")

    enc_file = tmp_path / "enc.key"
    enc_file.write_bytes(enc_bytes)

    # Decrypting with the passphrase succeeds
    pw_file = tmp_path / "pw"
    pw_file.write_text("my-secret-passphrase\n", encoding="utf-8")
    proc = subprocess.run(
        ["openssl", "pkey", "-in", str(enc_file), "-passin", f"file:{pw_file}", "-noout"],
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0

    # Decrypting with wrong passphrase fails
    bad_proc = subprocess.run(
        ["openssl", "pkey", "-in", str(enc_file), "-passin", "pass:wrong", "-noout"],
        capture_output=True,
        check=False,
    )
    assert bad_proc.returncode != 0


def test_detect_and_encrypt_mldsa_keys(tmp_path: Path) -> None:
    for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        key_path = tmp_path / f"{alg}.key"
        _openssl(["genpkey", "-algorithm", alg, "-out", str(key_path)], tmp_path)
        assert detect_mod_ssl_key_type(key_path) == alg

        enc_bytes = encrypt_private_key(key_path, "pq-passphrase-123")
        assert enc_bytes.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")

        enc_file = tmp_path / f"{alg}.enc.key"
        enc_file.write_bytes(enc_bytes)
        pw_file = tmp_path / f"{alg}.pw"
        pw_file.write_text("pq-passphrase-123\n", encoding="utf-8")

        proc = subprocess.run(
            ["openssl", "pkey", "-in", str(enc_file), "-passin", f"file:{pw_file}", "-noout"],
            capture_output=True,
            check=False,
        )
        assert proc.returncode == 0


def test_der_certificate_normalized_to_pem(tmp_path: Path) -> None:
    key = tmp_path / "k.key"
    der = tmp_path / "mtc-like.der"
    _openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)], tmp_path)
    _openssl(
        [
            "req", "-x509", "-new", "-key", str(key), "-sha256", "-days", "10",
            "-subj", "/CN=mtc.example.com", "-outform", "DER", "-out", str(der),
        ],
        tmp_path,
    )

    # file_leaf_info handles raw DER transparently
    info = file_leaf_info(der)
    assert info is not None
    assert info.cn == "mtc.example.com"

    # normalize_cert_to_pem converts DER in place and is idempotent
    assert normalize_cert_to_pem(der) is True
    assert der.read_text(encoding="utf-8").startswith("-----BEGIN CERTIFICATE-----\n")
    assert normalize_cert_to_pem(der) is False
    info_after = file_leaf_info(der)
    assert info_after is not None
    assert info_after.sha256_fingerprint == info.sha256_fingerprint
