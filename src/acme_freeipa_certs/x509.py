"""X.509 PEM parsing, fingerprinting, and CA chain resolution via OpenSSL CLI."""

from __future__ import annotations

import base64
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----",
    re.DOTALL,
)


class X509Error(RuntimeError):
    """Raised when certificate inspection or chain resolution fails."""


@dataclass(frozen=True)
class CertInfo:
    """Parsed metadata from an X.509 certificate."""

    subject: str
    issuer: str
    cn: str
    serial: str
    not_before: str
    not_after: str
    sha256_fingerprint: str

    @property
    def is_self_signed(self) -> bool:
        return self.subject == self.issuer


def split_pem_chain(pem_text: str) -> list[str]:
    """Split a PEM bundle into individual certificate PEM blocks."""
    blocks = [m.group(0).strip() + "\n" for m in PEM_CERT_RE.finditer(pem_text)]
    if not blocks:
        raise X509Error("No PEM certificate blocks found")
    return blocks


def _extract_cn(subject: str) -> str:
    """Extract CN from an OpenSSL subject string (RFC2253 or traditional format)."""
    # Try RFC2253-like CN=..., or traditional CN = ...
    match = re.search(r"(?:^|[,/])\s*CN\s*=\s*([^,/]+)", subject)
    if match:
        return match.group(1).strip()
    return subject.strip()


def inspect_cert_pem(pem_block: str) -> CertInfo:
    """Inspect a single PEM certificate using `openssl x509`."""
    proc = subprocess.run(
        [
            "openssl",
            "x509",
            "-noout",
            "-subject",
            "-issuer",
            "-serial",
            "-dates",
            "-fingerprint",
            "-sha256",
            "-nameopt",
            "RFC2253",
        ],
        input=pem_block,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise X509Error(f"openssl x509 failed: {proc.stderr.strip()}")

    fields: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        fields[key.strip().lower()] = val.strip()

    subject = fields.get("subject", "")
    issuer = fields.get("issuer", "")
    fp_raw = fields.get("sha256 fingerprint", "")
    fingerprint = fp_raw.replace(":", "").lower()

    if not subject or not fingerprint:
        raise X509Error(f"Unexpected openssl x509 output: {proc.stdout!r}")

    return CertInfo(
        subject=subject,
        issuer=issuer,
        cn=_extract_cn(subject),
        serial=fields.get("serial", ""),
        not_before=fields.get("notbefore", ""),
        not_after=fields.get("notafter", ""),
        sha256_fingerprint=fingerprint,
    )


def der_bytes_to_pem(der_bytes: bytes) -> str:
    """Wrap raw DER X.509 certificate bytes in a standard PEM block."""
    b64 = base64.encodebytes(der_bytes).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{b64}-----END CERTIFICATE-----\n"


def read_cert_as_pem_text(cert_path: Path) -> str:
    """Read a certificate file as PEM text, converting raw DER (e.g. MTC) if needed."""
    raw = cert_path.read_bytes()
    if b"-----BEGIN CERTIFICATE-----" in raw:
        return raw.decode("utf-8")
    if raw and raw[0] == 0x30:
        return der_bytes_to_pem(raw)
    raise X509Error(f"Unrecognized certificate format in {cert_path}")


def normalize_cert_to_pem(cert_path: Path) -> bool:
    """If `cert_path` contains a raw DER certificate (such as an Akamu MTC
    StandaloneCertificate), rewrite it atomically in PEM format.

    Returns True if conversion was performed, False if already PEM or missing.
    """
    if not cert_path.exists():
        return False
    raw = cert_path.read_bytes()
    if b"-----BEGIN CERTIFICATE-----" in raw:
        return False
    if raw and raw[0] == 0x30:
        pem_text = der_bytes_to_pem(raw)
        tmp = cert_path.with_suffix(cert_path.suffix + ".pemtmp")
        tmp.write_text(pem_text, encoding="utf-8")
        tmp.replace(cert_path)
        return True
    return False


def file_leaf_info(cert_path: Path) -> CertInfo | None:
    """Return CertInfo for the leaf certificate in a PEM or DER file, or None if missing."""
    if not cert_path.exists():
        return None
    blocks = split_pem_chain(read_cert_as_pem_text(cert_path))
    return inspect_cert_pem(blocks[0])


def file_leaf_fingerprint(cert_path: Path) -> str | None:
    """Return the leaf certificate's SHA-256 fingerprint, or None if missing."""
    info = file_leaf_info(cert_path)
    return info.sha256_fingerprint if info else None


def _verify_issuer(child_pem: str, candidate_ca_pem: str) -> bool:
    """Verify that candidate_ca_pem signs child_pem using `openssl verify`."""
    with tempfile.TemporaryDirectory(prefix="acme-ipa-x509-") as tmpdir:
        ca_file = Path(tmpdir) / "ca.pem"
        child_file = Path(tmpdir) / "child.pem"
        ca_file.write_text(candidate_ca_pem, encoding="utf-8")
        child_file.write_text(child_pem, encoding="utf-8")
        proc = subprocess.run(
            ["openssl", "verify", "-no-CApath", "-no-CAfile", "-CAfile", str(ca_file), str(child_file)],
            text=True,
            capture_output=True,
            check=False,
        )
        return proc.returncode == 0


def find_root_in_bundle(issuer_dn: str, top_pem: str, ca_bundle: Path) -> tuple[str, CertInfo] | None:
    """Find and cryptographically verify a matching root CA in a system PEM bundle."""
    if not ca_bundle.exists():
        return None

    bundle_text = ca_bundle.read_text(encoding="utf-8", errors="ignore")
    for block in split_pem_chain(bundle_text):
        try:
            info = inspect_cert_pem(block)
        except X509Error:
            continue
        if info.subject == issuer_dn and info.is_self_signed:
            if _verify_issuer(top_pem, block):
                return (block, info)
    return None


def extract_ca_chain(
    fullchain_path: Path,
    system_ca_bundle: Path | None = None,
) -> list[tuple[str, CertInfo]]:
    """Extract CA certificates from fullchain.pem, ordered root-first to intermediate.

    If the top-most CA in fullchain.pem is not self-signed and `system_ca_bundle`
    is provided, attempts to locate and verify the issuing root CA in the bundle.
    """
    blocks = split_pem_chain(fullchain_path.read_text(encoding="utf-8"))
    if len(blocks) < 2:
        # Leaf-only cert: try to find issuer in system bundle if available
        leaf_info = inspect_cert_pem(blocks[0])
        if system_ca_bundle and not leaf_info.is_self_signed:
            root = find_root_in_bundle(leaf_info.issuer, blocks[0], system_ca_bundle)
            if root:
                return [root]
        return []

    ca_entries: list[tuple[str, CertInfo]] = []
    for block in blocks[1:]:
        ca_entries.append((block, inspect_cert_pem(block)))

    top_pem, top_info = ca_entries[-1]
    if not top_info.is_self_signed and system_ca_bundle is not None:
        root = find_root_in_bundle(top_info.issuer, top_pem, system_ca_bundle)
        if root is not None:
            ca_entries.append(root)

    # Reverse so root CA comes first, followed by intermediates in signing order
    ca_entries.reverse()
    return ca_entries


def ca_nickname(info: CertInfo) -> str:
    """Generate a deterministic, collision-resistant FreeIPA CA nickname."""
    safe_cn = re.sub(r"[^A-Za-z0-9._-]+", "_", info.cn).strip("_") or "CA"
    short_fp = info.sha256_fingerprint[:8]
    max_cn_len = 64 - len("ACME--") - len(short_fp)
    return f"ACME-{safe_cn[:max_cn_len]}-{short_fp}"


def detect_mod_ssl_key_type(key_path: Path) -> str:
    """Detect the Apache mod_ssl / ipa-httpd-pwdreader key type.

    Returns 'RSA', 'ECC', 'DSA', 'ML-DSA-44', 'ML-DSA-65', or 'ML-DSA-87'.
    """
    if not key_path.exists():
        raise X509Error(f"Private key file not found: {key_path}")

    pub = subprocess.run(
        ["openssl", "pkey", "-in", str(key_path), "-pubout"],
        capture_output=True,
        check=False,
    )
    if pub.returncode != 0:
        raise X509Error(f"openssl pkey failed on {key_path}: {pub.stderr.decode(errors='replace').strip()}")

    asn1 = subprocess.run(
        ["openssl", "asn1parse"],
        input=pub.stdout,
        capture_output=True,
        check=False,
    )
    if asn1.returncode != 0:
        raise X509Error(f"openssl asn1parse failed on {key_path}: {asn1.stderr.decode(errors='replace').strip()}")

    text = asn1.stdout.decode(errors="replace")
    if ":rsaEncryption" in text or ":rsassaPss" in text:
        return "RSA"
    if ":id-ecPublicKey" in text or ":ED25519" in text or ":ED448" in text:
        return "ECC"
    if ":dsaEncryption" in text:
        return "DSA"
    for mldsa in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        if f":{mldsa}" in text:
            return mldsa
    raise X509Error(f"Unable to determine mod_ssl key type for {key_path}")


def encrypt_private_key(key_path: Path, passphrase: str) -> bytes:
    """Encrypt a PEM private key with AES-256-CBC (PKCS#8) using passphrase via stdin."""
    if not key_path.exists():
        raise X509Error(f"Private key file not found: {key_path}")
    if not passphrase:
        raise X509Error("Passphrase must be non-empty")

    proc = subprocess.run(
        ["openssl", "pkey", "-in", str(key_path), "-aes-256-cbc", "-passout", "stdin"],
        input=(passphrase + "\n").encode("utf-8"),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise X509Error(
            f"openssl pkey encryption failed on {key_path}: {proc.stderr.decode(errors='replace').strip()}"
        )
    return proc.stdout

