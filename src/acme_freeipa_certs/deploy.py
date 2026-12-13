"""High-level certificate issuance, renewal, change detection, and deployment."""

from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass, field

from .akamu import AkamuClient
from .apache import deploy_split_vhost
from .config import CertConfig, GlobalConfig
from .ipa import deploy_ipa_cert
from .x509 import file_leaf_fingerprint, normalize_cert_to_pem

logger = logging.getLogger(__name__)


class DeployError(RuntimeError):
    """Raised when post-deployment hooks or deployment dispatch fails."""


@dataclass
class DeployResult:
    """Outcome of an issue, renew, or deploy operation for one certificate."""

    name: str
    mode: str
    changed: bool
    deployed: bool
    before_fingerprint: str | None = None
    after_fingerprint: str | None = None
    installed_cas: list[str] = field(default_factory=list)


def _run_post_deploy_hook(cert: CertConfig, dry_run: bool = False) -> None:
    if not cert.post_deploy_hook:
        return
    cert_path = cert.vhost.cert_path if cert.vhost else cert.out_cert
    key_path = cert.vhost.key_path if cert.vhost else cert.out_key
    env = os.environ.copy()
    env.update(
        {
            "ACME_CERT_NAME": cert.name,
            "ACME_CERT_MODE": cert.mode,
            "ACME_CERT_PATH": str(cert_path),
            "ACME_KEY_PATH": str(key_path),
            "ACME_DOMAINS": " ".join(cert.domains),
        }
    )
    logger.info("Running post_deploy_hook: %s", cert.post_deploy_hook)
    if dry_run:
        return
    proc = subprocess.run(
        cert.post_deploy_hook,
        shell=True,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise DeployError(f"post_deploy_hook failed (rc={proc.returncode}): {detail}")


def deploy_cert(
    cert: CertConfig,
    global_cfg: GlobalConfig,
    force_ca_sync: bool = False,
    dry_run: bool = False,
) -> list[str]:
    """Deploy an already-issued certificate according to its configured mode."""
    installed_cas: list[str] = []
    if cert.mode == "ipa":
        installed_cas = deploy_ipa_cert(
            cert,
            global_cfg,
            force_ca_sync=force_ca_sync,
            dry_run=dry_run,
        )
    elif cert.mode == "split-vhost":
        deploy_split_vhost(cert, dry_run=dry_run)
    else:
        raise DeployError(f"Unsupported deployment mode: {cert.mode!r}")

    _run_post_deploy_hook(cert, dry_run=dry_run)
    return installed_cas


def issue_and_deploy(
    cert: CertConfig,
    global_cfg: GlobalConfig,
    client: AkamuClient,
    deploy: bool = True,
    dry_run: bool = False,
) -> DeployResult:
    """Issue a certificate via akamu-cli and optionally deploy it."""
    before_fp = file_leaf_fingerprint(cert.out_cert)
    client.issue(cert, dry_run=dry_run)
    if not dry_run:
        if normalize_cert_to_pem(cert.out_cert):
            logger.info("Normalized DER certificate %s to PEM", cert.out_cert)
    after_fp = before_fp if dry_run else file_leaf_fingerprint(cert.out_cert)
    changed = (before_fp != after_fp) or dry_run

    installed_cas: list[str] = []
    if deploy:
        installed_cas = deploy_cert(cert, global_cfg, dry_run=dry_run)

    return DeployResult(
        name=cert.name,
        mode=cert.mode,
        changed=changed,
        deployed=deploy,
        before_fingerprint=before_fp,
        after_fingerprint=after_fp,
        installed_cas=installed_cas,
    )


def renew_and_deploy(
    cert: CertConfig,
    global_cfg: GlobalConfig,
    client: AkamuClient,
    force: bool = False,
    force_deploy: bool = False,
    dry_run: bool = False,
) -> DeployResult:
    """Renew a certificate via akamu-cli (ARI-aware) and deploy only if changed."""
    before_fp = file_leaf_fingerprint(cert.out_cert)
    client.renew(cert, force=force, dry_run=dry_run)

    if dry_run:
        return DeployResult(
            name=cert.name,
            mode=cert.mode,
            changed=False,
            deployed=False,
            before_fingerprint=before_fp,
            after_fingerprint=before_fp,
        )

    if normalize_cert_to_pem(cert.out_cert):
        logger.info("Normalized DER certificate %s to PEM", cert.out_cert)
    after_fp = file_leaf_fingerprint(cert.out_cert)
    changed = before_fp != after_fp

    installed_cas: list[str] = []
    deployed = False
    if changed or force_deploy:
        installed_cas = deploy_cert(cert, global_cfg, dry_run=dry_run)
        deployed = True
    else:
        logger.info("Certificate %s unchanged (ARI renewal not due); skipping deployment", cert.name)

    return DeployResult(
        name=cert.name,
        mode=cert.mode,
        changed=changed,
        deployed=deployed,
        before_fingerprint=before_fp,
        after_fingerprint=after_fp,
        installed_cas=installed_cas,
    )
