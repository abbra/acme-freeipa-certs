"""Command-line interface for acme-freeipa-certs (`acme-ipa-cert`)."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from . import __version__
from .akamu import AkamuClient, AkamuError
from .apache import ApacheError, render_challenge_proxy_conf, render_split_vhost_conf
from .config import (
    CertConfig,
    ConfigError,
    load_all_certs,
    load_global_config,
    resolve_config_dir,
)
from .deploy import DeployError, deploy_cert, issue_and_deploy, renew_and_deploy
from .doctor import run_doctor
from .inspect_host import format_inspection_json, format_inspection_text, inspect_host
from .ipa import IpaError
from .migrate import migrate_certbot
from .x509 import X509Error, file_leaf_info

logger = logging.getLogger("acme-ipa-cert")


def _select_certs(certs: list[CertConfig], cert_name: str | None, include_disabled: bool = False) -> list[CertConfig]:
    if cert_name:
        matches = [c for c in certs if c.name == cert_name]
        if not matches:
            available = ", ".join(c.name for c in certs) or "(none)"
            raise ConfigError(f"Unknown certificate {cert_name!r}; configured: {available}")
        return matches
    return [c for c in certs if include_disabled or c.enabled]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="acme-ipa-cert",
        description="Manage ACME certificates for FreeIPA and split Apache VirtualHosts using akamu-client",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "-c",
        "--config-dir",
        type=Path,
        default=None,
        help="Configuration directory (default: /etc/acme-freeipa-certs or $ACME_FREEIPA_CONFIG_DIR)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="Increase verbosity (-v for debug, -vv to pass verbose flags to akamu-cli)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # account
    p_account = sub.add_parser("account", help="Manage ACME account")
    sub_account = p_account.add_subparsers(dest="account_cmd", required=True)
    p_reg = sub_account.add_parser("register", help="Register ACME account using akamu-cli")
    p_reg.add_argument("--no-agree-tos", action="store_true", help="Do not pass --agree-tos")
    p_reg.add_argument("--dry-run", action="store_true", help="Show commands without executing")

    # issue
    p_issue = sub.add_parser("issue", help="Issue certificate(s) and deploy them")
    p_issue.add_argument("--cert", help="Certificate name from certs.d/ (default: all enabled)")
    p_issue.add_argument("--no-deploy", action="store_true", help="Issue only without deploying")
    p_issue.add_argument("--dry-run", action="store_true", help="Show commands without executing")

    # renew
    p_renew = sub.add_parser("renew", help="Renew certificate(s) (ARI-aware) and deploy if changed")
    p_renew.add_argument("--cert", help="Certificate name from certs.d/ (default: all enabled)")
    p_renew.add_argument("--force", action="store_true", help="Force renewal, skipping ARI check")
    p_renew.add_argument("--force-deploy", action="store_true", help="Deploy even if cert did not change")
    p_renew.add_argument("--dry-run", action="store_true", help="Show commands without executing")

    # deploy
    p_deploy = sub.add_parser("deploy", help="Deploy already-issued certificate(s)")
    p_deploy.add_argument("--cert", help="Certificate name from certs.d/ (default: all enabled)")
    p_deploy.add_argument("--force-ca-sync", action="store_true", help="Force CA chain re-sync in IPA mode")
    p_deploy.add_argument("--dry-run", action="store_true", help="Show commands without executing")

    # revoke
    p_revoke = sub.add_parser("revoke", help="Revoke an issued certificate")
    p_revoke.add_argument("--cert", required=True, help="Certificate name from certs.d/")
    p_revoke.add_argument("--reason", type=int, default=None, help="CRL reason code (0-6, 8-10)")
    p_revoke.add_argument("--dry-run", action="store_true", help="Show commands without executing")

    # status
    sub.add_parser("status", help="Show status of all configured certificates")

    # render-apache
    p_apache = sub.add_parser("render-apache", help="Generate Apache httpd configuration snippets")
    sub_apache = p_apache.add_subparsers(dest="apache_cmd", required=True)

    p_chal = sub_apache.add_parser("challenge", help="Render 00-acme-freeipa-challenge.conf")
    p_chal.add_argument("--http-port", type=int, default=None, help="Local port for akamu-cli http-01")
    p_chal.add_argument("--out", type=Path, default=None, help="Write to file instead of stdout")

    p_vhost = sub_apache.add_parser("split-vhost", help="Render split-setup Apache VirtualHost config")
    p_vhost.add_argument("--cert", required=True, help="Split-vhost certificate name from certs.d/")
    p_vhost.add_argument("--docroot", default="/var/www/html", help="DocumentRoot for the public vhost")
    p_vhost.add_argument("--out", type=Path, default=None, help="Write to file instead of stdout")

    # migrate
    p_migrate = sub.add_parser("migrate", help="Migrate from legacy ACME clients")
    sub_migrate = p_migrate.add_subparsers(dest="migrate_cmd", required=True)
    p_cb = sub_migrate.add_parser("certbot", help="Migrate from Certbot / freeipa-letsencrypt")
    p_cb.add_argument("--certbot-dir", type=Path, default=Path("/etc/letsencrypt"))
    p_cb.add_argument("--mode", choices=("ipa", "split-vhost"), default="ipa")
    p_cb.add_argument("-d", "--domain", action="append", default=None, help="Limit to domain(s)")
    p_cb.add_argument("--challenge", choices=("http-01", "dns-01", "dns-persist-01"), default="http-01")
    p_cb.add_argument("--dns-hook", default=None, help="DNS hook path for dns-01/dns-persist-01")
    p_cb.add_argument("--list", action="store_true", dest="list_only", help="List discoverable certbot items")
    p_cb.add_argument("--dry-run", action="store_true", help="Dry run without writing files")

    # doctor
    sub.add_parser("doctor", help="Check system prerequisites and configuration")

    # inspect
    p_inspect = sub.add_parser(
        "inspect",
        help="Read-only host discovery: detect current IPA/Apache/ACME state and what needs changes",
    )
    p_inspect.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output inspection report as JSON",
    )
    p_inspect.add_argument(
        "--suggest-config",
        action="store_true",
        help="Include suggested certs.d/*.toml snippets in stdout (nothing is written)",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    log_level = logging.DEBUG if args.verbose >= 1 else logging.INFO
    logging.basicConfig(level=log_level, format="%(levelname)s: %(message)s")

    config_dir = resolve_config_dir(args.config_dir)

    try:
        if args.command == "doctor":
            checks = run_doctor(config_dir)
            failed = False
            for chk in checks:
                print(f"[{chk.status:4s}] {chk.name}: {chk.message}")
                if chk.status == "FAIL":
                    failed = True
            return 1 if failed else 0

        if args.command == "inspect":
            report = inspect_host(config_dir=config_dir)
            if args.as_json:
                print(format_inspection_json(report), end="")
            else:
                print(format_inspection_text(report, show_suggested_configs=args.suggest_config), end="")
            return 0

        global_cfg = load_global_config(config_dir)
        akamu_verbose = max(0, args.verbose - 1)
        client = AkamuClient(binary=global_cfg.akamu_cli, verbose=akamu_verbose)

        if args.command == "account":
            if args.account_cmd == "register":
                client.register_account(
                    global_cfg,
                    agree_tos=not args.no_agree_tos,
                    dry_run=args.dry_run,
                )
                print(f"Account ready: {global_cfg.account_key}")
                return 0

        if args.command == "render-apache":
            if args.apache_cmd == "challenge":
                port = args.http_port if args.http_port is not None else global_cfg.http_port
                text = render_challenge_proxy_conf(http_port=port)
            else:
                certs = load_all_certs(config_dir, global_cfg)
                cert = _select_certs(certs, args.cert, include_disabled=True)[0]
                if cert.mode != "split-vhost" or cert.vhost is None:
                    raise ConfigError(f"Certificate {cert.name!r} is mode={cert.mode!r}, expected 'split-vhost'")
                text = render_split_vhost_conf(
                    domains=cert.domains,
                    cert_path=cert.vhost.cert_path,
                    key_path=cert.vhost.key_path,
                    ipa_hostname=cert.vhost.ipa_hostname,
                    http_port=cert.http_port,
                    docroot=args.docroot,
                )
            if args.out:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(text, encoding="utf-8")
                print(f"Wrote {args.out}")
            else:
                print(text, end="")
            return 0

        if args.command == "migrate":
            output, written = migrate_certbot(
                config_dir=config_dir,
                global_cfg=global_cfg,
                client=client,
                certbot_dir=args.certbot_dir,
                mode=args.mode,
                domains=args.domain,
                challenge=args.challenge,
                dns_hook=args.dns_hook,
                list_only=args.list_only,
                dry_run=args.dry_run,
            )
            if output.strip():
                print(output.rstrip())
            if not args.list_only:
                print(f"Generated {len(written)} certificate config(s).")
            return 0

        certs = load_all_certs(config_dir, global_cfg)

        if args.command == "status":
            if not certs:
                print(f"No certificates configured in {config_dir / 'certs.d'}")
                return 0
            for cert in certs:
                state = "enabled" if cert.enabled else "disabled"
                info = file_leaf_info(cert.out_cert)
                if info:
                    cert_desc = f"CN={info.cn} expires={info.not_after} sha256={info.sha256_fingerprint[:12]}"
                else:
                    cert_desc = "not issued yet"
                print(
                    f"{cert.name} [{cert.mode}, {state}] domains={','.join(cert.domains)} "
                    f"challenge={cert.challenge} -> {cert_desc}"
                )
            return 0

        selected = _select_certs(certs, args.cert, include_disabled=bool(args.cert))
        if not selected:
            print("No enabled certificates to process.")
            return 0

        if args.command == "issue":
            for cert in selected:
                res = issue_and_deploy(
                    cert,
                    global_cfg,
                    client,
                    deploy=not args.no_deploy,
                    dry_run=args.dry_run,
                )
                print(f"{res.name}: issued (deployed={res.deployed}, cas_added={len(res.installed_cas)})")
            return 0

        if args.command == "renew":
            errors = 0
            for cert in selected:
                try:
                    res = renew_and_deploy(
                        cert,
                        global_cfg,
                        client,
                        force=args.force,
                        force_deploy=args.force_deploy,
                        dry_run=args.dry_run,
                    )
                    status = "renewed+deployed" if res.deployed else "unchanged"
                    print(f"{res.name}: {status} (cas_added={len(res.installed_cas)})")
                except (AkamuError, IpaError, ApacheError, DeployError, X509Error) as exc:
                    logger.error("Renewal failed for %s: %s", cert.name, exc)
                    errors += 1
            return 1 if errors else 0

        if args.command == "deploy":
            for cert in selected:
                cas = deploy_cert(
                    cert,
                    global_cfg,
                    force_ca_sync=args.force_ca_sync,
                    dry_run=args.dry_run,
                )
                print(f"{cert.name}: deployed (mode={cert.mode}, cas_added={len(cas)})")
            return 0

        if args.command == "revoke":
            cert = selected[0]
            client.revoke(cert, reason=args.reason, dry_run=args.dry_run)
            print(f"{cert.name}: revoked")
            return 0

    except (ConfigError, AkamuError, IpaError, ApacheError, DeployError, X509Error, ValueError) as exc:
        logger.error("%s", exc)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
