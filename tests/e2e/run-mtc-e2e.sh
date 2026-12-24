#!/usr/bin/env bash
# End-to-end QEMU Fedora 45 test for acme-freeipa-certs with Merkle Tree
# Certificates (MTC) issued by Akamu using COPR abbra/pqc + abbra/openssl3.5-mtc.
# MTCs are requested with akamu-client, certbot and acme.sh.
#
# Usage:
#   tests/e2e/run-mtc-e2e.sh [--ci-freeipa DIR] [--workdir DIR] [--rpms-dir DIR] [--keep]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CI_FREEIPA="${CI_FREEIPA:-$HOME/src/ci-freeipa}"
# acme.sh is not packaged in Fedora.
ACME_SH_VERSION=3.1.8
ACME_SH_SHA256=b605e8d65db2002d4c54d1f065d67c3317b7758cf1fe2ebb61bbefc5635d2c7b
WORKDIR=""
RPMS_DIR=""
KEEP_VMS=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ci-freeipa) CI_FREEIPA="$2"; shift 2 ;;
        --workdir)    WORKDIR="$2"; shift 2 ;;
        --rpms-dir)   RPMS_DIR="$2"; shift 2 ;;
        --keep)       KEEP_VMS=1; shift ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

FREEIPA_ENV="$CI_FREEIPA/env/freeipa-env"
if [[ ! -x "$FREEIPA_ENV" ]]; then
    echo "ERROR: freeipa-env not found at $FREEIPA_ENV (pass --ci-freeipa DIR)" >&2
    exit 1
fi

if [[ -z "$WORKDIR" ]]; then
    WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/acme-freeipa-mtc-e2e.XXXXXX")"
fi
mkdir -p "$WORKDIR/rpmbuild"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

ENV_YAML="$WORKDIR/qemu-mtc.yaml"
VM_WORKDIR="$WORKDIR/workdir"
SSHCFG="$VM_WORKDIR/inner/ssh_config"

cleanup() {
    local rc=$?
    if [[ "$KEEP_VMS" -eq 0 && -f "$ENV_YAML" && -d "$VM_WORKDIR" ]]; then
        echo "== Tearing down QEMU test environment =="
        "$FREEIPA_ENV" down "$ENV_YAML" --workdir "$VM_WORKDIR" || true
    elif [[ "$KEEP_VMS" -eq 1 ]]; then
        echo "== Keeping VMs running (--keep). SSH config: $SSHCFG =="
    fi
    exit "$rc"
}
trap cleanup EXIT

if [[ -n "$RPMS_DIR" ]]; then
    RPMS_DIR="$(cd "$RPMS_DIR" && pwd)"
    echo "== 1. Using pre-built RPMs from $RPMS_DIR =="
    ls -lh "$RPMS_DIR"/*.rpm
    RPM_GLOB="$RPMS_DIR/*.rpm"
else
    echo "== 1. Building acme-freeipa-certs and -selinux RPMs =="
    tar --exclude=.git --exclude=.pytest_cache --exclude=__pycache__ \
        --transform 's,^\.,acme-freeipa-certs-0.1.0,' \
        -czf "$WORKDIR/rpmbuild/SOURCES/acme-freeipa-certs-0.1.0.tar.gz" \
        -C "$REPO_ROOT" .
    cp "$REPO_ROOT/acme-freeipa-certs.spec" "$WORKDIR/rpmbuild/SPECS/"
    rpmbuild --define "_topdir $WORKDIR/rpmbuild" --define "_tmppath /tmp" \
        -bb "$WORKDIR/rpmbuild/SPECS/acme-freeipa-certs.spec" >/dev/null
    ls -lh "$WORKDIR/rpmbuild/RPMS/noarch/"
    RPM_GLOB="$WORKDIR/rpmbuild/RPMS/noarch/*.rpm"
fi

curl -fsSL --retry 3 -o "$WORKDIR/acme.sh" \
    "https://raw.githubusercontent.com/acmesh-official/acme.sh/$ACME_SH_VERSION/acme.sh"
echo "$ACME_SH_SHA256  $WORKDIR/acme.sh" | sha256sum -c -

sed "s|__RPM_GLOB__|$RPM_GLOB|g" \
    "$REPO_ROOT/tests/e2e/qemu-mtc.yaml" > "$ENV_YAML"
"$FREEIPA_ENV" check "$ENV_YAML"

echo "== 2. Provisioning Fedora 45 QEMU VMs (abbra/pqc + abbra/openssl3.5-mtc) =="
"$FREEIPA_ENV" up "$ENV_YAML" --workdir "$VM_WORKDIR"

echo "== 3. Verifying installed packages and SELinux policy =="
ssh -F "$SSHCFG" master1.ipa.test '
set -euo pipefail
getenforce
semanage port -l | grep acme_freeipa_http_port_t
rpm -q acme-freeipa-certs acme-freeipa-certs-selinux akamu-client certbot socat openssl httpd freeipa-server
'

echo "== 4. Configuring Akamu ACME server with MTC profile on acme1.ipa.test =="
ssh -F "$SSHCFG" acme1.ipa.test '
set -euo pipefail
cat <<EOF > /etc/akamu/config.toml
listen_addr = "0.0.0.0:8080"
base_url    = "http://acme1.ipa.test:8080"

[database]
url = "sqlite:///var/lib/akamu/akamu.db"

[ca]
key_file          = "/var/lib/akamu/ca.key.pem"
cert_file         = "/var/lib/akamu/ca.cert.pem"
key_type          = "ec:P-256"
validity_days     = 30
ca_validity_years = 1

[ca.mtc]
log_path                 = "/var/lib/akamu/mtc.log"
enabled                  = true
checkpoint_interval_secs = 5
trust_anchor_id          = "1.3.6.1.4.1.44363.47.1"

[ca.mtc.signing_key]
key_file = "/var/lib/akamu/mtc-signing.key.pem"
key_type = "ml-dsa-44"

[server]
dns_resolver_addr                 = "192.168.100.10:53"
http_validation_allow_private_ips = true
validate_dnssec                   = false

[profiles]
[profiles.providers.local]
type = "builtin"

[profiles.providers.local.profiles.mtc-tls]
description   = "MTC StandaloneCertificate profile"
validity_days = 30
eku           = ["server_auth"]
issue_as      = "mtc"
EOF
chown -R akamu:akamu /var/lib/akamu
restorecon -Rv /etc/akamu /var/lib/akamu
firewall-cmd --add-port=8080/tcp --permanent 2>/dev/null || true
firewall-cmd --reload 2>/dev/null || true
systemctl enable --now akamu.service
sleep 2
systemctl is-active akamu.service
curl -sf http://127.0.0.1:8080/acme/directory
echo ""
'

echo "== 5. Installing FreeIPA master with DNS on master1.ipa.test =="
ssh -F "$SSHCFG" master1.ipa.test '
set -euo pipefail
ipa-server-install --unattended --setup-dns --no-forwarders --auto-reverse \
    -r IPA.TEST -n ipa.test -p Secret123 -a Secret123 \
    --hostname master1.ipa.test --ip-address 192.168.100.10
echo Secret123 | kinit admin
ipa dnsrecord-add ipa.test public --a-rec=192.168.100.10
ipa dnsrecord-add ipa.test certbot --a-rec=192.168.100.10
ipa dnsrecord-add ipa.test acmesh --a-rec=192.168.100.10
ipa dnsrecord-add ipa.test acme1 --a-rec=192.168.100.11
firewall-cmd --add-service=http --add-service=https --add-service=dns --permanent 2>/dev/null || true
firewall-cmd --reload 2>/dev/null || true
'

ssh -F "$SSHCFG" acme1.ipa.test '
set -euo pipefail
IFACE="$(ip -4 -o addr show | awk '\''/192\.168\.100\./{print $2; exit}'\'')"
if [[ -n "$IFACE" ]] && command -v resolvectl >/dev/null 2>&1; then
    resolvectl dns "$IFACE" 192.168.100.10 || true
    resolvectl domain "$IFACE" "~ipa.test" || true
    resolvectl dnssec "$IFACE" no || true
    resolvectl flush-caches || true
fi
grep -q "public.ipa.test" /etc/hosts || echo "192.168.100.10 public.ipa.test certbot.ipa.test acmesh.ipa.test" >> /etc/hosts
getent hosts public.ipa.test certbot.ipa.test acmesh.ipa.test master1.ipa.test
'

echo "== 6. Issuing and deploying Merkle Tree Certificate (MTC) in split-vhost mode =="
ssh -F "$SSHCFG" master1.ipa.test '
set -euo pipefail
cat <<EOF > /etc/acme-freeipa-certs/config.toml
[acme]
server = "http://acme1.ipa.test:8080/acme/directory"
account_key = "/var/lib/acme-freeipa-certs/account.key.pem"
account_key_type = "ml-dsa-65"
cert_key_type = "ec:P-256"
contact = ["mailto:admin@ipa.test"]

[challenge]
http_port = 8880
EOF

cat <<EOF > /etc/acme-freeipa-certs/certs.d/public-mtc.toml
name = "public-mtc"
mode = "split-vhost"
domains = ["public.ipa.test"]

[acme]
profile = "mtc-tls"

[challenge]
type = "http-01"
http_port = 8880

[vhost]
cert_path = "/etc/pki/acme-freeipa-certs/public-mtc/fullchain.pem"
key_path = "/etc/pki/acme-freeipa-certs/public-mtc/privkey.pem"
ipa_hostname = "master1.ipa.test"
encrypt_key = true
test_httpd_config = true
reload_httpd = true
EOF

acme-ipa-cert render-apache challenge --out /etc/httpd/conf.d/00-acme-freeipa-challenge.conf
httpd -t && systemctl reload-or-restart httpd

acme-ipa-cert doctor
acme-ipa-cert account register
acme-ipa-cert issue --cert public-mtc --no-deploy

echo "--- Inspect issued MTC ---"
openssl x509 -in /var/lib/acme-freeipa-certs/certs/public-mtc/fullchain.pem -noout -subject -issuer -text | grep -E "Subject:|Issuer:|Signature Algorithm:|1\.3\.6\.1\.4\.1\.44363|mtc" | head -12

echo "--- Query MTC transparency log via akamu-cli mtc ---"
akamu-cli mtc tree-size --server http://acme1.ipa.test:8080
akamu-cli mtc root --server http://acme1.ipa.test:8080
akamu-cli mtc checkpoint --server http://acme1.ipa.test:8080
akamu-cli mtc landmarks --server http://acme1.ipa.test:8080

echo "--- Deploy MTC to split Apache VirtualHost ---"
acme-ipa-cert deploy --cert public-mtc
echo "hello from MTC split vhost" > /var/www/html/index.html
acme-ipa-cert render-apache split-vhost --cert public-mtc --out /etc/httpd/conf.d/vhost-public-mtc.conf
httpd -t && systemctl reload-or-restart httpd

echo "--- Verify TLS handshake serves MTC on public.ipa.test and IPA cert on master1.ipa.test ---"
echo | openssl s_client -connect 192.168.100.10:443 -servername public.ipa.test 2>/dev/null \
    | openssl x509 -noout -subject -text | grep -E "Subject:|Signature Algorithm:" | head -6
echo | openssl s_client -connect 192.168.100.10:443 -servername master1.ipa.test 2>/dev/null \
    | openssl x509 -noout -subject -issuer

echo "--- Verify FreeIPA CLI still healthy ---"
echo Secret123 | kinit admin
ipa user-show admin --raw | grep -E "uid:|cn:"

echo "--- Final acme-ipa-cert status ---"
acme-ipa-cert status
'

echo "== 7. Issuing ML-DSA MTCs with certbot and acme.sh =="
scp -F "$SSHCFG" "$WORKDIR/acme.sh" master1.ipa.test:/root/acme.sh
ssh -F "$SSHCFG" master1.ipa.test '
set -euo pipefail
SERVER=http://acme1.ipa.test:8080/acme/directory
umask 077
mkdir -p /root/mtc-clients
cd /root/mtc-clients

# certbot and acme.sh 3.1.8 cannot generate ML-DSA keys, so OpenSSL creates the
# key and the CSR. Apache proxies the http-01 challenges to port 8880.
new_csr() {
    openssl req -new -newkey mldsa65 -noenc -keyout "$1.key" -out "$1.csr" \
        -subj "/CN=$1.ipa.test" -addext "subjectAltName=DNS:$1.ipa.test"
}

check_mtc() {
    openssl x509 -in "$1.pem" -noout -subject -issuer
    # DER encoding of id-alg-mtcProof, 1.3.6.1.5.5.7.6.67
    openssl x509 -in "$1.pem" -outform DER | od -An -v -tx1 | tr -d " \n" \
        | grep -c 06082b06010505070643 >/dev/null
    openssl x509 -in "$1.pem" -noout -text | grep "Public Key Algorithm: ML-DSA-65"
    openssl x509 -in "$1.pem" -noout -checkhost "$1.ipa.test" | grep "does match"
    openssl x509 -in "$1.pem" -noout -pubkey > "$1.cert.pub"
    openssl pkey -in "$1.key" -pubout | cmp - "$1.cert.pub"
}

echo "--- certbot ---"
new_csr certbot
certbot certonly --non-interactive --agree-tos --email admin@ipa.test \
    --server "$SERVER" --standalone --http-01-port 8880 \
    --required-profile mtc-tls --issuance-timeout 600 --csr certbot.csr \
    --cert-path certbot.pem --chain-path certbot.chain.pem --fullchain-path certbot.fullchain.pem
check_mtc certbot

echo "--- acme.sh ---"
new_csr acmesh
sh /root/acme.sh --home /root/mtc-clients/acme.sh --server "$SERVER" \
    --accountemail admin@ipa.test --sign-csr --csr acmesh.csr \
    --standalone --httpport 8880 --cert-profile mtc-tls \
    --cert-file /root/mtc-clients/acmesh.pem
check_mtc acmesh
'

echo "== ALL MTC E2E CHECKS PASSED =="
