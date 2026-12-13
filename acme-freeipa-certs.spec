%global selinuxtype targeted
%global modulename acme_freeipa_certs

Name:           acme-freeipa-certs
Version:        0.1.0
Release:        1%{?dist}
Summary:        ACME certificate management for FreeIPA and split Apache VirtualHosts

License:        GPL-3.0-or-later
URL:            https://github.com/freeipa/acme-freeipa-certs
Source0:        %{name}-%{version}.tar.gz

BuildArch:      noarch
BuildRequires:  make
BuildRequires:  python3-devel
BuildRequires:  python3-setuptools
BuildRequires:  selinux-policy-devel
BuildRequires:  systemd-rpm-macros

Requires:       akamu-client
Requires:       openssl
Requires:       python3 >= 3.11

Recommends:     %{name}-selinux = %{version}-%{release}
Recommends:     freeipa-server
Recommends:     httpd
Recommends:     mod_ssl

%description
acme-freeipa-certs provides declarative ACME certificate management for FreeIPA
deployments using akamu-cli (from akamu-client). It supports both integrated
FreeIPA mode (installing certificates into httpd, 389ds, and/or KDC PKINIT with
dynamic CA chain synchronization) and split Apache VirtualHost mode (external
ACME certificates for public VirtualHosts on the same Apache server while
FreeIPA keeps its own internal certificate).

%package selinux
Summary:        SELinux policy module for acme-freeipa-certs
BuildArch:      noarch
Requires:       %{name} = %{version}-%{release}
Requires:       policycoreutils-python-utils
%{?selinux_requires}

%description selinux
Minimal SELinux policy module for acme-freeipa-certs. Defines the
acme_freeipa_http_port_t port type (bound to 8880/tcp) so Apache httpd can
reverse-proxy /.well-known/acme-challenge/ to akamu-cli without enabling
httpd_can_network_connect, and labels /etc/pki/acme-freeipa-certs as cert_t.

%prep
%autosetup

%generate_buildrequires
%pyproject_buildrequires

%build
%pyproject_wheel
make -C selinux -f %{_datadir}/selinux/devel/Makefile %{modulename}.pp
bzip2 -9 selinux/%{modulename}.pp

%install
%pyproject_install
%pyproject_save_files acme_freeipa_certs

install -d -m 0755 %{buildroot}%{_datadir}/selinux/packages/%{selinuxtype}
install -m 0644 selinux/%{modulename}.pp.bz2 \
    %{buildroot}%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2

install -d -m 0755 %{buildroot}%{_sysconfdir}/acme-freeipa-certs/certs.d
install -d -m 0750 %{buildroot}%{_sharedstatedir}/acme-freeipa-certs
install -d -m 0755 %{buildroot}%{_sysconfdir}/pki/acme-freeipa-certs

install -m 0644 config/config.toml.example \
    %{buildroot}%{_sysconfdir}/acme-freeipa-certs/config.toml.example
install -m 0644 config/certs.d/ipa-integrated.toml.example \
    %{buildroot}%{_sysconfdir}/acme-freeipa-certs/certs.d/ipa-integrated.toml.example
install -m 0644 config/certs.d/split-vhost.toml.example \
    %{buildroot}%{_sysconfdir}/acme-freeipa-certs/certs.d/split-vhost.toml.example

install -d -m 0755 %{buildroot}%{_datadir}/%{name}/httpd
install -m 0644 config/httpd/00-acme-freeipa-challenge.conf \
    %{buildroot}%{_datadir}/%{name}/httpd/00-acme-freeipa-challenge.conf
install -m 0644 config/httpd/split-vhost.conf.example \
    %{buildroot}%{_datadir}/%{name}/httpd/split-vhost.conf.example

install -d -m 0755 %{buildroot}%{_unitdir}
install -m 0644 systemd/acme-freeipa-certs-renew.service \
    %{buildroot}%{_unitdir}/acme-freeipa-certs-renew.service
install -m 0644 systemd/acme-freeipa-certs-renew.timer \
    %{buildroot}%{_unitdir}/acme-freeipa-certs-renew.timer

%post
%systemd_post acme-freeipa-certs-renew.timer

%preun
%systemd_preun acme-freeipa-certs-renew.timer

%postun
%systemd_postun_with_restart acme-freeipa-certs-renew.timer

%pre selinux
%selinux_relabel_pre -s %{selinuxtype}

%post selinux
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
semanage port -a -t acme_freeipa_http_port_t -p tcp 8880 2>/dev/null || \
    semanage port -m -t acme_freeipa_http_port_t -p tcp 8880 2>/dev/null || :

%postun selinux
if [ $1 -eq 0 ]; then
    semanage port -d -t acme_freeipa_http_port_t -p tcp 8880 2>/dev/null || :
    %selinux_modules_uninstall -s %{selinuxtype} %{modulename}
fi

%posttrans selinux
%selinux_relabel_post -s %{selinuxtype}

%files -f %{pyproject_files}
%license LICENSE
%doc README.md
%{_bindir}/acme-ipa-cert
%{_bindir}/acme-ipa-dns-hook
%dir %{_sysconfdir}/acme-freeipa-certs
%dir %{_sysconfdir}/acme-freeipa-certs/certs.d
%{_sysconfdir}/acme-freeipa-certs/config.toml.example
%{_sysconfdir}/acme-freeipa-certs/certs.d/ipa-integrated.toml.example
%{_sysconfdir}/acme-freeipa-certs/certs.d/split-vhost.toml.example
%dir %attr(0750,root,root) %{_sharedstatedir}/acme-freeipa-certs
%dir %{_sysconfdir}/pki/acme-freeipa-certs
%{_datadir}/%{name}/httpd/
%{_unitdir}/acme-freeipa-certs-renew.service
%{_unitdir}/acme-freeipa-certs-renew.timer

%files selinux
%license LICENSE
%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2

%changelog
* Sun Dec 13 2026 Alexander Bokovoy <abokovoy@redhat.com> - 0.1.0-1
- Initial release using akamu-client
