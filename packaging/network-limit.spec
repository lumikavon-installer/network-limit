%global debug_package %{nil}

Name:           network-limit
Version:        1.0.0
Release:        9%{?dist}
Summary:        Public IP monitor and firewalld controller
License:        LicenseRef-Internal
Source0:        %{name}-%{version}.tar.gz
BuildRequires:  cargo >= 1.90, gcc
Requires:       ca-certificates, curl, firewalld, ipset, iptables-nft, systemd
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

%description
Monitors public IP, applies a dual-stack firewalld restriction on mismatch,
supports timed reopening, and stores settings, logs and alerts in SQLite.

%prep
%setup -q

%build
cargo build --release --locked --offline

%install
install -Dpm 0755 "${CARGO_TARGET_DIR:-target}/release/network-limit" %{buildroot}/opt/network-limit/bin/network-limit
install -Dpm 0644 packaging/network-limit.service %{buildroot}%{_unitdir}/network-limit.service
install -Dpm 0644 packaging/network-limit-ipsets.service %{buildroot}%{_unitdir}/network-limit-ipsets.service
install -Dpm 0644 packaging/firewalld-network-limit.conf %{buildroot}%{_unitdir}/firewalld.service.d/50-network-limit.conf
install -Dpm 0644 packaging/network-limit.sysusers %{buildroot}%{_sysusersdir}/network-limit.conf
install -Dpm 0644 README.md %{buildroot}/opt/network-limit/README.md

%post
/usr/bin/systemd-sysusers %{_sysusersdir}/network-limit.conf || exit $?
%systemd_post network-limit.service

%preun
if [ "$1" -eq 0 ]; then
    /usr/bin/systemctl stop network-limit.service || exit $?
    /opt/network-limit/bin/network-limit cleanup || exit $?
    /usr/bin/systemctl stop network-limit-ipsets.service || exit $?
fi
%systemd_preun network-limit.service

%postun
%systemd_postun_with_restart network-limit.service

%files
%dir /opt/network-limit
%dir /opt/network-limit/bin
/opt/network-limit/bin/network-limit
/opt/network-limit/README.md
%{_unitdir}/network-limit.service
%{_unitdir}/network-limit-ipsets.service
%{_unitdir}/firewalld.service.d/50-network-limit.conf
%{_sysusersdir}/network-limit.conf
