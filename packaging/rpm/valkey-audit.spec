Name:           percona-valkey-audit
Version:        1.0.0
Release:        1%{?dist}
Summary:        Audit logging module for Valkey

License:        BSD-3-Clause
URL:            https://github.com/martinrvisser/valkey-audit
Source0:        valkey-audit-%{version}.tar.gz

BuildRequires:  cmake >= 3.10
BuildRequires:  gcc
BuildRequires:  gcc-c++
BuildRequires:  make
BuildRequires:  git
# valkeymodule.h — provided by Percona Valkey 9.1 experimental repo
BuildRequires:  percona-valkey-devel

Requires:       percona-valkey
Provides:       valkey-audit = %{version}-%{release}
Obsoletes:      valkey-audit < %{version}-%{release}
Conflicts:      valkey-audit < %{version}-%{release}

%description
A Valkey server module that provides comprehensive audit logging. Logs
connections, authentication, configuration changes, key operations, and more
to file, syslog, or TCP in text, JSON, or CSV formats. Supports exclusion
rules by username, IP, command, and custom categories.

%prep
%autosetup -n valkey-audit-%{version}

%build
# Override -march=native with portable flags for distribution
%cmake \
    -DCMAKE_C_FLAGS_RELEASE="-O2 -DNDEBUG -mtune=generic -flto" \
    -DVALKEY_INCLUDE_DIR=/usr/include \
    -DBUILD_TESTING=OFF
%cmake_build

%install
# Install module shared library
install -D -m 0755 %{__cmake_builddir}/libvalkeyaudit.so \
    %{buildroot}%{_libdir}/valkey/modules/libvalkeyaudit.so

# Install config snippet
install -D -m 0644 packaging/valkey-audit.conf \
    %{buildroot}%{_sysconfdir}/valkey/valkey.conf.d/valkey-audit.conf

# Embedded SBOM set (SPDX/CycloneDX json+xml, Syft table, license manifest),
# generated from the built tree by the shipped gen-module-sbom.sh. Syft is put on
# PATH by build_package.sh --install_deps; the script fails loudly if missing.
sh packaging/gen-module-sbom.sh %{name} %{version}-%{release} %{buildroot}%{_datadir}/%{name}/sbom .

%files
%{_libdir}/valkey/modules/libvalkeyaudit.so
%config(noreplace) %{_sysconfdir}/valkey/valkey.conf.d/valkey-audit.conf
%{_datadir}/%{name}/

%changelog
* Mon May 25 2026 Martin Visser <mvisser@hotmail.com> - 1.0.0-1
- Bump to 1.0.0
- Updated for Valkey 9.1 compatibility

* Tue Mar 03 2026 Evgeniy Patlan <evgeniy.patlan@percona.com> - 0.2.2-1
- Initial RPM packaging
- Audit logging module for Valkey with file/syslog/TCP output
- Supports text, JSON, and CSV log formats
- Exclusion rules by username, IP, command, and custom categories
