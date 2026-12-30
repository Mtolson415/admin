%global debug_package %{nil}

Name:           admind
Version:        0.2.0
Release:        0.1.dev%{?dist}
Summary:        Touch-only FIDO2 administration for a single Fedora machine
License:        MIT
URL:            https://github.com/Mtolson415/admin
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

Requires:       python3 >= 3.10
Requires:       python3-fido2
Requires:       systemd
Requires:       cryptsetup
Requires:       util-linux
Requires:       grub2-tools
Requires:       shadow-utils
Requires:       policycoreutils

%description
admind makes a FIDO2 security key the administrator of one Fedora machine.
This package installs the broker/client/helper code and command wrappers. The
unit, config, credential registry, LUKS keyslots and lock-down are created by
`admind-provision apply` from a root console; installing the package alone does
not change authentication or boot configuration.

%prep
%setup -q

%build

%install
rm -rf %{buildroot}
install -d %{buildroot}/usr/lib/admind/admind
cp -a admind/. %{buildroot}/usr/lib/admind/admind/
find %{buildroot}/usr/lib/admind -type d -name __pycache__ -prune -exec rm -rf {} +
find %{buildroot}/usr/lib/admind -name '*.pyc' -delete
install -d %{buildroot}/usr/libexec %{buildroot}/usr/local/bin %{buildroot}%{_docdir}/admind
install -d %{buildroot}%{_docdir}/admind/docs
install -d %{buildroot}%{_licensedir}/%{name}
for name in broker keys luks recover doctor; do
cat > %{buildroot}/usr/libexec/admind-$name <<EOF
#!/usr/bin/python3 -I
import sys
sys.path.insert(0, "/usr/lib/admind")
from admind.$name import main
if __name__ == "__main__":
    sys.exit(main())
EOF
chmod 0755 %{buildroot}/usr/libexec/admind-$name
done
cat > %{buildroot}/usr/libexec/admind-provision <<'EOF'
#!/usr/bin/python3 -I
import sys
sys.path.insert(0, "/usr/lib/admind")
from admind.provision.__main__ import main
if __name__ == "__main__":
    sys.exit(main())
EOF
chmod 0755 %{buildroot}/usr/libexec/admind-provision
cat > %{buildroot}/usr/local/bin/admin <<'EOF'
#!/usr/bin/python3 -I
import sys
sys.path.insert(0, "/usr/lib/admind")
from admind.client import main
if __name__ == "__main__":
    sys.exit(main())
EOF
chmod 0755 %{buildroot}/usr/local/bin/admin
install -m 0644 README.md SECURITY.md CHANGELOG.md %{buildroot}%{_docdir}/admind/
install -m 0644 LICENSE %{buildroot}%{_licensedir}/%{name}/LICENSE
install -m 0644 docs/*.md %{buildroot}%{_docdir}/admind/docs/

%files
/usr/lib/admind
/usr/libexec/admind-broker
/usr/libexec/admind-keys
/usr/libexec/admind-luks
/usr/libexec/admind-recover
/usr/libexec/admind-doctor
/usr/libexec/admind-provision
/usr/local/bin/admin
%license %{_licensedir}/%{name}/LICENSE
%{_docdir}/admind

%changelog
* Wed Dec 30 2026 Michael Tolson <128612738+Mtolson415@users.noreply.github.com> - 0.2.0-0.1.dev
- First packaging of the touch-only FIDO2 admind rewrite (preview; hardware gates pending)
