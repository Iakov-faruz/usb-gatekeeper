#!/bin/sh
# Build dist/usb-gatekeeper_VERSION_all.deb. Installing the package only copies
# files; the system is changed when the admin runs usb-gatekeeper-setup.
# עוצרים בכל שגיאה או משתנה חסר
set -eu
# שורש הפרויקט, הגרסה מ-pyproject.toml ותיקיית עבודה זמנית
repo=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo/pyproject.toml")
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
umask 022
chmod 755 "$work"
# העתקת קוד המקור וקבצי ההתקנה למבנה החבילה
share="$work/usr/share/usb-gatekeeper"
mkdir -p "$work/DEBIAN" "$work/usr/sbin" "$share/src/gatekeeper/usbguard" "$share/packaging"
cp "$repo"/src/gatekeeper/*.py "$share/src/gatekeeper/"
cp "$repo"/src/gatekeeper/usbguard/*.py "$share/src/gatekeeper/usbguard/"
cp "$repo"/packaging/installer.py "$repo"/packaging/gatekeeper.service \
   "$repo"/packaging/gatekeeper-aliases.sh "$share/packaging/"
# פקודות ההפעלה: usb-gatekeeper-setup ו-usb-gatekeeper-remove
for pair in setup:install remove:uninstall; do
    file="$work/usr/sbin/usb-gatekeeper-${pair%:*}"
    printf '#!/bin/sh\nexec /usr/bin/python3 -B /usr/share/usb-gatekeeper/packaging/installer.py %s "$@"\n' \
        "${pair#*:}" > "$file"
    chmod 755 "$file"
done
# פרטי החבילה
cat > "$work/DEBIAN/control" <<CONTROL
Package: usb-gatekeeper
Version: $version
Architecture: all
Maintainer: Iakov-faruz <https://github.com/Iakov-faruz/usb-gatekeeper>
Depends: python3 (>= 3.12), usbguard
Section: admin
Priority: optional
Description: temporary, approved and audited USB access on top of USBGuard
 Run usb-gatekeeper-setup after installing.
CONTROL
# אחרי התקנה: רק הודעה, לא משנים את המערכת אוטומטית
cat > "$work/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
[ "$1" = configure ] || exit 0
if [ -f /var/lib/gatekeeper-install/manifest.json ]; then
    echo "Upgraded. Run: sudo usb-gatekeeper-setup --non-essential=keep"
else
    echo "Files installed. To activate: sudo usb-gatekeeper-setup"
fi
POSTINST
# לפני הסרה: משחזרים את תצורת USBGuard המקורית
cat > "$work/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
# Removing the package also restores the original USBGuard configuration.
if [ "$1" = remove ] && [ -f /var/lib/gatekeeper-install/manifest.json ]; then
    usb-gatekeeper-remove
fi
PRERM
chmod 755 "$work/DEBIAN/postinst" "$work/DEBIAN/prerm"
# בניית קובץ ה-.deb
mkdir -p "$repo/dist"
dpkg-deb --root-owner-group --build "$work" "$repo/dist/usb-gatekeeper_${version}_all.deb"
