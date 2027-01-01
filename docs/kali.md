# Kali (ניסיוני)

**מצב: לא נבדק על Kali.** נבדקו רק זיהוי ההפצה (בדיקות יחידה) והתחביר של הקיצורים. שרתי Kali לא היו נגישים בסביבת הפיתוח.

## מה שונה מ-`mvp`
- המתקין מקבל Ubuntu 24.04 או Kali.
- הקיצורים נטענים גם ב-zsh (`/etc/zsh/zshrc`).
- `usbguard-dbus` נחסם גם כשהחבילה שלו לא מותקנת.

## בדיקה ראשונה (ב-VM, אחרי snapshot, מתוך SSH)
```bash
sudo apt update && sudo apt install -y git usbguard
git clone -b kali https://github.com/Iakov-faruz/usb-gatekeeper && cd usb-gatekeeper
sudo packaging/install.sh
gatekeeper list          # כמשתמש בקבוצה gatekeeper-users, אחרי התחברות מחדש
```
אם ההתקנה נעצרת: `sudo packaging/uninstall.sh`, או חזרה ל-snapshot.
