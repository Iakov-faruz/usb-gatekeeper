# Kali (ניסיוני)

**מצב: נבדק ב-VM של Kali (‏VMware) עם דיסק-און-קי אמיתי ב-USB passthrough** (1.1.2027, קרנל 7.3.7, ‏usbguard 1.1.4). לא נבדק על Kali מותקנת ישירות על מחשב. פירוט לפי סעיף ב-[kali-test-plan.md](kali-test-plan.md).

## תקלות שנמצאו ותוקנו
| תקלה | סיבה | תיקון |
|---|---|---|
| `recovery_failed` בעלייה (2 מתוך 2), כשתי דקות בלי אישורים | Gatekeeper הפעיל מחדש את usbguard באותה שנייה שבה עלה; usbguard קיבל `SIGTERM` ולא יצא עד `SIGKILL` אחרי 90 שניות. ההסבר (אות בזמן אתחול הולך לאיבוד) הוא הסקה | `usbguard/cli.py` ממתין עד ש-usbguard פעיל 5 שניות. אומת בעלייה אחת |
| בדיקת ה-mount בסקריפט דולגה | `lsblk` רץ לפני ש-udev זיהה את המחיצות | `udevadm settle` בסקריפט |

## מה שונה מ-`mvp`
- המתקין מקבל Ubuntu 24.04 או Kali.
- הקיצורים נטענים גם ב-zsh (`/etc/zsh/zshrc`).
- `usbguard-dbus` נחסם גם כשהחבילה שלו לא מותקנת.

## בדיקה ראשונה (ב-VM, אחרי snapshot, מתוך SSH)
```bash
sudo apt update && sudo apt install -y git usbguard
git clone -b kali https://github.com/Iakov-faruz/usb-gatekeeper && cd usb-gatekeeper
sudo tools/kali-check.sh
```
הסקריפט מתקין, בודק וכותב את הכל ל-`kali-check.log`. להסרה: `sudo packaging/uninstall.sh`, או חזרה ל-snapshot.
