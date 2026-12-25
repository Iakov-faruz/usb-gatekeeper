# התקנה

**דרישות:** Ubuntu 24.04, ‏root, גישה שאינה תלויה בהתקן USB שאולי ייחסם (מומלץ SSH).
**אזהרה:** נבדק ב-VM בלבד. התחילו במחשב ניסוי.

```bash
# נתקו התקנים שאינם נחוצים. החבילה של USBGuard מתירה את כל מה שמחובר.
sudo packaging/install.sh
sudo usermod -aG gatekeeper-users alice
sudo usermod -aG gatekeeper-approvers bob     # ואז התחברות מחדש
```

המתקין: מציג התקנים וכללים; שואל על כל כלל שאינו hub או מקלדת/עכבר; מגבה את `/etc/usbguard` שהוא משנה; מגביל את ה-IPC ל-root; חוסם את `usbguard-dbus`; מתקין ומפעיל את השירות; מוודא שמשתמש לא מורשה נדחה.

אפשרויות: `--non-essential=keep|remove` (בלי טרמינל), `--no-usb-input`.

אם ההתקנה נעצרה באמצע, `uninstall.sh` משחזר לפי המניפסט.

**הסרה:** `sudo packaging/uninstall.sh` (עם `--purge` גם קבוצות ויומן). קובץ ששונה אחרי ההתקנה לא נדרס, והסקריפט מדווח איפה המקור.

**הגדרות (לא חובה):** `/etc/gatekeeper/config.toml`, למשל `max_minutes = 30`. אחרי שינוי: `systemctl restart gatekeeper`.
