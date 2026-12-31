# התקנה

**דרישות:** Ubuntu 24.04, ‏root, גישה שאינה תלויה בהתקן USB שאולי ייחסם (מומלץ SSH).
**אזהרה:** נבדק ב-VM בלבד. התחילו במחשב ניסוי.

```bash
sudo apt update && sudo apt install -y git
git clone -b mvp https://github.com/Iakov-faruz/usb-gatekeeper    # הקוד בענף mvp, לא ב-main
cd usb-gatekeeper
# נתקו התקנים שאינם נחוצים. החבילה של USBGuard מתירה את כל מה שמחובר.
sudo packaging/install.sh
sudo usermod -aG gatekeeper-users alice
sudo usermod -aG gatekeeper-approvers bob     # ואז התחברות מחדש
```

המתקין: מציג התקנים וכללים; שואל על כל כלל שאינו hub או מקלדת/עכבר; מגבה את `/etc/usbguard` שהוא משנה; מגביל את ה-IPC ל-root; חוסם את `usbguard-dbus`; מתקין ומפעיל את השירות; מוודא שמשתמש לא מורשה נדחה.

אפשרויות: `--non-essential=keep|remove` (בלי טרמינל), `--no-usb-input`.

אם ההתקנה נעצרה באמצע, `uninstall.sh` משחזר לפי המניפסט.

**הסרה:** `sudo packaging/uninstall.sh` (עם `--purge` גם קבוצות ויומן). קובץ ששונה אחרי ההתקנה לא נדרס, והסקריפט מדווח איפה המקור.

## הגדרות (לא חובה)

ההתקנה לא יוצרת את התיקייה `/etc/gatekeeper`. יוצרים אותה לפני הקובץ:

```bash
sudo mkdir -p /etc/gatekeeper
echo 'max_minutes = 30' | sudo tee /etc/gatekeeper/config.toml
sudo systemctl restart gatekeeper
```

**שימו לב:** הפעלה מחדש של השירות סוגרת אישורים פתוחים (ההתקן נחסם) ומבטלת בקשות ממתינות.

| הגדרה | ברירת מחדל | הערות |
|---|---|---|
| `min_minutes`, `max_minutes` | 1, 60 | משך אישור, לכל היותר 1440 |
| `min_reason`, `max_reason` | 3, 200 | אורך הסיבה, לכל היותר 500 |
| `pending_ttl_minutes` | 60 | אחרי זה בקשה שלא אושרה פוקעת |
| `max_pending_per_user` | 10 | |
| `poll_seconds` | 2 | 1–30, כדי שה-watchdog לא יהרוג את השירות |
| `revert_manual_allow` | true | ראו `usage.md` |

**קובץ שגוי** (שם לא מוכר, ערך לא חוקי, שגיאת תחביר): השירות לא עולה ולא מנסה שוב, ו-`gatekeeper list` מדווח שאין תקשורת. ההתקנים נשארים לפי הכללים הקבועים. לראות את הסיבה, לתקן ולהפעיל:

```bash
journalctl -u gatekeeper -n 20 --no-pager
sudo systemctl restart gatekeeper
```
