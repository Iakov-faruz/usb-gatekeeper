# בדיקה מקיפה ב-Kali

**לפני שמתחילים:** snapshot ל-VM, דיסק-און-קי בלי מידע חשוב, ועבודה מ-SSH. פקודות `sudo` מריץ אדם, והסיסמה לא נשלחת לאף אחד.

## 0. הכנה
```bash
cd ~/usb-gatekeeper && git pull && sudo packaging/install.sh --non-essential=keep
sudo useradd -M gktest; sudo useradd -M gkboss
sudo usermod -aG gatekeeper-users gktest; sudo usermod -aG gatekeeper-approvers gkboss
G=/usr/local/bin/gatekeeper
u() { sudo -u gktest $G "$@"; }      # מבקש
a() { sudo -u gkboss $G "$@"; }      # מאשר
```
`ID` = מספר ההתקן מ-`a list` (משתנה אחרי חיבור או restart). `REQ` = מספר הבקשה.

## 1. התקנה
| # | פעולה | צריך לקרות |
|---|---|---|
| 1.1 | `systemctl is-active usbguard gatekeeper` | `active` פעמיים |
| 1.2 | `sudo -u gktest usbguard list-devices` | נדחה |
| 1.3 | `time sudo packaging/install.sh --non-essential=keep` (התקנה חוזרת) | מסתיים ב-`Installed`, בלי להיתקע |
| 1.4 | `sudo journalctl -u gatekeeper -u usbguard --since -5min` | אין `recovery_failed` (**נצפה פעם אחת; לשמור את הפלט**) |

## 2. תהליך רגיל
| # | פעולה | צריך לקרות |
|---|---|---|
| 2.1 | חיבור הדיסק ל-VM, `a list`, `lsblk` | `block`, אין דיסק |
| 2.2 | `u request ID --reason "בדיקה"` ואז `a approve REQ --minutes 1` | `lsblk` מציג דיסק |
| 2.3 | להמתין 70 שניות | נחסם, הדיסק נעלם |
| 2.4 | אישור ל-10 דקות ואז `a revoke ID` | נחסם מיד |
| 2.5 | `u request ...` ואז `a reject REQ` | `rejected`; אישור אחר כך נכשל |
| 2.6 | אישור, ניתוק הדיסק וחיבור מחדש | חוזר חסום |

## 3. הרשאות
| # | פעולה | צריך לקרות |
|---|---|---|
| 3.1 | `u approve REQ --minutes 5` | `permission denied` |
| 3.2 | `sudo usermod -aG gatekeeper-approvers gktest`, ואז `u approve` לבקשה שלו. אחר כך `sudo gpasswd -d gktest gatekeeper-approvers` | `your own request` |
| 3.3 | `sudo -u nobody $G list` ו-`sudo $G list` | `permission denied` בשניהם |
| 3.4 | `a approve REQ --minutes 61` ו-`--minutes 0` | נדחה |
| 3.5 | `u log` | נדחה |

## 4. ניסיונות עקיפה ותקלות
לפני כל שורה: אישור פתוח ל-30 דקות (אלא אם כתוב אחרת).

| # | פעולה | צריך לקרות |
|---|---|---|
| 4.1 | בלי אישור: `sudo usbguard allow-device ID` | נחסם תוך כמה שניות, `manual_allow` ביומן |
| 4.2 | `sudo systemctl stop gatekeeper` (ואז `start`) | נחסם |
| 4.3 | `sudo systemctl kill -s KILL --kill-whom=main gatekeeper`, להמתין 30 שניות | השירות חוזר, נחסם |
| 4.4 | `sudo systemctl stop usbguard`, ואז `u list` | אזהרה `NOT guaranteed`. **הדיסק נשאר פתוח (מגבלה ידועה)** |
| 4.5 | `sudo systemctl start usbguard`, להמתין 15 שניות | נחסם |
| 4.6 | `sudo reboot` | אחרי עלייה: שני השירותים פעילים, נחסם |
| 4.7 | `sudo timedatectl set-ntp false; sudo date -s "-1 day"` עם אישור לדקה. אחר כך `sudo timedatectl set-ntp true` | פג אחרי דקה בכל זאת |

## 5. הגדרות
```bash
sudo mkdir -p /etc/gatekeeper
echo 'max_minute = 30' | sudo tee /etc/gatekeeper/config.toml; sudo systemctl restart gatekeeper
sudo journalctl -u gatekeeper -n 5      # unknown setting, השירות עצור
echo 'max_minutes = 30' | sudo tee /etc/gatekeeper/config.toml; sudo systemctl restart gatekeeper
```
`a approve REQ --minutes 45` נדחה. בסוף: `sudo rm /etc/gatekeeper/config.toml; sudo systemctl restart gatekeeper`.

## 6. דברים שעוד לא נבדקו בשום מקום (לרשום מה קרה)
- דיסק **mounted** בזמן שהאישור פג.
- מנהל הקבצים בשולחן העבודה: האם נפתח משהו כשהדיסק חסום.
- מקלדת USB חדשה או hub חדש (צפוי: חסום).

## 7. יומן, קיצורים והסרה
| # | פעולה | צריך לקרות |
|---|---|---|
| 7.1 | `a log --last 30`; `cd /tmp && a log --export /tmp/audit.csv` | כל הפעולות רשומות |
| 7.2 | `gkl`, `gkstatus` בטרמינל zsh חדש | עובדים |
| 7.3 | `sudo packaging/uninstall.sh` | `gatekeeper` לא קיים, `usbguard` פעיל |
| 7.4 | `sudo userdel gktest; sudo userdel gkboss` | |

## תוצאות, 1.1.2027
Kali ב-VMware, ‏SanDisk Cruzer Blade. פלט הסקריפט: [evidence/kali-full-test.txt](evidence/kali-full-test.txt).

| סעיף | תוצאה | הערה |
|---|---|---|
| `tools/kali-full-test.sh` | עבר | 42/42, כולל הרצה עם שני התיקונים |
| 2.6 ניתוק וחיבור | עבר | חזר `block`; ביומן `approval_ended ... disconnected` |
| 4.6 reboot עם אישור פתוח | עבר, עם תקלה שתוקנה | הדיסק חסום והשירותים פעילים. `recovery_failed` בעלייה, ראו [kali.md](kali.md) |
| mount (קריאה בלבד) בזמן פקיעה | עבר | הדיסק נעלם והקריאה ממנו נכשלת. רשומת ה-mount נשארת עד `umount`. `ls` מחזיר ריק בלי שגיאה |
| mount עם כתיבה בזמן פקיעה | לא נבדק | |
| דיסק-און-קי שלא חובר קודם | עבר | SanDisk 3.2Gen1: ‏`block`, אין דיסק ואין כונן ב-`gio` |
| מנהל הקבצים (XFCE) | לא אומת בעין | לפי `gio mount -l` אין כונן להציג |
| מקלדת או hub חדשים | לא נבדק | |
| 7.3 הסרה, 7.4 | לא נבדק | |

## דיווח
לכל סעיף: עבר / נכשל / לא נבדק. לכל כישלון: הפקודה, הפלט ו-`sudo journalctl -u gatekeeper -n 50`.
