# הדגמה (כ-5 דקות)

1. `gatekeeper list` — הכונן `block`.
2. alice: ‏`request` עם סיבה.
3. alice מנסה `approve` — נדחית.
4. bob: ‏`approve <id> --minutes 1` — הכונן מופיע (`lsblk`).
5. ממתינים דקה — הכונן נעלם.
6. אישור נוסף ואז `revoke`.
7. אישור נוסף ואז `sudo systemctl kill -s KILL --kill-whom=main gatekeeper` — אחרי כחצי דקה הכונן חסום.
8. להראות ביושר את המגבלה: `systemctl stop usbguard` — הכונן המאושר נשאר פתוח, ו-`list` מזהיר.
9. `gatekeeper log`.

כל הצעדים מורצים אוטומטית ב-`tools/vm/e2e.sh` עם התקן **מדומה**. לפני ראיון כדאי להתאמן עם כונן אמיתי.
