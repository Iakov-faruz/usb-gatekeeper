# 05 — מתאם USBGuard אמיתי

**נעשה:** `usbguard/cli.py`: ארגומנטים כרשימה (בלי shell), ‏timeout, בדיקת exit code, ואף פעם לא `-p`.
**החלטה:** `restart` קודם מריץ `reset-failed`, כדי שהתאוששויות חוזרות לא יגיעו למגבלת ההפעלה של systemd וישאירו את USBGuard כבוי.
**הבא:** הגדרות, מסד נתונים ו-Audit.
