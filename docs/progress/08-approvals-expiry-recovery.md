# 08 — בקשות, אישורים, פקיעה והתאוששות

**נעשה:** `service.py` — הלב של המערכת. שלבים 7, 8, 11 ו-12 מהתכנון אוחדו לקומיט אחד כי הם חולקים מצב אחד.
**כללים:** `applying` נשמר לפני `allow`; אחרי כל `allow`/`block` קוראים חזרה מ-USBGuard; פקיעה נשענת על זיכרון ולא על המסד; התאוששות = restart ל-USBGuard ואימות.
**בדיקות:** `test_requests.py`, `test_approvals.py`, `test_recovery.py` (מסד מחוק, פגום, ריק; restart שנכשל; USBGuard עצור).
**מגבלה:** אלו בדיקות מול Fake. אימות מול USBGuard אמיתי נמצא ב-`docs/testing.md`.
