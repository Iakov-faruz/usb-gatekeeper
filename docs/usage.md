# שימוש

```bash
gatekeeper list                                  # התקנים, בקשות, אישורים פתוחים
gatekeeper request 12 --reason "העברת דוחות"     # מבקש
gatekeeper approve 3 --minutes 15                # מאשר (לא המבקש עצמו), 1–60
gatekeeper revoke 12                             # חסימה מיידית
gatekeeper log --last 20 --user 1001             # מאשרים בלבד
gatekeeper log --export audit.csv                # עד 500 אירועים, לא דורס קובץ
```

קודי יציאה: 0 הצלחה, 1 נדחה, 2 שגיאת תחביר, 3 השירות לא זמין.

ה-Device ID משתנה בכל חיבור ובכל restart, לכן מריצים `list` לפני `request`.
