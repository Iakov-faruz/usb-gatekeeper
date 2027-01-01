# שימוש

```bash
gatekeeper list                                  # התקנים, בקשות, אישורים פתוחים
gatekeeper request 12 --reason "העברת דוחות"     # מבקש
gatekeeper approve 3 --minutes 15                # מאשר (לא המבקש עצמו), 1–60
gatekeeper reject 3                              # מאשר דוחה בקשה
gatekeeper revoke 12                             # חסימה מיידית
gatekeeper log --last 20 --user 1001             # מאשרים בלבד
gatekeeper log --export audit.csv                # עד 500 אירועים, לא דורס קובץ
```

קודי יציאה: 0 הצלחה, 1 נדחה, 2 שגיאת תחביר, 3 השירות לא זמין.

ה-Device ID משתנה בכל חיבור ובכל restart, לכן מריצים `list` לפני `request`.

## קיצורים (מותקנים אוטומטית, בטרמינל חדש)

`gk`, ‏`gkl` (list), ‏`gkr ID "reason"`, ‏`gka REQUEST MINUTES`, ‏`gkv ID`, ‏`gklog`, ‏`gkstatus`, ‏`gkwatch`.
הם נוחות בלבד ואינם מוסיפים הרשאה. עובדים ב-bash.

## התקן חשוד

התקן שהוא גם מקלדת/עכבר וגם משהו נוסף (למשל אחסון) מסומן ב-`list`. אישורו נדחה, אלא אם מוסיפים `--accept-risk` אחרי בדיקה.
(נבדק בבדיקות יחידה בלבד.)

## ניסיון עקיפה

התקן שהיה חסום ונפתח בלי אישור (למשל `usbguard allow-device`) נחסם שוב תוך שניות ונרשם כ-`manual_allow`.
חריגים, שנרשמים אך נשארים פתוחים: כלל קבוע (`-p`), מקלדת, עכבר ו-hub.
לביטול: `revert_manual_allow = false` ב-`config.toml`. מי שיש לו root יכול תמיד לעקוף, למשל בעצירת השירות.
