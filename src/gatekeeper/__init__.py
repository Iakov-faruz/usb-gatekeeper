# USB Gatekeeper - שכבת ניהול מעל USBGuard: בקשה, אישור זמני ותיעוד של גישה להתקני USB.
#
# מפת הקבצים (לפי סדר קריאה מומלץ):
#   service.py        הלוגיקה המרכזית: בקשות, אישורים, פקיעה והתאוששות
#   device.py         פענוח רשימת ההתקנים של USBGuard
#   usbguard/         החיבור ל-USBGuard (ממשק, מימוש אמיתי, מימוש מדומה לבדיקות)
#   server.py         שירות ה-root שמקשיב על סוקט מקומי
#   protocol.py       פורמט ההודעות בין הלקוח לשירות
#   auth.py           זיהוי המשתמש לפי הקרנל
#   cli.py, client.py הפקודה gatekeeper שהמשתמש מריץ (ללא הרשאות)
#   db.py, audit.py   מסד הנתונים ויומן הביקורת
#   config.py         הגדרות ומגבלות
#   preconditions.py  בדיקה ש-USBGuard מוגדר בצורה בטוחה
#   clock.py, safe_text.py, notify.py  עזרים קטנים

"""USB Gatekeeper: a management layer on top of USBGuard."""

__version__ = "0.2.0"
