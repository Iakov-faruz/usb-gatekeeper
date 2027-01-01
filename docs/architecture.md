# ארכיטקטורה

## הרעיון במשפט אחד
USBGuard הוא היחיד שחוסם. Gatekeeper מוסיף מעליו **מי ביקש, מי אישר, ולכמה זמן**.

## רכיבים

```mermaid
flowchart LR
  subgraph user["משתמש רגיל (ללא root)"]
    CLI["gatekeeper CLI"]
  end
  subgraph root["שירות root"]
    SRV["server.py<br/>Unix socket"]
    AUTH["auth.py<br/>זהות מהליבה"]
    PROTO["protocol.py<br/>אימות קלט"]
    SVC["service.py<br/>החלטות, פקיעה, התאוששות"]
    DB[("SQLite<br/>בקשות ו-Audit")]
    AD["usbguard/cli.py"]
  end
  UG["usbguard-daemon"]
  KERNEL["Linux kernel<br/>authorized = 0/1"]
  CLI -- "שורת JSON" --> SRV
  SRV --> AUTH
  SRV --> PROTO --> SVC
  SVC --> DB
  SVC --> AD -- "usbguard / systemctl" --> UG --> KERNEL
```

| קובץ | אחריות |
|---|---|
| `cli.py`, `client.py` | ממשק המשתמש; לא שולח זהות |
| `server.py` | לולאה אחת: חיבורים, `tick` כל 2 שניות, heartbeat |
| `auth.py` | `SO_PEERCRED` + `SO_PEERGROUPS` |
| `protocol.py` | אימות קפדני של כל שדה |
| `service.py` | כל הכללים העסקיים |
| `usbguard/` | ממשק, מתאם אמיתי, Fake לבדיקות |
| `preconditions.py` | האם תצורת USBGuard בטוחה |
| `db.py`, `audit.py` | אחסון ויומן |
| `device.py` | פענוח פלט USBGuard |
| `config.py`, `clock.py`, `notify.py`, `safe_text.py` | עזר |

## זרימה: בקשה, אישור, פקיעה

```mermaid
sequenceDiagram
  actor A as מבקש
  actor B as מאשר
  participant G as Gatekeeper
  participant D as SQLite
  participant U as USBGuard
  Note over U: התקן חדש נחסם
  A->>G: request DEVICE_ID --reason
  G->>U: list-devices
  G->>D: pending
  B->>G: approve REQUEST_ID --minutes
  G->>G: תפקיד, לא עצמי, משך, אותו hash
  G->>D: applying (commit)
  G->>U: allow-device (בלי -p)
  G->>U: list-devices (אימות)
  G->>D: active
  G-->>B: אושר
  Note over G: tick כל 2 שניות
  G->>U: block-device בתום הזמן
  G->>U: list-devices (אימות)
  G->>D: ended
```

## זרימה: אישור

```mermaid
flowchart TD
  S([approve]) --> R{מאשר?}
  R -- לא --> X[דחייה ויומן]
  R -- כן --> A{מצב active ותצורה בטוחה?}
  A -- לא --> X
  A -- כן --> P{בקשה ממתינה, לא שלי, משך תקין, לא פגה?}
  P -- לא --> X
  P -- כן --> D{אותו התקן עדיין מחובר וחסום?}
  D -- לא --> X
  D -- כן --> W[כתיבת applying] --> AL[allow-device] --> V{אומת?}
  V -- כן --> OK([active])
  V -- לא --> BL{חסימה הצליחה?}
  BL -- כן --> F([failed])
  BL -- לא --> REC([התאוששות])
```

## זרימה: התאוששות (בכל עלייה של השירות)

```mermaid
flowchart TD
  S([עלייה או תקלה]) --> R[restart ל-usbguard]
  R -- נכשל --> F
  R --> L[קריאת התקנים וכללים קבועים]
  L --> O{התקן שאושר זמנית עדיין פתוח?}
  O -- כן --> F[recovery_failed<br/>אין אישורים חדשים, ניסיון חוזר כל 30 שניות]
  O -- לא --> C{תצורה בטוחה?}
  C -- לא --> F
  C -- כן --> OK([active: בקשות ואישורים ישנים נסגרים])
```

לפני ה-restart השירות ממתין עד ש-usbguard פעיל לפחות 5 שניות (`SETTLE_SECONDS`), כי restart מיד אחרי העלייה עלול להיתקע.

## מצבי השירות

```mermaid
stateDiagram-v2
  [*] --> recovery
  recovery --> active: אימות הצליח
  recovery --> recovery_failed: אימות נכשל
  recovery_failed --> recovery: כל 30 שניות
  active --> unavailable: USBGuard לא זמין
  unavailable --> recovery: USBGuard חזר
  active --> recovery: USBGuard הופעל מחדש
```

## למה כך
- **לולאה אחת בלי threads:** אין מרוצים בין אישור לפקיעה. המחיר: פעולה ארוכה (restart) מעכבת לקוחות אחרים.
- **CLOCK_BOOTTIME:** שינוי שעון לא מאריך אישור, וזמן שינה נספר.
- **מצב "מה פתוח" נשמר בזיכרון:** פקיעה עובדת גם כשהמסד נכשל.
