# קומיט 1: מבנה הפרויקט

## מה נעשה

- מבנה `src/gatekeeper` עם נקודת כניסה `gatekeeper`.
- `pyproject.toml` בלי תלויות בזמן ריצה. `pytest` לפיתוח בלבד.
- פקודה ראשונית עם `--version` ועזרה.
- שלוש בדיקות, README ו-`.gitignore`.

## החלטות

- **בלי ספריות חיצוניות:** ההתקנה פשוטה גם בלי אינטרנט, ויש פחות קוד לסקור.
- **`src/` layout:** אחרי `pip install` הבדיקות והחבילה משתמשות באותו קוד.

## איך בודקים

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
pytest
gatekeeper --version
```

## התקדמות

1 מתוך 8. עדיין אין חיבור ל-USBGuard, ושום התקן לא נחסם או מאושר.

## הבא בתור

קומיט 2: מתאם USBGuard (אמיתי ומדומה) ופקודת `list`.
