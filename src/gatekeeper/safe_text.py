# ניקוי טקסט לא אמין לפני הצגה בטרמינל או ייצוא לגיליון.

"""Make untrusted text safe for terminals and spreadsheets."""


# מחליפה תווים בלתי נראים (קודי ANSI, היפוך כיוון) ב-? ומקצרת.
def clean(value: object, limit: int = 300) -> str:
    """Replace control and formatting characters (ANSI escapes, bidi overrides)."""
    text = str(value)[:limit]
    return "".join(c if c.isprintable() else "?" for c in text)


# מונעת הזרקת נוסחאות ב-CSV.
def csv_cell(value: object) -> str:
    """Prevent a cell from being evaluated as a spreadsheet formula."""
    text = clean(value)
    # גרש בהתחלה גורם לגיליון להתייחס לתא כטקסט ולא כנוסחה
    if text.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text
