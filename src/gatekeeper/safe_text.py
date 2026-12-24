"""Make untrusted text safe for terminals and spreadsheets."""


def clean(value: object, limit: int = 300) -> str:
    """Replace control and formatting characters (ANSI escapes, bidi overrides)."""
    text = str(value)[:limit]
    return "".join(c if c.isprintable() else "?" for c in text)


def csv_cell(value: object) -> str:
    """Prevent a cell from being evaluated as a spreadsheet formula."""
    text = clean(value)
    if text.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text
