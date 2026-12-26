# שעון למועדי פקיעה. CLOCK_BOOTTIME ממשיך לרוץ גם בשינה,
# ושינוי ידני של שעון המערכת לא משפיע עליו.

"""Time for deadlines: CLOCK_BOOTTIME also advances while the machine sleeps."""

import time
from pathlib import Path


# שניות מאז שהמחשב עלה.
def boot_seconds() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)


# הפער בין שעון הקיר לשעון ה-boot. משתנה רק כשמישהו מכוון את השעון.
def wall_offset() -> float:
    """Wall clock minus boot clock. It only moves when someone sets the time."""
    return time.time() - boot_seconds()


# מזהה ייחודי להרצה הנוכחית של המחשב, משתנה בכל אתחול.
def boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
