#!/bin/sh
# הסרה: מעביר את כל הארגומנטים ל-installer.py uninstall

exec /usr/bin/python3 -B "$(dirname "$(readlink -f "$0")")/installer.py" uninstall "$@"
