#!/bin/sh
# התקנה: מעביר את כל הארגומנטים ל-installer.py install

exec /usr/bin/python3 -B "$(dirname "$(readlink -f "$0")")/installer.py" install "$@"
