#!/bin/sh
exec /usr/bin/python3 -B "$(dirname "$(readlink -f "$0")")/installer.py" uninstall "$@"
