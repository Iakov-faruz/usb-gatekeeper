# הודעות מצב ל-systemd (מוכן / עדיין חי), בלי ספרייה חיצונית.

"""The part of sd_notify(3) we need: one datagram to $NOTIFY_SOCKET."""

import os
import socket


# שולחת הודעה אחת לסוקט של systemd. מחוץ ל-systemd לא עושה כלום.
def notify(state: str) -> None:
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return
    # @ מסמן סוקט 'מופשט' בלינוקס, שמתחיל בתו אפס
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.sendto(state.encode(), address)
