"""Talk to the service. The client sends no identity: the kernel provides it."""

import json
import socket

from gatekeeper.protocol import encode

SOCKET_PATH = "/run/gatekeeper/gatekeeper.sock"
MAX_REPLY_BYTES = 2_000_000


class ServiceUnavailable(Exception):
    pass


def call(message: dict, path: str = SOCKET_PATH) -> dict:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(60)  # an operation may include restarting usbguard
            sock.connect(path)
            try:
                sock.sendall(encode(message))
            except BrokenPipeError:
                pass  # refused at accept: the reason is waiting to be read
            data = b""
            while chunk := sock.recv(65536):
                data += chunk
                if len(data) > MAX_REPLY_BYTES:
                    raise ServiceUnavailable("reply too large")
        return json.loads(data)
    except (OSError, ValueError) as error:
        raise ServiceUnavailable(f"cannot talk to the service: {error}") from error
