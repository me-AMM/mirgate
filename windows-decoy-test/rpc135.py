"""Answers on port 135 like the Windows RPC service."""
import socket, threading
def go(c):
    try:
        while d := c.recv(4096):
            c.sendall(b"\5\0\r\3\x10\0\0\0\x18\0\0\0" + (d[12:16] if d[:2] == b"\5\0" and len(d) > 15 else b"\0\0\0\0") + b"\4\0\1\5\0\0\0\0")
    except OSError: pass
    c.close()
s = socket.socket(); s.setsockopt(1, 2, 1); s.bind(("", 135)); s.listen(50)
while True: threading.Thread(target=go, args=(s.accept()[0],), daemon=True).start()
