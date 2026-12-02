"""Hold TCP connections open against a Resolute listener and report when it closes them.

usage: tcp-hold.py PORT COUNT WAIT_SECONDS [partial]

Opens COUNT connections to 127.0.0.1:PORT. With `partial`, each sends one byte of a
two-byte length prefix, so the server is waiting mid-query; otherwise each sends nothing.
Then waits up to WAIT_SECONDS and prints how many connections the server closed and when.
"""

import selectors
import socket
import sys
import time

port, count, wait = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
partial = len(sys.argv) > 4 and sys.argv[4] == "partial"

sel = selectors.DefaultSelector()
start = time.monotonic()
for _ in range(count):
    conn = socket.create_connection(("127.0.0.1", port))
    if partial:
        conn.sendall(b"\x00")
    sel.register(conn, selectors.EVENT_READ)
print(f"opened {count} connections{' with a partial query' if partial else ''}", flush=True)

closed = []
while len(closed) < count:
    remaining = wait - (time.monotonic() - start)
    if remaining <= 0:
        break
    for key, _ in sel.select(remaining):
        try:
            data = key.fileobj.recv(1)
        except ConnectionResetError:
            data = b""
        if not data:
            closed.append(time.monotonic() - start)
            sel.unregister(key.fileobj)

if closed:
    print(f"server closed {len(closed)}/{count}: first after {closed[0]:.1f}s, last after {closed[-1]:.1f}s")
else:
    print(f"server closed 0/{count}")
print(f"still open after {wait:.0f}s: {count - len(closed)}")
