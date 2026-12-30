"""Answers one HTTP request on stdin and stdout: /works.txt is a feed of documentation addresses, anything else is 404."""
import sys
i, o = sys.stdin.buffer, sys.stdout.buffer
line = i.readline().split()
while i.readline().strip(): pass
ok = len(line) > 1 and line[1].split(b'?')[0] == b'/works.txt'
body = b'192.0.2.1\n198.51.100.0/24\n203.0.113.7\n' if ok else b'not here\n'
o.write(b'HTTP/1.1 ' + (b'200 OK' if ok else b'404 Not Found') + b'\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: %d\r\n\r\n' % len(body))
if line and line[0] != b'HEAD': o.write(body)
o.flush()
