#!/usr/bin/env python3
"""One-off probe: VK Teams guest -> own call -> TURN creds -> one TURN Allocate.

Creates exactly one guest and one call per run. Secrets are masked in the output.
Request fields are taken from libwdtt.so (arm64) of the tested APK.
"""
import hashlib
import hmac
import json
import os
import socket
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

TEAMS = "https://u.myteam.vmailru.net"
OKCDN = "https://calls.okcdn.ru/fb.do"
APP_KEY = "CIAPPDKGDIHBABABA"
SECRET = ("token", "aimsid", "session_key", "session_secret_key", "credential",
          "username", "sessionsecret", "join_link")
COOKIE = 0x2112A442


def mask(value, key=""):
    if isinstance(value, dict):
        return {k: mask(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [mask(v, key) for v in value]
    if isinstance(value, str) and any(s in key.lower() for s in SECRET):
        return f"{value[:6]}...({len(value)} chars)"
    return value


def post(step, url, *, form=None, body=None, headers=None):
    print(f"\n=== {step}: {url}")
    all_headers = {
        "Origin": "https://myteam.mail.ru",
        "Referer": "https://myteam.mail.ru/",
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Content-Type": "application/json" if body is not None
        else "application/x-www-form-urlencoded",
        **(headers or {}),
    }
    data = json.dumps(body).encode() if body is not None \
        else urllib.parse.urlencode(form).encode()
    request = urllib.request.Request(url, data=data, headers=all_headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    except OSError as error:
        sys.exit(f"Network error: {error}")
    print("HTTP", status)
    try:
        reply = json.loads(raw)
    except ValueError:
        sys.exit("Not JSON:\n" + raw[:1000].decode(errors="replace"))
    print(json.dumps(mask(reply), ensure_ascii=False, indent=2)[:3000])
    return reply


def find(reply, key):
    """First value of `key` anywhere in the reply."""
    if isinstance(reply, dict):
        if reply.get(key):
            return reply[key]
        reply = list(reply.values())
    if isinstance(reply, list):
        for item in reply:
            found = find(item, key)
            if found:
                return found
    return None


def need(reply, key):
    value = find(reply, key)
    if not value:
        sys.exit(f"\nFAIL: no {key} in reply")
    return value


def attr(kind, value):
    return struct.pack("!HH", kind, len(value)) + value + b"\0" * (-len(value) % 4)


def stun(kind, attrs, key=None):
    tid = os.urandom(12)
    if key:
        head = struct.pack("!HHI", kind, len(attrs) + 24, COOKIE) + tid
        attrs += attr(0x0008, hmac.new(key, head + attrs, hashlib.sha1).digest())
    return struct.pack("!HHI", kind, len(attrs), COOKIE) + tid + attrs


def exchange(sock, message):
    for _ in range(3):
        sock.send(message)
        try:
            reply = sock.recv(2048)
        except socket.timeout:
            continue
        if reply[8:20] == message[8:20]:
            kind, attrs, pos = struct.unpack("!H", reply[:2])[0], {}, 20
            while pos + 4 <= len(reply):
                a, n = struct.unpack("!HH", reply[pos:pos + 4])
                attrs[a] = reply[pos + 4:pos + 4 + n]
                pos += 4 + n + (-n % 4)
            return kind, attrs
    raise OSError("no answer")


def error_text(attrs):
    e = attrs.get(0x0009, b"\0\0\0\0")
    return f"{e[2] * 100 + e[3]} {e[4:].decode(errors='replace')}"


def allocate(host, port, username, password):
    """UDP TURN Allocate, then release it. Returns the relayed address."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect((host, port))
        udp = attr(0x0019, b"\x11\0\0\0")
        _, a = exchange(sock, stun(0x0003, udp))
        if 0x0014 not in a or 0x0015 not in a:
            raise OSError("no realm/nonce: " + error_text(a))
        auth = attr(0x0006, username.encode()) + attr(0x0014, a[0x0014]) + attr(0x0015, a[0x0015])
        key = hashlib.md5(f"{username}:{a[0x0014].decode()}:{password}".encode()).digest()
        kind, a = exchange(sock, stun(0x0003, udp + auth, key))
        if kind != 0x0103:
            raise OSError("Allocate refused: " + error_text(a))
        raw = a[0x0016]
        relay_port = struct.unpack("!H", raw[2:4])[0] ^ (COOKIE >> 16)
        relay_ip = bytes(x ^ y for x, y in zip(raw[4:8], struct.pack("!I", COOKIE)))
        exchange(sock, stun(0x0004, attr(0x000D, struct.pack("!I", 0)) + auth, key))
        return f"{socket.inet_ntoa(relay_ip)}:{relay_port}"


def main():
    device_id = str(uuid.uuid4())

    r = post("1 guest", TEAMS + "/api/v149/rapi/auth/guest",
             body={"reqId": f"78200-{int(time.time())}",
                   "params": {"name": "Test Guest", "scopes": ["calls/probe"]}})
    token, sn = need(r, "token"), need(r, "sn")

    r = post("2 startSession", TEAMS + "/api/v149/wim/aim/startSession", form={
        "ts": str(int(time.time())),
        "a": token,
        "userSn": sn,
        "k": "ic1zmlWFTdkiTnkL",  # lowercase L, as in the binary
        "view": "online",
        "clientName": "webVKTeams",
        "language": "en-US",
        "deviceId": device_id,
        "sessionTimeout": "2592000",
        "assertCaps": "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000",
        "events": "myInfo,presence,webrtcMsg",
    })
    aimsid = need(r, "aimsid")

    r = post("3 getAuthToken", TEAMS + "/api/v149/rapi/okcalls/getAuthToken",
             body={"reqId": f"10711-{int(time.time())}", "aimsid": aimsid},
             headers={"X-Teams-Aimsid": aimsid})
    auth_token = need(r, "token")

    r = post("4 anonymLogin", OKCDN, form={
        "method": "auth.anonymLogin",
        "application_key": APP_KEY,
        "format": "JSON",
        "session_data": json.dumps({
            "version": 3, "device_id": device_id, "client_version": "1.1",
            "client_type": "SDK_JS", "auth_token": auth_token}),
    })
    session_key = need(r, "session_key")

    r = post("5 startConversation", OKCDN, form={
        "method": "vchat.startConversation",
        "application_key": APP_KEY,
        "format": "JSON",
        "session_key": session_key,
        "anonymToken": auth_token,
        "conversationId": str(uuid.uuid4()),
        "isVideo": "false",
        "protocolVersion": "6",
        "createJoinLink": "true",
    })
    turn = need(r, "turn_server")
    urls, username, password = need(turn, "urls"), need(turn, "username"), need(turn, "credential")

    print("\n=== TURN")
    print("urls:", urls)
    head = username.split(":")[0]
    if head.isdigit():
        print(f"creds expire in {(int(head) - time.time()) / 3600:.1f} h")
    ok = False
    for url in urls:
        address = url.split(":", 1)[1].split("?")[0]
        host, _, port = address.rpartition(":")
        try:
            print(f"OK   {address}: relay {allocate(host, int(port), username, password)}")
            ok = True
        except (OSError, KeyError, ValueError) as error:
            print(f"FAIL {address}: {error}")
    print("\nRESULT:", "TURN creds work" if ok else "creds received, UDP Allocate failed")


if __name__ == "__main__":
    main()
