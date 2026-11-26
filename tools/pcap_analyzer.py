#!/usr/bin/env python3
"""Packet capture analyzer, written from scratch with only the Python standard library.

Reads .pcap and .pcapng files (Wireshark's default format) and reports:
  • protocol breakdown and top talkers
  • TCP three-way handshakes (SYN → SYN/ACK → ACK)
  • HTTP requests (method, host, path)
  • DNS queries
  • credentials sent in cleartext (HTTP Basic auth, HTML form posts, FTP USER/PASS)

    python -m tools.pcap_analyzer capture.pcapng
"""
from __future__ import annotations

import argparse
import base64
import re
import socket
import struct
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs

LINKTYPE_NULL, LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL = 0, 1, 101, 113
TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10


# --------------------------------------------------------------------------- reading files
def read_frames(path: Path) -> tuple[int, list[bytes]]:
    """Return (linktype, [raw frames]) for a .pcap or .pcapng file."""
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError("file too small to be a capture")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        return _read_pcapng(data)
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError("not a pcap/pcapng file")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    frames, off = [], 24
    while off + 16 <= len(data):
        incl_len = struct.unpack(endian + "I", data[off + 8:off + 12])[0]
        off += 16
        frames.append(data[off:off + incl_len])
        off += incl_len
    return linktype, frames


def _read_pcapng(data: bytes) -> tuple[int, list[bytes]]:
    endian = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    linktypes: list[int] = []
    frames: list[bytes] = []
    off = 0
    while off + 12 <= len(data):
        btype, blen = struct.unpack(endian + "II", data[off:off + 8])
        if blen < 12:
            break
        body = data[off + 8:off + blen - 4]
        if btype == 0x00000001:                                   # Interface Description Block
            linktypes.append(struct.unpack(endian + "H", body[:2])[0])
        elif btype == 0x00000006:                                 # Enhanced Packet Block
            cap_len = struct.unpack(endian + "I", body[12:16])[0]
            frames.append(body[20:20 + cap_len])
        elif btype == 0x00000003:                                 # Simple Packet Block
            frames.append(body[4:])
        off += blen
    return (linktypes[0] if linktypes else LINKTYPE_ETHERNET), frames


# --------------------------------------------------------------------------- decoding
@dataclass
class Packet:
    src: str
    dst: str
    proto: str                 # TCP / UDP / ICMP / other
    sport: int = 0
    dport: int = 0
    flags: int = 0
    seq: int = 0
    ack: int = 0
    payload: bytes = b""


def decode(frame: bytes, linktype: int) -> Packet | None:
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        ethertype, off = struct.unpack("!H", frame[12:14])[0], 14
        if ethertype == 0x8100 and len(frame) >= 18:            # 802.1Q VLAN tag
            ethertype, off = struct.unpack("!H", frame[16:18])[0], 18
        if ethertype != 0x0800:
            return None
        ip = frame[off:]
    elif linktype == LINKTYPE_NULL:                              # macOS loopback (lo0)
        ip = frame[4:]
    elif linktype == LINKTYPE_LINUX_SLL:
        ip = frame[16:]
    elif linktype == LINKTYPE_RAW:
        ip = frame
    else:
        return None

    if len(ip) < 20 or ip[0] >> 4 != 4:                          # IPv4 only
        return None
    ihl = (ip[0] & 0x0F) * 4
    total_len = struct.unpack("!H", ip[2:4])[0] or len(ip)
    proto_num = ip[9]
    src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    seg = ip[ihl:total_len]

    if proto_num == 6 and len(seg) >= 20:
        sport, dport, seq, ack, off_flags = struct.unpack("!HHIIH", seg[:14])
        hdr_len = (off_flags >> 12) * 4
        return Packet(src, dst, "TCP", sport, dport, off_flags & 0x3F, seq, ack, seg[hdr_len:])
    if proto_num == 17 and len(seg) >= 8:
        sport, dport = struct.unpack("!HH", seg[:4])
        return Packet(src, dst, "UDP", sport, dport, payload=seg[8:])
    if proto_num == 1:
        return Packet(src, dst, "ICMP")
    return Packet(src, dst, f"IP-proto-{proto_num}")


def parse_dns_qname(payload: bytes) -> str | None:
    """Return the first question name of a DNS query, or None."""
    if len(payload) < 12:
        return None
    flags, qdcount = struct.unpack("!HH", payload[2:6])
    if flags & 0x8000 or qdcount == 0:                          # responses / empty
        return None
    labels, i = [], 12
    while i < len(payload):
        n = payload[i]
        if n == 0:
            return ".".join(labels) if labels else None
        if n & 0xC0 or i + 1 + n > len(payload):
            return None
        labels.append(payload[i + 1:i + 1 + n].decode(errors="replace"))
        i += 1 + n
    return None


# --------------------------------------------------------------------------- analysis
@dataclass
class Report:
    packets: int = 0
    protocols: Counter = field(default_factory=Counter)
    talkers: Counter = field(default_factory=Counter)
    dst_ports: Counter = field(default_factory=Counter)
    handshakes: list[str] = field(default_factory=list)
    http_requests: list[str] = field(default_factory=list)
    dns_queries: list[str] = field(default_factory=list)
    credentials: list[str] = field(default_factory=list)


HTTP_REQ = re.compile(rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) HTTP/1\.[01]\r\n", re.M)
PASS_FIELDS = ("password", "pass", "pwd", "passwd")
USER_FIELDS = ("username", "user", "login", "email", "uname")


def analyze(path: Path) -> Report:
    linktype, frames = read_frames(path)
    r = Report()
    pending: dict[tuple, str] = {}                              # flow -> handshake state

    for frame in frames:
        p = decode(frame, linktype)
        if p is None:
            continue
        r.packets += 1
        r.protocols[p.proto] += 1
        r.talkers[p.src] += 1
        if p.proto in ("TCP", "UDP"):
            r.dst_ports[p.dport] += 1

        if p.proto == "TCP":
            fwd = (p.src, p.sport, p.dst, p.dport)
            rev = (p.dst, p.dport, p.src, p.sport)
            syn, ack = p.flags & TCP_SYN, p.flags & TCP_ACK
            if syn and not ack:
                pending[fwd] = "SYN"
            elif syn and ack and pending.get(rev) == "SYN":
                pending[rev] = "SYN-ACK"
            elif ack and not syn and pending.get(fwd) == "SYN-ACK":
                r.handshakes.append(f"{p.src}:{p.sport} → {p.dst}:{p.dport}")
                del pending[fwd]
            if p.payload:
                _inspect_tcp_payload(p, r)

        elif p.proto == "UDP" and 53 in (p.sport, p.dport):
            name = parse_dns_qname(p.payload)
            if name:
                r.dns_queries.append(name)
    return r


def _inspect_tcp_payload(p: Packet, r: Report) -> None:
    data = p.payload
    m = HTTP_REQ.search(data)
    if m:
        host = re.search(rb"\r\nHost: ([^\r\n]+)", data)
        host_s = host.group(1).decode(errors="replace") if host else p.dst
        r.http_requests.append(f"{m.group(1).decode()} http://{host_s}{m.group(2).decode(errors='replace')}")

        auth = re.search(rb"\r\nAuthorization: Basic ([A-Za-z0-9+/=]+)", data)
        if auth:
            try:
                creds = base64.b64decode(auth.group(1)).decode(errors="replace")
                r.credentials.append(f"HTTP Basic auth to {host_s}: {_mask(creds)}")
            except ValueError:
                pass

        if m.group(1) == b"POST" and b"\r\n\r\n" in data:
            body = data.split(b"\r\n\r\n", 1)[1].decode(errors="replace")
            fields = {k.lower(): v[0] for k, v in parse_qs(body).items()}
            pw = next((fields[k] for k in PASS_FIELDS if k in fields), None)
            if pw is not None:
                user = next((fields[k] for k in USER_FIELDS if k in fields), "?")
                r.credentials.append(f"HTML form POST to {host_s}: {_mask(user + ':' + pw)}")

    if 21 in (p.sport, p.dport):
        for line in data.decode(errors="replace").splitlines():
            if line.upper().startswith(("USER ", "PASS ")):
                kind, value = line.split(" ", 1)
                r.credentials.append(f"FTP {kind.upper()} to {p.dst}: {value if kind.upper() == 'USER' else _mask(':' + value)[1:]}")


def _mask(user_colon_pw: str) -> str:
    """Show the username, mask the password: 'ali:secret123' → 'ali:s*******3'."""
    user, _, pw = user_colon_pw.partition(":")
    if len(pw) <= 2:
        return f"{user}:{'*' * len(pw)}"
    return f"{user}:{pw[0]}{'*' * (len(pw) - 2)}{pw[-1]}"


# --------------------------------------------------------------------------- output
def print_report(r: Report, top: int = 5) -> None:
    line = "─" * 60
    print(f"\n{line}\n  PCAP ANALYSIS: {r.packets} IPv4 packets\n{line}")
    print("\nProtocols:   " + ", ".join(f"{k} {v}" for k, v in r.protocols.most_common()))
    print("Top talkers: " + ", ".join(f"{ip} ({n})" for ip, n in r.talkers.most_common(top)))
    print("Top ports:   " + ", ".join(f"{port} ({n})" for port, n in r.dst_ports.most_common(top)))

    sections = (
        ("🤝 TCP handshakes completed", r.handshakes),
        ("🌐 HTTP requests (unencrypted)", r.http_requests),
        ("🔎 DNS queries", sorted(set(r.dns_queries))),
        ("🚨 CLEARTEXT CREDENTIALS", r.credentials),
    )
    for title, items in sections:
        print(f"\n{title}: {len(items)}")
        for item in items[:20]:
            print(f"   • {item}")
        if len(items) > 20:
            print(f"   … and {len(items) - 20} more")
    if r.credentials:
        print("\n⚠  Credentials crossed the network unencrypted. Use HTTPS / SFTP instead.")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Analyze a .pcap / .pcapng capture")
    ap.add_argument("capture", type=Path)
    ap.add_argument("--top", type=int, default=5)
    args = ap.parse_args(argv)
    try:
        print_report(analyze(args.capture), args.top)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
