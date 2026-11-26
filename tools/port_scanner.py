#!/usr/bin/env python3
"""Multithreaded TCP connect port scanner with banner grabbing.

Only scan hosts you own or have written permission to test.

    python -m tools.port_scanner 127.0.0.1 -p 1-1024
    python -m tools.port_scanner 192.168.1.10 -p 22,80,443 --banner
"""
from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    135: "msrpc", 139: "netbios", 143: "imap", 443: "https", 445: "smb", 993: "imaps",
    995: "pop3s", 1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 27017: "mongodb",
}


@dataclass
class PortResult:
    port: int
    open: bool
    service: str = ""
    banner: str = ""


def parse_ports(spec: str) -> list[int]:
    """'22,80,8000-8005' -> [22, 80, 8000, ..., 8005]  (validated, sorted, unique)."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"invalid port(s): {bad[:5]}")
    return sorted(ports)


def grab_banner(sock: socket.socket, timeout: float) -> str:
    sock.settimeout(timeout)
    try:
        data = sock.recv(256)
        if not data:  # many HTTP servers wait for a request first
            raise socket.timeout
    except (socket.timeout, OSError):
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = sock.recv(256)
        except OSError:
            return ""
    return data.decode(errors="replace").splitlines()[0].strip() if data else ""


def scan_port(host: str, port: int, timeout: float = 0.5, banner: bool = False) -> PortResult:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        if s.connect_ex((host, port)) != 0:
            return PortResult(port, False)
        service = COMMON_SERVICES.get(port, "unknown")
        return PortResult(port, True, service, grab_banner(s, timeout) if banner else "")


def scan(host: str, ports: list[int], timeout: float = 0.5, workers: int = 200, banner: bool = False) -> list[PortResult]:
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda p: scan_port(host, p, timeout, banner), ports)
    return [r for r in results if r.open]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="TCP connect port scanner (authorized use only)")
    ap.add_argument("host", help="hostname or IP")
    ap.add_argument("-p", "--ports", default="1-1024", help="e.g. 22,80,443 or 1-1024 (default)")
    ap.add_argument("-t", "--timeout", type=float, default=0.5)
    ap.add_argument("-w", "--workers", type=int, default=200)
    ap.add_argument("--banner", action="store_true", help="try to read service banners")
    args = ap.parse_args(argv)

    try:
        ip = socket.gethostbyname(args.host)
        ports = parse_ports(args.ports)
    except (socket.gaierror, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    if not ipaddress.ip_address(ip).is_private and not ipaddress.ip_address(ip).is_loopback:
        print("⚠  Public address: make sure you are authorized to scan it.", file=sys.stderr)

    start = time.perf_counter()
    print(f"Scanning {args.host} ({ip}), {len(ports)} ports…\n")
    open_ports = scan(ip, ports, args.timeout, args.workers, args.banner)
    print(f"{'PORT':<8}{'SERVICE':<14}BANNER")
    for r in open_ports:
        print(f"{r.port:<8}{r.service:<14}{r.banner}")
    print(f"\n{len(open_ports)} open port(s) in {time.perf_counter() - start:.2f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
