"""Builds synthetic Ethernet/IPv4/TCP/UDP frames and writes .pcap / .pcapng files (for tests & demos)."""
import socket
import struct

ETH = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + b"\x08\x00"


def ipv4(src, dst, proto, payload):
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + payload


def tcp(src, sport, dst, dport, flags, seq=0, ack=0, payload=b""):
    hdr = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 65535, 0, 0)
    return ETH + ipv4(src, dst, 6, hdr + payload)


def udp(src, sport, dst, dport, payload):
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return ETH + ipv4(src, dst, 17, hdr + payload)


def dns_query(name, qid=0x1234):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


def handshake(client, cport, server, sport):
    return [tcp(client, cport, server, sport, 0x02, seq=100),
            tcp(server, sport, client, cport, 0x12, seq=500, ack=101),
            tcp(client, cport, server, sport, 0x10, seq=101, ack=501)]


def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack("<IIII", 1_700_000_000 + i, 0, len(fr), len(fr)) + fr)


def write_pcapng(path, frames):
    def block(btype, body):
        body += b"\x00" * (-len(body) % 4)
        n = 12 + len(body)
        return struct.pack("<II", btype, n) + body + struct.pack("<I", n)
    with open(path, "wb") as f:
        f.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        f.write(block(0x00000001, struct.pack("<HHI", 1, 0, 65535)))
        for fr in frames:
            f.write(block(0x00000006, struct.pack("<IIIII", 0, 0, 0, len(fr), len(fr)) + fr))


def demo_frames():
    """A small 'office network' capture with a few security problems in it."""
    c, web, ftp, dns = "192.168.1.23", "93.184.216.34", "192.168.1.5", "8.8.8.8"
    f = [udp(c, 53001, dns, 53, dns_query("example.com")),
         udp(c, 53002, dns, 53, dns_query("intranet.cedarcart.local"))]
    f += handshake(c, 51000, web, 80)
    f.append(tcp(c, 51000, web, 80, 0x18, 101, 501,
                 b"GET /admin HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWRtaW46aHVudGVyMg==\r\n\r\n"))
    f += handshake(c, 51001, web, 80)
    f.append(tcp(c, 51001, web, 80, 0x18, 101, 501,
                 b"POST /login HTTP/1.1\r\nHost: shop.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
                 b"username=ali&password=Summer2026!"))
    f += handshake(c, 51002, ftp, 21)
    f.append(tcp(c, 51002, ftp, 21, 0x18, 101, 501, b"USER backup\r\n"))
    f.append(tcp(c, 51002, ftp, 21, 0x18, 114, 501, b"PASS s3cretFTP\r\n"))
    f += handshake(c, 51003, web, 443)
    f.append(tcp(c, 51004, "10.0.0.9", 22, 0x02, seq=1))              # SYN with no reply (filtered port)
    return f
