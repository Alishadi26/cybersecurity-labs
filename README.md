<div align="center">

# 🛡️ Cybersecurity Labs

**Python security tools built from scratch, plus hands-on network analysis labs with Kali Linux and Wireshark.**

[![tests](https://github.com/Alishadi26/cybersecurity-labs/actions/workflows/tests.yml/badge.svg)](https://github.com/Alishadi26/cybersecurity-labs/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-3fb950)
![Kali](https://img.shields.io/badge/Kali_Linux-557C94?logo=kalilinux&logoColor=white)
![Wireshark](https://img.shields.io/badge/Wireshark-1679A7?logo=wireshark&logoColor=white)

</div>

> ⚠️ **Ethics:** everything here is for learning and for **authorized** testing only. Only scan or capture traffic on machines and networks you own or have written permission to test.

---

## 📌 About

Cybersecurity is my main area of interest as a Computer Science student at **AASTMT**. This repo has two parts:

1. **Tools**: four security utilities written in **pure Python with no third-party packages**. That includes a `.pcap` / `.pcapng` parser written from the file-format spec, so every byte the tools read is handled by code you can read.
2. **Labs**: step-by-step network-analysis exercises run on my own **Kali Linux VM (UTM on macOS)** with **Wireshark**.

All the tools are covered by **15 automated tests**, which GitHub Actions runs on Python 3.10 and 3.12 on every push.

---

## 📚 Table of Contents
- [Tools](#-tools)
  - [PCAP Analyzer](#1-pcap-analyzer)
  - [Port Scanner](#2-port-scanner)
  - [File Integrity Monitor](#3-file-integrity-monitor)
  - [Password Auditor](#4-password-auditor)
- [Labs](#-labs)
- [Quick start](#-quick-start)
- [How it's tested](#-how-its-tested)
- [Project structure](#-project-structure)
- [Roadmap](#-roadmap)

---

## 🧰 Tools

| Tool | What it does | Key techniques |
|---|---|---|
| [`pcap_analyzer.py`](tools/pcap_analyzer.py) | Finds handshakes, HTTP, DNS and **cleartext credentials** in captures | Binary parsing with `struct`, protocol decoding, TCP state tracking |
| [`port_scanner.py`](tools/port_scanner.py) | Multithreaded TCP port scan with banner grabbing | Sockets, `ThreadPoolExecutor`, service fingerprinting |
| [`file_integrity_monitor.py`](tools/file_integrity_monitor.py) | Detects added / removed / modified files | Streaming SHA-256, set differences, exit codes for alerting |
| [`password_auditor.py`](tools/password_auditor.py) | Scores password strength offline | Entropy, leetspeak normalization, pattern detection |

### 1. PCAP Analyzer

Reads Wireshark captures (**`.pcap` and `.pcapng`**, Ethernet, macOS loopback, Linux SLL, raw IP) and reports what an attacker on the same network could see.

```bash
python -m tools.pcap_analyzer samples/demo.pcap
```
```
────────────────────────────────────────────────────────────
  PCAP ANALYSIS: 19 IPv4 packets
────────────────────────────────────────────────────────────

Protocols:   TCP 17, UDP 2
Top talkers: 192.168.1.23 (15), 93.184.216.34 (3), 192.168.1.5 (1)
Top ports:   80 (6), 21 (4), 53 (2), 443 (2), 51000 (1)

🤝 TCP handshakes completed: 4
   • 192.168.1.23:51000 → 93.184.216.34:80
   • 192.168.1.23:51001 → 93.184.216.34:80
   • 192.168.1.23:51002 → 192.168.1.5:21
   • 192.168.1.23:51003 → 93.184.216.34:443

🌐 HTTP requests (unencrypted): 2
   • GET http://example.com/admin
   • POST http://shop.example.com/login

🔎 DNS queries: 2
   • example.com
   • intranet.cedarcart.local

🚨 CLEARTEXT CREDENTIALS: 4
   • HTTP Basic auth to example.com: admin:h*****2
   • HTML form POST to shop.example.com: ali:S*********!
   • FTP USER to 192.168.1.5: backup
   • FTP PASS to 192.168.1.5: s*******P

⚠  Credentials crossed the network unencrypted. Use HTTPS / SFTP instead.
```

**How it works**
- Parses the binary capture format with `struct`: the global header, then per-packet records (pcap) or blocks (pcapng)
- Decodes Ethernet (including VLAN tags), then the IPv4 header (variable IHL), then the TCP/UDP headers
- Tracks each flow through `SYN → SYN/ACK → ACK` and only counts **complete** handshakes, so a SYN that gets a RST doesn't count
- Decodes `Authorization: Basic` headers, parses `application/x-www-form-urlencoded` bodies, and reads FTP `USER`/`PASS` commands
- **Masks passwords in its output** (`h*****2`), so the report itself doesn't leak them

### 2. Port Scanner

```bash
python -m tools.port_scanner 127.0.0.1 -p 1-1024 --banner
```
```
# example output
Scanning 127.0.0.1 (127.0.0.1), 1024 ports…

PORT    SERVICE       BANNER
22      ssh           SSH-2.0-OpenSSH_9.6
80      http          HTTP/1.0 200 OK

2 open port(s) in 0.41s
```
- TCP connect scan using 200 threads by default, with configurable timeouts
- Port specs like `22,80,8000-8100`, validated against the 1–65535 range
- Banner grabbing: reads what the service sends first, or sends a `HEAD` request for HTTP servers
- Warns when the target is a public address

### 3. File Integrity Monitor

```bash
python -m tools.file_integrity_monitor baseline /var/www -o baseline.json
# … later …
python -m tools.file_integrity_monitor check /var/www -b baseline.json
```
```
[+] ADDED    uploads/shell.php
[~] MODIFIED index.php
⚠  Integrity changes detected
```
- Hashes files in **64 KB chunks**, so memory use stays flat even for multi-GB files
- Exit code `1` when anything changed, so it can run from **cron** and raise alerts
- The same idea behind host intrusion detection tools like Tripwire and AIDE

### 4. Password Auditor

```bash
python -m tools.password_auditor      # input is hidden, nothing leaves your machine
```
```
Score:   5/100  (very weak)
Entropy: ~52.4 bits

This password:
  • is (a variation of) a very common password
  • is only 8 characters (use 12+)
```
- Undoes leetspeak (`P@ssw0rd` → `password`) before checking a list of common passwords
- Detects keyboard rows (`qwerty`, `asdf`), alphabet runs, repeated characters and years
- Reads the password with `getpass`, so it never appears on screen or in shell history

---

## 🧪 Labs

| # | Lab | What you learn |
|---|---|---|
| 01 | [Kali local service test](labs/01-kali-service-test/) | Attack surface, `ss` vs `nmap`, binding to `0.0.0.0` vs `127.0.0.1` |
| 02 | [TCP three-way handshake](labs/02-wireshark-tcp-handshake/) | SYN / SYN-ACK / ACK, sequence numbers, open vs closed vs filtered ports |
| 03 | [Cleartext HTTP capture](labs/03-wireshark-http/) | Why HTTP leaks passwords, and how HTTPS fixes it |
| 04 | [DNS analysis](labs/04-wireshark-dns/) | DNS message format, record types, privacy |
| 05 | [Cloud security plan: CedarCart](labs/05-cloud-security-plan-cedarcart/) | STRIDE threat model, IAM, network segmentation, encryption |

Each lab follows the same layout: **Goal → Background → Procedure → What to look for → My results → Defenses**.

---

## 🚀 Quick start

**Requirements:** Python 3.10+ only. No `pip install` needed.

```bash
git clone https://github.com/Alishadi26/cybersecurity-labs.git
cd cybersecurity-labs

python -m tools.pcap_analyzer samples/demo.pcap     # try the analyzer on the sample capture
python -m tools.port_scanner 127.0.0.1 -p 1-1024    # scan your own machine
python -m unittest discover -s tests -v             # run the test suite
```

---

## ✅ How it's tested

| Tool | Test approach |
|---|---|
| PCAP analyzer | [`tests/packet_builder.py`](tests/packet_builder.py) **builds real Ethernet/IPv4/TCP/UDP frames byte by byte**, writes them as both `.pcap` and `.pcapng`, and checks that every planted credential, handshake and DNS query is found and that passwords are masked |
| Port scanner | Starts a real local TCP server that sends an SSH banner, then checks the scanner finds it, reads the banner, and reports a closed port as closed |
| Integrity monitor | Creates files, takes a baseline, modifies / deletes / adds files, and checks the report and the exit codes; SHA-256 is checked against the official test vector for `"abc"` |
| Password auditor | Common passwords and leetspeak variants must score under 20, a long passphrase must score "strong", and each weakness check is tested on its own |

```
Ran 15 tests in 0.01s
OK
```

---

## 🗂 Project structure

```
cybersecurity-labs/
├── tools/
│   ├── pcap_analyzer.py          pcap/pcapng parser + traffic analysis
│   ├── port_scanner.py           threaded TCP scanner
│   ├── file_integrity_monitor.py SHA-256 change detection
│   └── password_auditor.py       offline strength scoring
├── labs/                         5 step-by-step labs (each has screenshots/)
├── tests/
│   ├── packet_builder.py         crafts synthetic packets for testing
│   └── test_tools.py             15 unit tests
├── samples/
│   ├── demo.pcap                 synthetic capture (no real traffic)
│   └── make_demo_capture.py
└── .github/workflows/tests.yml   CI on Python 3.10 & 3.12
```

> Real captures (`*.pcap`, `*.pcapng`) are **git-ignored** by default, because they can contain private data. Only the synthetic demo is committed.

---

## 🛣 Roadmap
- [ ] PCAP analyzer: IPv6 support, TLS SNI extraction, ARP-spoofing detection
- [ ] Port scanner: UDP scanning and JSON output
- [ ] SSH brute-force detector for `auth.log`
- [ ] Simple web vulnerability checker (security headers, cookie flags)

---

<div align="center">

Made by **[Ali Shadi](https://github.com/Alishadi26)**, Computer Science @ AASTMT, Cairo · interested in **cybersecurity**, AI and software engineering

</div>

---

## 👤 Author

- **Ali Shadi**, CS student at AASTMT, Cairo
- LinkedIn: https://www.linkedin.com/in/alishadi26
- GitHub: https://github.com/Alishadi26
