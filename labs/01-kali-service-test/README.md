# Lab 01: Running and Scanning a Local Service on Kali Linux

| | |
|---|---|
| **Goal** | Start a network service, find it from the attacker's point of view, then shut it down again |
| **Environment** | Kali Linux VM (UTM on an Apple Silicon Mac), host-only network |
| **Tools** | `python3 -m http.server`, `ss`, `nmap`, [`tools/port_scanner.py`](../../tools/port_scanner.py) |
| **Skills** | Service enumeration, attack surface, verifying exposure |

## Background
Every listening port is attack surface. Before you can harden a machine you need to know **what is listening, on which interface, and what it reveals about itself** (its banner).

## Procedure

**1. Start a service**
```bash
mkdir -p ~/lab01 && cd ~/lab01 && echo "lab 01" > index.html
python3 -m http.server 8000 --bind 0.0.0.0
```

**2. Check from the inside what is listening**
```bash
sudo ss -tulpn | grep 8000
# tcp LISTEN 0 5 0.0.0.0:8000 0.0.0.0:* users:(("python3",pid=...))
```
`0.0.0.0` means every network interface, so other machines can reach it. `127.0.0.1` would mean only the machine itself can.

**3. Scan from the outside, the way an attacker would**
```bash
nmap -sV -p 1-10000 <kali-ip>
python -m tools.port_scanner <kali-ip> -p 1-10000 --banner
```
Both should report `8000/tcp open`, and the banner reveals `SimpleHTTP/x.x Python/3.x`, which gives away the software and its version.

**4. Reduce the exposure**
```bash
python3 -m http.server 8000 --bind 127.0.0.1   # loopback only
```
Re-scan from another machine: the port is now **closed** to it.

## What to look for
- [ ] The difference between the `0.0.0.0` and `127.0.0.1` bindings in `ss`
- [ ] The version information leaked by the banner
- [ ] Open vs. closed vs. filtered (with the firewall on: `sudo ufw enable`)

## My results
> 📸 Add screenshots to [`screenshots/`](screenshots/) and note what you observed here.

## Defenses
- Bind services to `127.0.0.1` unless they must be reachable from outside
- Use a host firewall that denies by default (`ufw default deny incoming`)
- Hide or minimize version banners
