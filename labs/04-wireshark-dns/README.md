# Lab 04: DNS Analysis

| | |
|---|---|
| **Goal** | Follow a domain name as it is turned into an IP address, and see what DNS reveals |
| **Tools** | Wireshark, `dig`, `nslookup`, [`tools/pcap_analyzer.py`](../../tools/pcap_analyzer.py) |
| **Skills** | DNS message format, record types, resolvers, DNS privacy |

## Procedure
1. Start a capture with the filter `dns`.
2. Run:
   ```bash
   dig www.aast.edu A
   dig www.aast.edu AAAA
   dig aast.edu MX
   nslookup -type=NS aast.edu
   ```
3. For each query/response pair, note the **transaction ID**, **query type**, **answer records** and **TTL**.
4. Save as `dns.pcapng`:
   ```bash
   python -m tools.pcap_analyzer dns.pcapng     # lists every domain that was looked up
   ```

## What to look for
- [ ] Queries go over **UDP port 53**, and the response carries the same transaction ID
- [ ] The `QR` flag (0 = query, 1 = response) and the `RD` / `RA` (recursion) flags
- [ ] CNAME chains before the final A record
- [ ] **Privacy:** every site you visit is visible here even when the site itself uses HTTPS

## My results
> 📸 Add screenshots to [`screenshots/`](screenshots/) and note what you observed here.

## Defenses
DNS over HTTPS / TLS, DNSSEC for integrity, and watching for DNS tunneling (very long or random-looking subdomains).
