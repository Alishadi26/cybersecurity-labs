# Lab 03: Why HTTP Is Unsafe (Cleartext Capture)

| | |
|---|---|
| **Goal** | Show that anyone on the network path can read HTTP traffic, including passwords |
| **Tools** | Wireshark, browser, [`tools/pcap_analyzer.py`](../../tools/pcap_analyzer.py) |
| **Skills** | HTTP structure, Follow TCP Stream, credential exposure, HTTPS as the fix |

## Procedure
1. Start a capture and visit a plain-HTTP test site (e.g. `http://neverssl.com`, or the login form at `http://testphp.vulnweb.com/login.php`, a site that exists for security testing).
2. Submit **fake** credentials such as `test / test`.
3. Filter on `http.request.method == "POST"`, then right-click → **Follow → TCP Stream**. The body shows `uname=test&pass=test` in plain text.
4. Save as `http.pcapng` and confirm automatically:
   ```bash
   python -m tools.pcap_analyzer http.pcapng
   # 🚨 CLEARTEXT CREDENTIALS: 1
   #    • HTML form POST to testphp.vulnweb.com: test:t**t
   ```
5. Repeat with an **HTTPS** site. Wireshark only shows the TLS handshake and `Application Data`, and the analyzer finds nothing.

## Try it without a network
```bash
python -m tools.pcap_analyzer samples/demo.pcap
```

## What to look for
- [ ] The request line, the `Host` header and the form body in cleartext
- [ ] `Authorization: Basic …` is only base64 (encoding, **not** encryption)
- [ ] With HTTPS: the SNI (server name) is still visible, but the content is not

## My results
> 📸 Add screenshots to [`screenshots/`](screenshots/) and note what you observed here.

## Defenses
HTTPS everywhere (TLS 1.2+), **HSTS**, the `Secure` flag on cookies, and never sending Basic auth over plain HTTP.
