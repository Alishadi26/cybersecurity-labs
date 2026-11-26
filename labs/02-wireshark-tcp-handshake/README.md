# Lab 02: Capturing the TCP Three-Way Handshake

| | |
|---|---|
| **Goal** | See exactly how TCP opens and closes a connection, packet by packet |
| **Tools** | Wireshark, `curl`, [`tools/pcap_analyzer.py`](../../tools/pcap_analyzer.py) |
| **Skills** | TCP flags, sequence and acknowledgment numbers, display filters |

## Background
```
Client                         Server
  │ ── SYN        seq=x ──────────▶ │   "I want to talk, my numbers start at x"
  │ ◀── SYN/ACK   seq=y, ack=x+1 ── │   "OK, mine start at y, I got yours"
  │ ── ACK        ack=y+1 ────────▶ │   connection ESTABLISHED
```
A port scanner that gets a **SYN/ACK** knows the port is open. An **RST** means it's closed, and no reply at all means a firewall is probably dropping the packets (filtered).

## Procedure
1. Start a Wireshark capture on your active interface.
2. Generate traffic: `curl http://neverssl.com`
3. Apply these display filters:

| Filter | Shows |
|---|---|
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Connection attempts (SYN) |
| `tcp.flags.syn == 1 && tcp.flags.ack == 1` | Server accepted (SYN/ACK) |
| `tcp.flags.reset == 1` | Refused / closed ports |
| `tcp.stream eq 0` | One whole conversation |

4. Turn off *relative sequence numbers* (Preferences → Protocols → TCP) and check that `ack = seq + 1`.
5. Save the capture as `handshake.pcapng` and run:
   ```bash
   python -m tools.pcap_analyzer handshake.pcapng
   ```

## What to look for
- [ ] The three packets of the handshake and their flags
- [ ] The **ACK numbers** confirming the other side's sequence numbers
- [ ] The **FIN / ACK** teardown at the end
- [ ] What happens with a closed port: `curl http://localhost:9`, which gets RST

## My results
> 📸 Add screenshots to [`screenshots/`](screenshots/) and note what you observed here.
