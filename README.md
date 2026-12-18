# CodeAlpha Cybersecurity Internship Tasks

Hands-on tasks I completed during my cybersecurity internship with [CodeAlpha](https://www.codealpha.tech/). The repo covers three areas: network traffic analysis, intrusion detection, and security awareness.

| Task | Topic | File |
|------|-------|------|
| 1 | Basic network sniffer (Python + Scapy) | [`network_sniffer.py`](network_sniffer.py) |
| 2 | Phishing awareness campaign | [`Phishing Awareness Campaign..pdf`](Phishing%20Awareness%20Campaign..pdf) |
| 3 | Network intrusion detection with Suricata | [`suricata_ids.sh`](suricata_ids.sh) |

---

## Task 1: Network Sniffer

A Python tool built with [Scapy](https://scapy.net/) that captures live IP traffic and prints what it sees on the wire.

**What it does**
- Captures IP packets in real time without storing them in memory
- Parses and prints the Ethernet frame (source and destination MAC addresses)
- Prints IP details: source and destination address, protocol number, and packet length
- Identifies TCP and UDP segments and prints their source and destination ports
- Handles errors per packet and exits cleanly on `Ctrl+C`

**Requirements**
- Python 3
- Scapy: `pip install scapy`
- Root/administrator privileges (needed for raw packet capture)

**Run it**
```bash
sudo python3 network_sniffer.py
```

**Example output**
```
[+] Ethernet Frame: aa:bb:cc:dd:ee:ff -> 11:22:33:44:55:66
[+] IP Packet: 192.168.1.10 -> 142.250.180.14
    Protocol: 6, Length: 60
    TCP Segment: Src Port: 52344, Dst Port: 443
```

**What I learned**
- How packets are layered (Ethernet, IP, TCP/UDP) and how to read each header
- How to filter and process live traffic with Scapy callbacks

---

## Task 2: Phishing Awareness Campaign

A phishing awareness document created to help non-technical users recognise and avoid phishing attacks.

See [`Phishing Awareness Campaign..pdf`](Phishing%20Awareness%20Campaign..pdf).

---

## Task 3: Network Intrusion Detection with Suricata

A Bash script that runs [Suricata](https://suricata.io/) in offline mode against a packet capture (PCAP) file and prints the alerts it raises.

**What it does**
- Checks that a valid PCAP file was supplied
- Creates (or clears) the log directory at `/tmp/suricata/`
- Runs Suricata against the PCAP using the config at `/etc/suricata/suricata.yaml`
- Pulls alert events out of `eve.json` with `jq` and prints them in one line each: timestamp, signature ID, signature name, category, and source/destination IP and port
- Optionally opens the results in [EveBox](https://github.com/jasonish/evebox) (uncomment the last line)

**Requirements**
- Suricata installed and configured (tested on Kali Linux)
- `jq`
- EveBox (optional)

**Run it**
```bash
chmod +x suricata_ids.sh
./suricata_ids.sh path/to/capture.pcap
```

**What I learned**
- How signature-based intrusion detection works
- How to read Suricata's `eve.json` output and triage alerts by signature and category

---

## Tools Used

Python, Scapy, Suricata, Bash, jq, Wireshark, Kali Linux

## Disclaimer

These tools are for learning and for use on networks and traffic you own or have permission to analyse. Do not capture or inspect traffic without authorisation.

## Author

**Ikechukwu Peter**: [GitHub](https://github.com/Iykepeters) | [LinkedIn](https://linkedin.com/in/ikechukwu-peter)
