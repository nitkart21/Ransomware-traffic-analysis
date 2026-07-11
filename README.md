# Ransomware Infection Chain — Network Traffic Analysis

Analysis of a malspam-delivered ransomware infection chain, captured in a PCAP
and investigated using Wireshark/tshark. This project reconstructs the full
kill chain — delivery, execution, C2 check-in, and payload behavior — the way
a SOC analyst would during an incident investigation.

## Scenario

An internal Windows host received a phishing email with a malicious Office
attachment. Once opened, a macro downloaded a payload from an external
server, which later reached out to a command-and-control (C2) host before
ransomware activity was observed on the endpoint. This project traces that
chain purely from network traffic.

## Sample Source

PCAP sourced from [malware-traffic-analysis.net](https://malware-traffic-analysis.net),
a public repository of real (sanitized) malicious traffic used for training.
Ransomware-family exercises used as reference: Locky, Cerber, and Spora
malspam/EK delivery traffic (2016–2017 exercise archive).

> **Note:** PCAP files from malware-traffic-analysis.net are zip-password
> protected (`infected`) and should only be opened/analyzed in an isolated
> VM with networking disabled — never on your host machine.

## Repo Structure

```
├── README.md
├── docs/
│   └── METHODOLOGY.md          # step-by-step analysis process
├── analysis/
│   └── incident-report.md      # full write-up (fill in from your PCAP)
├── filters/
│   └── wireshark-tshark-cheatsheet.md
├── iocs/
│   └── indicators.csv          # extracted IOCs
└── screenshots/                # Wireshark evidence (Follow Stream, Endpoints, etc.)
```

## Skills Demonstrated

- Static PCAP analysis with Wireshark and `tshark`
- Identifying malspam/phishing delivery patterns in HTTP traffic
- Detecting C2 beaconing and DNS-based indicators
- IOC extraction and structured incident reporting
- Safe malware-traffic handling practices (isolated analysis environment)

## Tools

- Wireshark / tshark
- VirusTotal (hash/domain lookups)
- CyberChef (deobfuscation)
- A disposable/offline analysis VM (e.g. REMnux or an isolated Windows VM)

## How to Reproduce

1. Download a ransomware-family exercise PCAP from malware-traffic-analysis.net
   (linked in `docs/METHODOLOGY.md`).
2. Open it in an isolated VM — do not analyze on a networked host.
3. Follow the steps in `docs/METHODOLOGY.md`.
4. Fill in `analysis/incident-report.md` and `iocs/indicators.csv` with your
   actual findings.
