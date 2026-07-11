# Methodology

A repeatable process for analyzing a ransomware infection-chain PCAP.

## 1. Safe Setup

- Use an isolated VM (network adapter disabled, or host-only network).
- Never execute extracted files — only inspect them (hash, strings, static
  analysis).
- Keep a copy of the original PCAP untouched; work from a copy.

## 2. Get the Sample

Example exercises to pull from malware-traffic-analysis.net (ransomware
delivery chains, all documented publicly):

- `2016-12-16-Locky-malspam-traffic-example.pcap`
- `2016-12-26-pseudoDarkleech-Rig-V-sends-Cerber-ransomware.pcap`
- `2017-03-10-EITest-HoeflerText-Chrome-popup-sends-Spora-ransomware.pcap`

Zips are password-protected with `infected`.

## 3. Initial Triage (Statistics)

- `Statistics → Capture File Properties` — duration, packet count, size.
- `Statistics → Protocol Hierarchy` — spot unusual protocol mixes.
- `Statistics → Conversations` / `Endpoints` — find the busiest external IPs.
- `Statistics → Endpoints → Map` (with GeoIP) — flag unexpected geographies.

## 4. Identify the Delivery Vector

- Filter: `http.request.method == "GET" or http.request.method == "POST"`
- Look for a document/spreadsheet download (`.doc`, `.xls`, `.hta`, `.js`)
  followed shortly by a second download (the actual payload) — classic
  macro-downloader pattern.
- `File → Export Objects → HTTP` to list all objects size/type without
  saving them yet.

## 5. Confirm the Payload

- Export the suspicious binary object (in the isolated VM only).
- Hash it: `sha256sum <file>`
- Check the hash against VirusTotal (do this from the VM, not the export
  step — never auto-submit; check hash reputation manually).

## 6. Find C2 / Post-Infection Traffic

- Filter recurring beacon-like connections: repeated `POST` requests to the
  same host at regular intervals.
- `tcp.flags.syn==1 && tcp.flags.ack==0` — new outbound connection attempts.
- Check `User-Agent` strings for anomalies (missing, generic, or
  malware-family-specific strings).
- DNS: `dns.flags.response == 0` — look for DGA-style or newly-registered
  domains.

## 7. Look for Ransomware-Specific Signals

- Sudden burst of small, similar-sized outbound requests (some ransomware
  phones home before/after encryption).
- Look for a "ransom note" URL/domain pattern if traffic continues after
  encryption starts (decryption instructions hosted externally, common in
  Locky/Cerber/NemucodAES-style infections).

## 8. Build the IOC List

Populate `iocs/indicators.csv` with: IPs, domains, URLs, file hashes,
User-Agent strings.

## 9. Write the Report

Use `analysis/incident-report.md` as the template — write it the way you'd
hand it to an IR team: what happened, evidence, IOCs, recommended
containment steps.
