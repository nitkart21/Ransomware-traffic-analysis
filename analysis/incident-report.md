# Incident Report: Cerber Ransomware Infection via Rig-V Exploit Kit

**Analyst:** [Your Name]
**Date:** 2026-07-12
**Tool(s):** Wireshark v4.7, tshark
**Case File:** 2016-12-15-EITest-Rig-V-sends-Cerber-ransomware.pcap
**Source:** malware-traffic-analysis.net (2016-12-16 ISC diary post)

---

## 1. Summary

The internal host **10.12.15.103** browsed a website that had been compromised
with an injected malicious script (the "EITest" campaign). The script
silently redirected the browser — disguised as a fake search-engine query —
to the **Rig-V exploit kit**, which delivered a Flash exploit. The exploit
triggered a drive-by download of a Windows executable identified as
**Cerber ransomware** from `hit.thincoachmd.com`. Following the download,
the host began an aggressive UDP beaconing pattern on port 6892 to
sequential /24-style IP ranges — a signature Cerber post-infection
check-in behavior.

The entire chain, from the initial page load to the start of post-infection
beaconing, took place in under 13 minutes.

## 2. Capture Overview

| Field | Value |
|---|---|
| File name | 2016-12-15-EITest-Rig-V-sends-Cerber-ransomware.pcap |
| File size | 593 kB |
| SHA256 | 94459fd33533afc168b47bb9757a33281b4b2f6d48e67f0880c5f270359ac02c |
| Capture duration | 00:12:50 |
| Total packets | 1,642 |
| First packet | 2016-12-16 02:59:35 |
| Last packet | 2016-12-16 03:12:25 |
| Average packet size | 346 bytes |

**Protocol breakdown:** UDP 70.2% (1,151 pkts) · TCP 29.8% (489 pkts) ·
HTTP 1.3% (21 pkts) · DNS 0.1% (2 pkts)

The overwhelming UDP majority (unclassified "Data") combined with a small
sliver of HTTP was itself the first indicator that this capture contains a
short web-based infection followed by a large volume of post-infection
beacon traffic.

## 3. Delivery Vector

- **Method:** Compromised website (drive-by, "EITest" script injection) →
  exploit kit redirect → Flash exploit
- **Victim host:** 10.12.15.103
- **Step 1 — Compromised site:** `GET /` to 23.229.177.130 (packet 4),
  followed by a large multi-segment HTML response — the page carrying the
  injected malicious script.
- **Step 2 — Disguised redirect:** `GET /?ie=UTF-8&sourceid=yandex&q=...`
  to 195.133.49.182 (packet 44) — crafted to resemble a Yandex search
  request to blend in with legitimate traffic; this is the Rig-V exploit
  kit gate/landing page.
- **Step 3 — Exploit delivery:** `200 OK (application/x-shockwave-flash)`
  from 195.133.49.182 (packet 85) — the Flash exploit used to trigger
  the drive-by download. The victim's browser almost certainly had an
  outdated Flash Player plugin.

## 4. Payload Retrieval

| Field | Value |
|---|---|
| Delivery host | hit.thincoachmd.com |
| Request | GET /?ie=UTF-8&sourceid=edge&... (disguised as a search redirect) |
| Content-Type | application/x-msdownload |
| Content-Length | 245,715 bytes |
| Server | nginx/1.6.2 |
| Payload encoding | RC4-encrypted/obfuscated in transit (standard for Rig-V) |

The payload could not be cleanly exported via Wireshark's HTTP object list
because portions of the TCP stream were missing from the capture
(`[19439 bytes missing in capture file]`), so the binary itself was not
extracted or executed. Identification is based on the HTTP headers
(content type, exact byte length) and delivery infrastructure, which match
public reporting for this specific 2016-12-15 EITest/Rig-V sample —
consistent with a **Cerber ransomware** payload saved locally as a
`radXXXX.tmp.exe`-style temp file, per documented behavior of this
campaign.

## 5. Command-and-Control / Post-Infection Activity

- **Protocol/port:** UDP port 6892
- **Pattern:** Sequential IP sweep — packets sent to 1.11.32.0, 1.11.32.1,
  1.11.32.2 ... incrementing by one, roughly every 50ms
- **Volume:** 1,151 packets (70.1% of the entire capture)
- **Payload size:** 25 bytes per packet, encoded/non-plaintext
- **Assessment:** This matches documented Cerber ransomware behavior —
  post-encryption "check-in" beacons swept across broad IP ranges rather
  than to a single hardcoded C2 IP, making the traffic harder to block via
  simple IP blacklisting.

## 6. Affected Host

| Field | Value |
|---|---|
| Internal IP | 10.12.15.103 |
| MAC address | Not confirmed (source MAC seen: HewlettPacka_1c:47:ae) |
| Hostname | Not recoverable — no NBNS/DHCP traffic present in this capture |
| Username | Not recoverable — no NBNS/DHCP traffic present in this capture |

**Limitation:** This capture begins after the host already had network
connectivity, so no DHCP lease or NetBIOS name traffic was recorded.
Hostname/username attribution would require endpoint logs, which are
outside the scope of this PCAP.

## 7. Indicators of Compromise

See `iocs/indicators.csv` for the full structured list. Summary:

- 23.229.177.130 — compromised website serving the injected script
- 195.133.49.182 — Rig-V exploit kit gate/landing page
- hit.thincoachmd.com — Cerber ransomware payload delivery host
- 1.11.32.0/24 (and likely additional adjacent ranges) — Cerber UDP
  post-infection beacon destinations, port 6892

## 8. MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | T1189 Drive-by Compromise | Victim loaded a compromised website serving an injected redirect script |
| Initial Access / Execution | T1203 Exploitation for Client Execution | Flash exploit delivered by Rig-V exploit kit |
| Command and Control | T1071 Application Layer Protocol / T1571 Non-Standard Port | Beaconing over UDP port 6892 |
| Impact | T1486 Data Encrypted for Impact | Payload identified as Cerber ransomware |

## 9. Recommended Response

1. Isolate host 10.12.15.103 from the network immediately.
2. Block hit.thincoachmd.com and 195.133.49.182 at the firewall/proxy.
3. Block/monitor outbound UDP port 6892 as a detection rule for Cerber-style
   beaconing.
4. Check other hosts on the network for the same beacon pattern (IP sweep
   on UDP/6892) to rule out lateral spread.
5. Preserve the pcap and, if possible, obtain the endpoint's disk image and
   event logs for full attribution (hostname/user) and to confirm whether
   files were actually encrypted.
6. Patch/remove outdated Flash Player across the environment — this was the
   exploited component.

## 10. Lessons Learned / Detection Opportunities

- A SIEM/IDS rule flagging **outbound UDP traffic to sequential, adjacent
  destination IPs on the same port** would have caught the post-infection
  beacon almost immediately — this pattern is highly anomalous compared to
  normal traffic and is a strong, low-noise detection signature for
  Cerber-style ransomware.
- A web proxy rule blocking requests with search-engine-style query
  parameters (`sourceid=`, `aqs=`) directed at non-search-engine domains
  would have interrupted the Rig-V redirect stage before the exploit ever
  loaded.
- Ensuring Flash Player (or removing it entirely, as most orgs eventually
  did) would have prevented the exploit from executing regardless of the
  delivery method.
