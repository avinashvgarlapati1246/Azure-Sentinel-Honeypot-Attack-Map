# Azure Sentinel Honeypot & Global Attack Map

A cloud-based honeypot lab built on Microsoft Azure. An intentionally exposed Windows VM collects real-world attack traffic from the internet; failed logon events are ingested into Microsoft Sentinel, enriched with geolocation data, and visualized as a live global attack map.

Over the collection window, the honeypot recorded **47,000+ failed logon attempts (Event ID 4625)** from external sources spanning multiple continents.

> **Note:** This is a security research lab. The VM is deliberately insecure and isolated from any production resource. Do not reproduce this on a network you care about, and always tear the environment down when finished.

> **Credit:** This lab follows the Microsoft Sentinel honeypot walkthrough by Josh Madakor (LogN Pacific). The GeoIP dataset and attack-map workbook template originate from that project; the analysis, findings, and writeup here are my own.

---

## What this project demonstrates

- Deploying and exposing a cloud VM and cloud Virtual Network as a honeypot using Azure Network Security Groups
- Centralized log collection with a Log Analytics Workspace and Microsoft Sentinel (Azure's cloud SIEM)
- Writing KQL to parse, filter, and analyze security telemetry
- Enriching raw log data with an external geolocation dataset via a Sentinel watchlist
- Building a Sentinel workbook to visualize attack origin and volume

---

## Architecture

```
Internet (attackers/scanners)
        |
        v
[ Windows Virtual Network ] <-- <-- RDP (3389) + SMB (445) exposed via NSG
[ Windows VM ]  <-- Firewalls disabled
        |
        |  Windows Security Event log (Event ID 4625 = failed logon)
        v
[ Azure Monitor Agent / Data Collection Rule ]
        |
        v
[ Log Analytics Workspace ]  <-- SecurityEvent table
        |
        |  KQL query joins events against...
        v
[ Sentinel Watchlist: GeoIP range dataset ]  --> latitude / longitude / country
        |
        v
[ Sentinel Workbook ]  --> global attack map
```

---

## Repository contents

| File | Description |
|------|-------------|
| `queries/attack-map.kql` | KQL query that joins failed-logon events against the GeoIP watchlist and outputs coordinates for the map |
| `queries/analysis.kql` | Supporting queries — top source IPs, persistent vs. opportunistic traffic, attempted accounts |
| `watchlist/geoip-summarized.csv` | GeoIP range dataset (~54,000 CIDR-to-location rows) imported as a Sentinel watchlist |
| `screenshots/attack-map.png` | The finished Sentinel workbook attack map |
| `docs/BUILD.md` | Full step-by-step build guide to reproduce the lab |

> The attack-map visualization is built from the **`map.json` workbook template from Josh Madakor's LogN Pacific lab** ([source](https://github.com/joshmadakor1/lognpacific-public)), pasted into the Sentinel workbook's advanced editor. That template and the `geoip-summarized.csv` dataset are his; the deployment, data collection, KQL analysis, and findings in this repo are my own.

---

## Key findings

- **47,000+** failed logon attempts captured from external sources.
- Traffic split into two distinct patterns: a small number of **persistent brute-force hosts** responsible for the bulk of attempts, and a long tail of **opportunistic scanners** hitting the box once or twice.
- The single largest source (~41,400 attempts, ~80% of all traffic) geolocated to the Netherlands — a reminder that source *geography* usually reflects where cheap hosting and compromised machines live, not where an individual attacker sits.
- The most-targeted accounts were common defaults (`administrator`, `guest`, `admin`), consistent with automated dictionary attacks rather than targeted intrusion.

---

## The attack map

<img width="1212" height="872" alt="image" src="https://github.com/user-attachments/assets/317e1c06-9b8b-4f98-beab-f49d4346b746" />

Each point marks the geolocated source of failed logon attempts; size and color scale with attack volume. The dominant red cluster over the Netherlands is a single high-volume source responsible for the large majority of all traffic.

### Top source locations

| Rank | Location | Failed logon attempts |
|------|----------|----------------------:|
| 1 | Maam, Netherlands | 41,400 |
| 2 | Indonesia | 5,610 |
| 3 | Hyderabad, India | 2,230 |
| 4 | Santa Fe, United States | 1,910 |
| 5 | Hong Kong | 654 |
| 6 | Sydney, Australia | 397 |
| 7 | Auckland, New Zealand | 270 |
| 8 | Makati City, Philippines | 194 |
| 9 | Wellington, New Zealand | 50 |
| — | Other | 34 |

The distribution illustrates the two-pattern split cleanly: one persistent host in a European datacenter (the Netherlands cluster) drives most of the volume through sustained brute-forcing, while the remaining locations form a long tail of lower-volume opportunistic scanning spread across the globe. The concentration in a hosting-heavy region reinforces that source geography reflects where cheap or compromised infrastructure lives, not where an individual attacker sits.

---

## The core query

The attack map is driven by a KQL query that matches each attacker IP against the GeoIP watchlist to resolve coordinates.

```kusto
let GeoIPDB_FULL = _GetWatchlist("geoip");
let WindowsEvents = SecurityEvent
    | where EventID == 4625
    | order by TimeGenerated desc
    | evaluate ipv4_lookup(GeoIPDB_FULL, IpAddress, network);
WindowsEvents
```

`ipv4_lookup` matches each attacker IP against the CIDR ranges in the `geoip` watchlist and appends the location columns (latitude, longitude, city, country). This is a **range** lookup, not an exact match — geolocation is assigned to blocks of addresses (e.g. `45.156.128.0/22`), so the operator finds which range each IP falls inside.

The watchlist holds roughly 54,000 IP-range rows. Any IP with no matching range returns null coordinates, so the workbook's map is configured to handle unmatched rows rather than plotting them at (0, 0).

---

## Reproducing this lab

See [`build.md`](build.md) for the full step-by-step guide, including cost and safety notes.

---

## Cleanup

When collection is complete, tear the environment down to stop billing and close the exposure. Deleting the resource group removes everything at once:

```
Azure Portal -> Resource groups -> [your RG] -> Delete resource group
```

If the resource group can't be deleted (a lock or a managed subscription can block this), delete the individual resources instead — the VM, its disk, the public IP, the NIC, the NSG, and the Log Analytics workspace — or at minimum **stop (deallocate) the VM** to halt compute charges and take the honeypot offline.

Leaving an exposed Windows box running invites real compromise and unexpected cost. Tear it down.
