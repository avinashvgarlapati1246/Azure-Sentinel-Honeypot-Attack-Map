# Build Guide — Azure Sentinel Honeypot & Attack Map

A complete walkthrough to reproduce this lab from an empty Azure subscription. Written so each step explains *why*, not just *what* — the reasoning is what matters in an interview.

**Time:** ~1–2 hours to build, then hours-to-days of passive collection.
**Cost:** Runs within an Azure free trial, but Log Analytics ingestion and the VM can burn credits. Set a daily cap (Step 6) and tear everything down when done (Step 10).

---

## Safety first

This lab intentionally exposes a Windows machine to the internet. Before starting:

- Use a **standalone VM** — never domain-joined, never peered to anything you value.
- Use **throwaway credentials** you have not used anywhere else.
- Assume the box **will eventually be compromised for real**, not just probed. That is acceptable only because it is isolated and disposable.
- Delete it when finished.

---

## Step 1 — Create a resource group

1. Azure Portal → **Resource groups** → **Create**.
2. Name it something like `honeypot-lab-rg`. Pick a region you are allowed to deploy in.
3. Grouping everything here means **one-click teardown** later.

*Why:* a resource group is a container. Deleting it deletes every resource inside, which is the clean way to guarantee nothing keeps billing you.

---

## Step 1.5 — Create a virtual network

1. Azure Portal → **Virtual networks** → **Create**, in your resource group and the same region.
2. Accept the default address space (e.g. `10.0.0.0/16`) and default subnet (e.g. `10.0.0.0/24`) — the specific ranges don't matter for a single-VM lab.
3. Create it **before** the VM so you can place the VM directly into this network in the next step.

*Why:* every Azure VM has to live inside a virtual network (VNet) — it's the private network boundary the VM's NIC attaches to. Deploying the VNet yourself first (rather than letting the VM wizard auto-generate one) means the honeypot sits in a network you defined and control, fully isolated with no peering to anything else. That isolation is the whole reason it's safe to expose the box: even after it's compromised, there's nothing else in the VNet for an attacker to pivot to.

---

## Step 2 — Deploy the Windows VM

1. **Virtual machines** → **Create** → **Azure virtual machine**.
2. Put it in your resource group. Image: **Windows 10** or **Windows Server**. Size: the smallest cheap option (e.g. B1s/B2s).
3. Set a username and a strong password — these are throwaway.
4. On the **Networking** tab, place the VM in the **virtual network you created in Step 1.5** (not a new auto-generated one), and allow **RDP (3389)** inbound for now so you can connect.
5. Review + create.

*Why:* this VM is the honeypot. It does no real work; its only job is to sit exposed and get attacked.

---

## Step 3 — Open the firewall to attract traffic

Two layers must both allow traffic: the Azure **NSG** (cloud firewall) and the **Windows Firewall** (guest OS).

**NSG:** VM → **Networking** → **Network settings** → add an inbound rule:
- Source `Any`, Source ports `*`, Destination `Any`, Protocol `Any`, Action `Allow`, low priority number, name `Allow-All-Inbound`.

**Windows Firewall (inside the VM, via RDP):**
- Run `wf.msc` → **Properties** → set the firewall state to **Off** for the Domain, Private, and Public profiles.
- (Optional, to attract more traffic) allow File and Printer Sharing to expose SMB (445), and disable **NLA** under System Properties → Remote so attempts reach the logon stage and generate Event 4625.

*Why:* an open NSG port with the guest firewall still blocking gets you nothing. Both layers have to allow it. NLA off = more logged attempts.

**Verify reachability:** from an external port-scan site (not your own machine), confirm 3389 and 445 show **Open**. This is the single most important check — if the ports read closed from outside, no data will ever arrive.

---

## Step 4 — Create a Log Analytics Workspace

1. **Log Analytics workspaces** → **Create**, in your resource group.
2. This is the database that stores all collected logs.

*Why:* Sentinel is built on top of a Log Analytics Workspace. The workspace holds the data; Sentinel is the SIEM layer that analyzes it.

---

## Step 5 — Enable Microsoft Sentinel and connect the VM

1. **Microsoft Sentinel** → **Create** → select your workspace.
2. Add the **Windows Security Events** data connector (via Azure Monitor Agent).
3. Create a **Data Collection Rule (DCR)** that targets your VM and collects Security events (choose "All Security Events" or the "Common" set).

*Why:* the DCR is what actually forwards Windows Event Viewer logs into the workspace. If events appear in Event Viewer on the VM but not in Sentinel, the DCR is the first thing to check.

---

## Step 6 — Set a daily cap (do this now)

1. Log Analytics Workspace → **Usage and estimated costs** → **Daily cap**.
2. Set a modest cap (e.g. 1 GB/day).

*Why:* an exposed honeypot on SMB and RDP can generate a large event volume. On a free trial this eats credits fast. Cap it before traffic ramps, not after.

---

## Step 6.5 — Generate baseline events (sanity check)

Before waiting on real attackers, prove the logging works: from the login screen, fail a few logins with a fake username like `employee`. Then open **Event Viewer → Security logs** on the VM and confirm you see them as **Event ID 4625** (failed logon). This is the exact event type the whole pipeline is built around.

*Why:* it confirms the VM is auditing logons correctly before you depend on it. If your own failed logins don't show up locally, nothing downstream will work.

---

## Step 7 — Confirm data is flowing

In Sentinel or the Log Analytics query editor:

```kusto
SecurityEvent
| where EventID == 4625
| summarize count() by IpAddress
| order by count_ desc
```

- Filter out your own IP and blank/local addresses (`-`, `127.0.0.1`, `::1`) to see only external traffic.
- Early on this may be sparse. Give it hours-to-days; cloud IPs take time to be discovered and indexed by scanners.

*Why:* this proves the whole pipeline works end to end before you invest time in the map.

---

## Step 8 — Build the GeoIP watchlist

The GeoIP dataset (`geoip-summarized.csv`, ~54,000 rows) maps blocks of IP addresses to coordinates. Source used in this lab:
`https://raw.githubusercontent.com/joshmadakor1/lognpacific-public/refs/heads/main/misc/geoip-summarized.csv`

In Sentinel → **Watchlist** → **New**, import with these exact settings:

- **Name / Alias:** `geoip`
- **Source type:** Local File
- **Number of lines before row:** `0`
- **Search Key:** `network`

Let it fully import — you should end up with roughly **54,000 rows**.

*Why:* raw logs contain IPs, not locations. The watchlist is the lookup table that turns an IP into a point on a map. Matching is by **range** (CIDR block), because geolocation is assigned to blocks of addresses, not individual IPs. The Search Key must be `network` because that is the column `ipv4_lookup` matches against.

*In production* this location data would come from a live, auto-updating feed rather than a static CSV.

---

## Step 9 — Build the attack map workbook

1. Sentinel → **Workbooks** → **New** → add a query visualization, set type to **Map**.
2. Use a query that joins events to the watchlist and returns coordinates:

```kusto
let GeoIPDB_FULL = _GetWatchlist("geoip");
let WindowsEvents = SecurityEvent
    | where EventID == 4625
    | order by TimeGenerated desc
    | evaluate ipv4_lookup(GeoIPDB_FULL, IpAddress, network);
WindowsEvents
```

3. For the map itself, the lab provides a prebuilt workbook: create a new Workbook, delete the prepopulated elements, add a **Query** element, open the **Advanced Editor**, and paste the `map.json` template. The map is configured to size and color points by attack volume per location.
4. Save the workbook.

*Why the range lookup:* `ipv4_lookup` finds which CIDR block each attacker IP falls inside and appends that block's coordinates. Unmatched IPs return null — the workbook's map settings handle those rather than plotting them at (0, 0), which is the classic false-cluster failure mode.

---

## Step 10 — Document, then tear down

1. Screenshot the finished map and note your headline numbers: total attempts, top source IP/country, and the split between persistent and opportunistic traffic.
2. Record the **final** event count — once the VM is deleted, this number is locked.
3. **Resource groups** → your RG → **Delete resource group**.

*Why:* you have the data and the evidence. Leaving the box running only risks real compromise and more cost.

---

## Talking points for interviews

Be ready to explain:

- **Why the top source is usually a datacenter, not a country of origin.** Source geography reflects hosting and compromised hosts, not where a human sits.
- **The difference between the two traffic patterns** you observed — a few persistent brute-forcers vs. many one-off scanners — and how you separated them in KQL.
- **The range-join concept** — why geolocation matches on CIDR blocks rather than exact IPs, and why unmatched IPs must be filtered so they don't plot at (0, 0).
- **The two-firewall model** — NSG plus guest firewall — and why both had to be opened.
- **What you'd do differently in production** — never expose RDP/SMB to the internet; use a VPN, bastion host, or Just-In-Time access instead. Knowing the *secure* design is as important as building the insecure one.
