🌐 Languages: [English](#-findns) | [فارسی](#-findns-1)

# 🔍 findns

**A fast, multi-protocol DNS resolver scanner for finding resolvers compatible with DNS tunneling.**

Supports both **UDP** and **DoH (DNS-over-HTTPS)** resolvers with end-to-end tunnel verification through [DNSTT](https://www.bamsoftware.com/software/dnstt/), [VayDNS](https://github.com/net2share/vaydns) and [Slipstream](https://github.com/Mygod/slipstream-rust).

> 🌐 Built for **restricted networks** where finding a working resolver is the difference between connectivity and isolation.

<p align="center">
  <a href="https://packetspan.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SamNet-dev/SamNet-dev/main/assets/packetspan-dark.png">
      <img src="https://raw.githubusercontent.com/SamNet-dev/SamNet-dev/main/assets/packetspan-light.png" width="640" alt="PacketSpan: learn networking with free CCNA labs in your browser">
    </picture>
  </a>
  <br>
  <sub>From the maker of findns: <a href="https://packetspan.com">packetspan.com</a> &nbsp;·&nbsp; <a href="https://packetspan.com/fa">نسخه فارسی</a></sub>
</p>

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🔄 **UDP + DoH Scanning** | Test both plain DNS (port 53) and DNS-over-HTTPS (port 443) |
| 🔗 **Full Scan Pipeline** | Ping → NXDOMAIN → Tunnel → E2E in one command (EDNS is optional) |
| 🛡️ **Hijack Detection** | Detect DNS resolvers that inject fake answers (NXDOMAIN check) |
| 📏 **EDNS Testing** | Find resolvers that accept large EDNS buffer sizes (needed for fast tunnels) |
| 🚇 **E2E Tunnel Verification** | Actually launches DNSTT/VayDNS/Slipstream clients to verify real connectivity |
| 📥 **Resolver List Fetcher** | Auto-download thousands of resolvers from public sources |
| 🌍 **Regional Resolver Lists** | Built-in support for regional intranet resolver lists (7,800+ IPs) |
| ⚡ **High Concurrency** | 50 parallel workers by default — scans thousands of resolvers in minutes |
| 📋 **JSON Pipeline** | Output from one scan feeds into the next for multi-stage filtering |
| 🌐 **CIDR Input** | Accept IP ranges like `185.51.200.0/24` — auto-expanded to individual hosts |
| 🖥️ **Interactive TUI** | Full terminal UI with guided setup — no flags to remember |
| 🔌 **Fully Offline** | Zero-config: auto-loads bundled resolvers, no `-i` or `-o` needed |

---

## 🏗️ How It Works

```
          Restricted Network                   |     Open Internet
                                               |
  📱 Client ──[UDP:53]──→ Resolver ──[UDP:53]──→ 🖥️ DNSTT Server
  📱 Client ──[HTTPS:443]──→ DoH Resolver ────→ 🖥️ DNSTT Server
                                               |
           ↑ scanner tests this part ↑
```

### 🤔 Why DoH Matters

| Transport | Port | Visibility | Restricted Networks |
|-----------|------|------------|---------------------|
| 🔴 UDP DNS | 53 | Fully visible to DPI | Monitored, often blocked |
| 🔴 DoT | 853 | TLS on known port | Often blocked |
| 🟢 **DoH** | **443** | **Looks like HTTPS** | **Hard to detect** |
| 🔴 DoQ | 443/UDP | QUIC-based | Often disabled |

The DNSTT server **always** listens on port 53 — that never changes. But the **client** can talk to the middleman resolver using different transports. DoH wraps DNS queries inside regular HTTPS, making it nearly invisible to firewalls.

---

## 📦 Install

### From Source

```bash
git clone https://github.com/SamNet-dev/findns.git
cd findns
go build -o findns ./cmd
```

### Go Install

```bash
go install github.com/SamNet-dev/findns/cmd@latest
mv "$(go env GOPATH)/bin/cmd" "$(go env GOPATH)/bin/findns"   # Go names the program "cmd"
```

### Download Binary

Pre-built binaries for Linux (x64, ARM64, ARMv7), macOS, and Windows are available on the [Releases](https://github.com/SamNet-dev/findns/releases) page.

```bash
# Example: Linux x64
curl -LO https://github.com/SamNet-dev/findns/releases/latest/download/findns-linux-amd64
chmod +x findns-linux-amd64
./findns-linux-amd64 --help
```

### Requirements

- **Go 1.24+** for building from source
- **dnstt-client** — only for DNSTT e2e tests (`--pubkey`). Download it from the [findns releases](https://github.com/SamNet-dev/findns/releases/latest). That build has the `-mtu` flag, which `--query-size` needs. The original from `go install www.bamsoftware.com/git/dnstt.git/dnstt-client@latest` also works, but without `--query-size`
- **vaydns-client** — only for VayDNS e2e tests (`--pubkey` with `--vaydns`). Download it from the [VayDNS releases](https://github.com/net2share/vaydns/releases)
- **slipstream-client** — only for Slipstream e2e tests (`--cert`). The Linux x64 build is in the [findns releases](https://github.com/SamNet-dev/findns/releases/latest), the others are in the [slipstream-rust releases](https://github.com/Mygod/slipstream-rust/releases)
- **ping** — for the ping step. If the system has no `ping` program, `scan` skips that step

> **Finding binaries:** findns searches for these clients in three places: 1) `PATH` 2) current directory 3) next to the findns executable. The simplest approach: place the binary next to findns. The names of the downloads, such as `dnstt-client-linux`, are recognized too.
>
> Without `--pubkey`, the scanner still finds resolvers compatible with DNS tunneling — it tests ping, NXDOMAIN, tunnel delegation and, with `--edns`, EDNS without needing dnstt-client.

---

## 🪟 Windows Guide

Windows is fully supported. Two ways to get started:

### Option 1: Download Binary (Easiest)

1. Go to the [Releases](https://github.com/SamNet-dev/findns/releases) page
2. Download `findns-windows-amd64.exe`
3. Rename it to `findns.exe` (optional, for convenience)
4. Open **cmd** or **PowerShell** in the same folder
5. Run:

```powershell
.\findns.exe --help
```

> No Go installation needed — just download and run.

### Option 2: Build from Source

Requires **Go 1.24+** installed from [go.dev/dl](https://go.dev/dl/).

```powershell
git clone https://github.com/SamNet-dev/findns.git
cd findns
go build -o findns.exe ./cmd
```

### Run

Use `.\findns.exe` instead of `findns` in all commands:

```powershell
# Fetch resolvers
.\findns.exe fetch -o resolvers.txt

# Full scan
.\findns.exe scan -i resolvers.txt -o results.json --domain t.example.com

# With e2e test
.\findns.exe scan -i resolvers.txt -o results.json --domain t.example.com --pubkey <hex-pubkey>
```

> **Tip:** To split a long command over lines, end a line with a backtick `` ` `` in PowerShell or with `^` in cmd.

### Prerequisites

- **dnstt-client.exe** — place next to `findns.exe` or in a folder in your `PATH` (only for e2e DNSTT tests)
- **vaydns-client-windows-amd64.exe**, **slipstream-client.exe** — same as above (only for VayDNS and Slipstream e2e tests)

### Common Issues

| Issue | Fix |
|-------|-----|
| The ping step fails for every resolver | ICMP may be blocked: add `--skip-ping` |
| `dnstt-client` not found | Place `dnstt-client.exe` next to `findns.exe` or add its folder to PATH |
| PowerShell blocks execution | Use `cmd.exe` or run `Set-ExecutionPolicy RemoteSigned -Scope CurrentUser` |
| Long commands break | Use backtick `` ` `` (PowerShell) or `^` (cmd) for line continuation |

---

## 🚀 Quick Start

### 🖥️ Interactive Mode (Easiest)

```bash
findns tui
```

Launches a full terminal UI that guides you through mode selection, resolver input, and scan configuration. No flags needed — just follow the prompts.

### 0️⃣ Zero-Config Offline Scan (Easiest)

No flags needed — findns auto-loads 7,800+ bundled Iranian resolvers and saves to `results.json`:

```bash
# Scan with just a domain — everything else is automatic
findns scan --domain t.example.com

# With e2e verification
findns scan --domain t.example.com --pubkey <hex-pubkey>
```

> No `-i` flag? Uses bundled resolvers. No `-o` flag? Saves to `results.json`. Also auto-generates `results_ips.txt` with a plain IP list.

### 1️⃣ Get Resolver Lists

```bash
# 📥 Download global UDP resolvers
findns fetch -o resolvers.txt

# 🌍 Include 7,800+ known regional resolvers (embedded, offline)
findns fetch -o resolvers.txt --local

# 🔒 Download DoH resolver URLs
findns fetch -o doh-resolvers.txt --doh
```

> If the online download fails (e.g. GitHub is blocked), `fetch` automatically falls back to bundled resolvers — no internet needed.

### 2️⃣ Run Full Scan

```bash
# 🔍 Scan UDP resolvers (all checks)
findns scan -i resolvers.txt -o results.json --domain t.example.com

# 🔍 Scan with e2e DNSTT verification
findns scan -i resolvers.txt -o results.json \
  --domain t.example.com --pubkey <hex-pubkey>

# 🔒 Scan DoH resolvers
findns scan -i doh-resolvers.txt -o results.json \
  --domain t.example.com --doh

# 🚇 The same with a VayDNS server
findns scan -i resolvers.txt -o results.json \
  --domain t.example.com --pubkey <hex-pubkey> --vaydns

# 🔒 DoH scan with e2e verification
findns scan -i doh-resolvers.txt -o results.json \
  --domain t.example.com --pubkey <hex-pubkey> --doh

# 🌐 Scan a specific CIDR range directly (no input file needed)
findns scan --cidr 5.52.0.0/16 --domain t.example.com

# 🌐 Scan multiple CIDR ranges
findns scan --cidr 5.52.0.0/16 --cidr 185.51.200.0/24 --domain t.example.com

# 📏 Custom EDNS buffer size (lower if you hit fragmentation)
findns scan --domain t.example.com --edns --edns-size 900

# ⏸️ Long scan: save after every 1,000 resolvers. After Ctrl+C, run the same
# command again: --resume skips the resolvers that are already done
findns scan --domain t.example.com --batch 1000 --resume
```

> **e2e tests are heavy for your server.** Each one opens a real tunnel. With a small VPS, add `--workers 5` or `--workers 10`.

### 3️⃣ Check Results

Results are saved as JSON with an auto-generated `_ips.txt` companion file. The `passed` array contains resolvers that survived all steps, best first:

```json
{
  "passed": [
    {"ip": "1.1.1.1", "metrics": {"ping_ms": 4.2, "resolve_ms": 15.3, "edns_max": 1232}},
    {"ip": "8.8.8.8", "metrics": {"ping_ms": 12.7, "resolve_ms": 22.1, "edns_max": 1232}}
  ]
}
```

---

## 📖 Commands

### 🖥️ `tui` — Interactive Terminal UI

```bash
findns tui
```

A guided terminal interface for the full scan workflow. No flags or files needed — the TUI walks you through everything:

1. **Mode selection** — Choose UDP or DoH scanning
2. **Input selection** — UDP: the bundled lists (7,854 known resolvers, CIDR range scans), your own CIDR range or your own file. DoH: the built-in DoH servers or your own file
3. **Configuration** — Set domain, workers, timeout, toggle options (Skip Ping, NXDOMAIN, EDNS). E2E testing is optional — toggle it on to see which clients are installed and to set the pubkey, VayDNS or cert
4. **Live progress** — Watch each scan step with progress bars, pass/fail counts, and elapsed time
5. **Results** — Scrollable ranked table with all metrics

**Keyboard:** `↑/↓` navigate, `Tab` next field, `Space` toggle, `Enter` confirm, `Esc` back, `q` cancel/quit, `Ctrl+C` stop and save (press it twice to quit at once). `findns tui` accepts most flags of `findns scan` as start values, see `findns tui --help`.

---

### 🎯 `scan` — All-in-One Pipeline (Recommended)

Automatically chains the right scan steps based on your flags. This is the **recommended** way to use the scanner.

```bash
findns scan --domain t.example.com
```

> `-i` and `-o` are optional. Without `-i`, bundled Iranian resolvers are used. Without `-o`, results save to `results.json`.

**UDP mode pipeline:** `ping → nxdomain → resolve/tunnel → e2e` (add `--edns` for EDNS payload check)
**DoH mode pipeline:** `doh/resolve/tunnel → doh/e2e`

> When `--domain` is set, the basic `resolve` step (A record for google.com) is skipped — tunnel domains have no A record, so findns goes straight to `resolve/tunnel`.

| Flag | Description | Default |
|------|-------------|---------|
| `--domain` | Tunnel domain (enables tunnel/e2e steps) | — |
| `--pubkey` | DNSTT or VayDNS server public key (enables e2e test) | — |
| `--vaydns` | Run the e2e test with `vaydns-client` instead of `dnstt-client` | `false` |
| `--cert` | Slipstream cert path (enables Slipstream e2e). Always give it if your server runs Slipstream: the tunnel check also depends on it | — |
| `--query-size` | Cap on the size of the `dnstt-client` queries in bytes (0 = no cap) | `50` |
| `--doh` | Scan DoH resolvers instead of UDP | `false` |
| `--edns` | Include the EDNS check (drops resolvers without EDNS support) | `false` |
| `--edns-size` | EDNS0 buffer size in bytes | `1232` |
| `--cidr` | Scan a CIDR range directly (e.g. `--cidr 5.52.0.0/16`, 1 million IPs at most) | — |
| `--cidr-file` | Text file with one CIDR range per line | — |
| `--batch` | Scan N resolvers at a time and save after each batch | `0` (off) |
| `--resume` | Continue an earlier scan: skip the IPs that are already in the output file | `false` |
| `--skip-ping` | Skip ICMP ping step | `false` |
| `--skip-nxdomain` | Skip NXDOMAIN hijack check | `false` |
| `--top` | Number of top results to display | `10` |
| `--output-ips` | File for the plain list of passed IPs | `<output>_ips.txt` |

---

### 📥 `fetch` — Download Resolver Lists

Automatically downloads and deduplicates resolver lists from public sources.

```bash
# Global UDP resolvers (from trickest/resolvers)
findns fetch -o resolvers.txt

# Include 7,800+ known regional resolvers (embedded, no download needed)
findns fetch -o resolvers.txt --local

# DoH resolver URLs (built-in list + about 1,200 from the curl wiki)
findns fetch -o doh-resolvers.txt --doh
```

**Built-in DoH endpoints** include:
- 🔵 Google (`dns.google`)
- 🟠 Cloudflare (`cloudflare-dns.com`)
- 🟣 Quad9 (`dns.quad9.net`)
- 🟢 AdGuard, Mullvad, NextDNS, LibreDNS, BlahDNS, and more

---

### 🌍 `local` — Export Bundled Regional Data

Export regional resolver data bundled inside the binary. No internet connection needed.

**Two modes:**

```bash
# Mode 1: Known resolvers (default, recommended)
# Exports 7,800+ pre-verified regional DNS resolvers — high scan success rate
findns local -o resolvers.txt

# Mode 2: Discover NEW resolvers (--discover)
# Exports candidate IPs from 1,919 CIDR ranges (~10.8M IPs)
# Most will NOT be DNS servers — use this to find resolvers not in the known list
findns local -o candidates.txt --discover

# Discovery with batch scanning (non-overlapping, no duplicates)
findns local -o batch1.txt --discover --batch 1000000
findns local -o batch2.txt --discover --batch 1000000 --offset 1000000

# Show embedded CIDR ranges
findns local --list-ranges
```

| Flag | Description | Default |
|------|-------------|---------|
| `--discover` | Switch to discovery mode (CIDR expansion) | `false` |
| `--sample N` | [discover] Random IPs per subnet | `10` |
| `--full` | [discover] Export all ~10.8M IPs | `false` |
| `--batch N` | [discover] Export exactly N IPs (use with `--offset`) | `0` |
| `--offset N` | [discover] Skip N IPs before starting batch | `0` |
| `--list-ranges` | Print embedded CIDR ranges and exit | `false` |

---

### 🏓 `ping` — ICMP Reachability

```bash
findns ping -i resolvers.txt -o result.json
findns ping -i resolvers.txt -o result.json -c 5 -t 2
```

📊 **Metric:** `ping_ms` (average RTT)

---

### 🔎 `resolve` — DNS Resolution Test

```bash
findns resolve -i resolvers.txt -o result.json --domain google.com
```

📊 **Metric:** `resolve_ms` (average resolve time)

---

### 🔎 `resolve tunnel` — Tunnel Query Check

Asks each resolver for the TXT record of a random name below your tunnel domain, as the tunnel clients do. It passes if the answer comes from your server. That needs a correct NS delegation and a running tunnel server.

```bash
findns resolve tunnel -i resolvers.txt -o result.json --domain t.example.com
```

For a Slipstream server add `--slipstream`: it answers a different kind of query.

📊 **Metric:** `resolve_ms` (average query time)

---

### 🛡️ `nxdomain` — DNS Hijack Detection

Tests whether resolvers return proper NXDOMAIN for non-existent domains. Hijacking resolvers return fake NOERROR answers — these are **not safe** for tunneling.

```bash
findns nxdomain -i resolvers.txt -o result.json
```

📊 **Metrics:** `nxdomain_ok` (count of correct responses), `hijack` (count of forged answers; any forged answer fails the resolver)

---

### 📏 `edns` — EDNS Buffer Size Test

Tests which EDNS buffer sizes a resolver accepts, up to `--edns-size` (default 1232). It shows whether the resolver supports EDNS at all, which fast tunnels need. The answers are small, so it does not prove that large replies get through your network: only an e2e test does. For a Slipstream server add `--slipstream`.

```bash
findns edns -i resolvers.txt -o result.json --domain t.example.com

# Test with larger buffer (e.g. 4096 bytes)
findns edns -i resolvers.txt -o result.json --domain t.example.com --edns-size 4096
```

📊 **Metric:** `edns_max` (largest accepted buffer size in bytes)

---

### 🚇 `e2e dnstt` — End-to-End DNSTT Test (UDP)

Actually launches `dnstt-client` and checks that data comes back from the far end of the tunnel. The server behind it can be a SOCKS5 proxy (with or without a password) or SSH.

```bash
findns e2e dnstt -i resolvers.txt -o result.json \
  --domain t.example.com --pubkey <hex-pubkey>
```

📊 **Metric:** `e2e_ms` (time from start to successful connection)

---

### 🚇 `e2e vaydns` — End-to-End VayDNS Test

The same with `vaydns-client`. Add `--doh` to test DoH resolvers.

```bash
findns e2e vaydns -i resolvers.txt -o result.json \
  --domain t.example.com --pubkey <hex-pubkey>
```

📊 **Metric:** `e2e_ms`

---

### 🚇 `e2e slipstream` — End-to-End Slipstream Test

```bash
findns e2e slipstream -i resolvers.txt -o result.json \
  --domain s.example.com --cert /path/to/cert.pem
```

📊 **Metric:** `e2e_ms`

---

### 🔒 `doh resolve` — DoH Resolver Test

Test DNS resolution through DoH endpoints (HTTPS POST with `application/dns-message`).

```bash
findns doh resolve -i doh-resolvers.txt -o result.json --domain google.com
```

---

### 🔒 `doh tunnel` — DoH Tunnel Query Check

```bash
findns doh tunnel -i doh-resolvers.txt -o result.json --domain t.example.com
```

---

### 🔒 `doh e2e` — End-to-End DNSTT via DoH

Launches `dnstt-client -doh <url>` and verifies tunnel connectivity.

```bash
findns doh e2e -i doh-resolvers.txt -o result.json \
  --domain t.example.com --pubkey <hex-pubkey>
```

---

### ⛓️ `chain` — Custom Step Pipeline

Run any combination of steps in sequence. Only resolvers that pass each step advance.

```bash
findns chain -i resolvers.txt -o result.json \
  --step "ping" \
  --step "resolve:domain=google.com" \
  --step "nxdomain" \
  --step "edns:domain=t.example.com" \
  --step "resolve/tunnel:domain=t.example.com" \
  --step "e2e/dnstt:domain=t.example.com,pubkey=<key>"
```

DoH chain example:

```bash
findns chain -i doh-resolvers.txt -o result.json \
  --step "doh/resolve:domain=google.com" \
  --step "doh/resolve/tunnel:domain=t.example.com" \
  --step "doh/e2e:domain=t.example.com,pubkey=<key>"
```

**All available steps:**

| Step | Required Params | Metrics | Description |
|------|----------------|---------|-------------|
| `ping` | — | `ping_ms` | ICMP reachability |
| `resolve` | `domain` | `resolve_ms` | DNS A record resolution |
| `resolve/tunnel` | `domain` | `resolve_ms` | Tunnel queries reach your server |
| `nxdomain` | — | `hijack`, `nxdomain_ok` | NXDOMAIN integrity check |
| `edns` | `domain` | `edns_max` | Accepted EDNS buffer size |
| `e2e/dnstt` | `domain`, `pubkey` | `e2e_ms` | Real DNSTT tunnel test |
| `e2e/vaydns` | `domain`, `pubkey` | `e2e_ms` | Real VayDNS tunnel test |
| `e2e/slipstream` | `domain` (`cert` is optional) | `e2e_ms` | Real Slipstream tunnel test |
| `doh/resolve` | `domain` | `resolve_ms` | DoH DNS resolution |
| `doh/resolve/tunnel` | `domain` | `resolve_ms` | Tunnel queries reach your server via DoH |
| `doh/e2e` | `domain`, `pubkey` | `e2e_ms` | Real DNSTT tunnel via DoH |
| `doh/e2e/vaydns` | `domain`, `pubkey` | `e2e_ms` | Real VayDNS tunnel via DoH |

Step format: `type:key=val,key=val`. Optional params: `count`, `timeout`. The `doh/` steps test URLs and the others test IPs, so they cannot be in one chain.

| Flag | Description | Default |
|------|-------------|---------|
| `--edns-size` | EDNS0 buffer size in bytes | `1232` |
| `--query-size` | Cap on the size of the `dnstt-client` queries in bytes (0 = no cap) | `50` |

---

## ⚙️ Global Flags

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--input` | `-i` | Input file (text or JSON). If omitted, uses 7,800+ bundled Iranian resolvers | bundled list |
| `--output` | `-o` | Output JSON file | `results.json` |
| `--timeout` | `-t` | Timeout per attempt (seconds) | 3 |
| `--count` | `-c` | Attempts per IP/URL | 3 |
| `--workers` | | Concurrent workers | 50 |
| `--e2e-timeout` | | Timeout for e2e tests (seconds) | 30 |
| `--include-failed` | | Also scan failed entries from JSON input | false |
| `--version` | `-v` | Print the version | |

---

## 📄 Input / Output Format

### Input

Plain text file with one entry per line. Supports IPs, CIDR ranges, and DoH URLs:

```text
# UDP resolvers (one IP per line)
8.8.8.8
1.1.1.1
9.9.9.9

# CIDR ranges (expanded automatically)
185.51.200.0/24
10.202.10.0/28

# DoH resolvers (full URLs)
https://dns.google/dns-query
https://cloudflare-dns.com/dns-query
https://dns.quad9.net/dns-query
```

**CIDR support:** Ranges like `1.2.3.0/24` are automatically expanded to individual host IPs (network and broadcast addresses are excluded). This is useful for scanning regional IP blocks (e.g. `iran-ipv4.cidrs` files). A warning is shown when expansion exceeds 100,000 IPs. One file can expand to about 16.7 million IPs at most.

Text after the first space, comma or `#` on a line is ignored, and so is a port. findns always uses port 53.

Can also accept JSON output from a previous scan (only `passed` entries are used by default). The input file cannot also be the output file.

### Output

JSON with structured results:

```json
{
  "domain": "t.example.com",
  "pipeline": ["ping", "nxdomain", "edns", "resolve/tunnel", "e2e/dnstt"],
  "steps": [
    {
      "name": "ping",
      "tested": 10000,
      "passed": 9200,
      "failed": 800,
      "duration_secs": 15.1
    }
  ],
  "passed": [
    {
      "ip": "1.1.1.1",
      "metrics": {
        "ping_ms": 4.2,
        "resolve_ms": 15.3,
        "edns_max": 1232,
        "e2e_ms": 3200.5
      }
    }
  ],
  "failed": [
    {"ip": "9.9.9.9"}
  ]
}
```

If you stop a scan with Ctrl+C, the results so far are saved with `"interrupted": true`. Resolvers that passed some steps but were not tested to the end are listed under `partial`, not under `passed`. `scan --resume` tests them again.

---

## ❓ FAQ

**Is this free? Do I need a server?**
findns is free, and scanning for healthy resolvers needs nothing else. To use a resolver for a tunnel you need your own server outside the restricted network, running DNSTT, VayDNS or Slipstream, and a domain that points to it. [dnstm-setup](https://github.com/SamNet-dev/dnstm-setup) installs one step by step. [GUIDE.md](GUIDE.md#tunnel-domain) explains the domain (in Farsi).

**How long does a resolver keep working?**
Nobody can promise a time: it depends on the resolver, your provider and the filtering, and findns has not measured it. Keep several resolvers from the results, not only the first. When the tunnel gets slow or stops, test your list again and keep the ones that pass:

```bash
findns scan -i results.json -o today.json --domain t.example.com --pubkey <hex-pubkey>
```

**Does it work with MasterDnsVPN?**
Yes, for finding resolvers: `findns scan --domain <your-domain>` checks that a resolver reaches your server. Put the IPs from `results_ips.txt` in the resolver list of the MasterDnsVPN client, which tests their speed and packet sizes itself. findns has no e2e test for it.

---

## 🙏 Credits

This project was originally inspired by [net2share/dnst-scanner](https://github.com/net2share/dnst-scanner). We rebuilt and expanded it with DoH support, NXDOMAIN/EDNS checks, a full scan pipeline, TUI, cross-platform fixes, and CI releases.

---

## 🔗 Related Projects

| Project | Description |
|---------|-------------|
| [dnstm](https://github.com/net2share/dnstm) | DNS Tunnel Manager (server) |
| [dnstm-setup](https://github.com/SamNet-dev/dnstm-setup) | Interactive setup wizard for dnstm |
| [ir-resolvers](https://github.com/net2share/ir-resolvers) | Regional intranet resolver list (7,800+ IPs) |
| [dnstt](https://www.bamsoftware.com/software/dnstt/) | DNS tunnel with DoH/DoT support |
| [VayDNS](https://github.com/net2share/vaydns) | DNS tunnel based on dnstt |
| [slipstream-rust](https://github.com/Mygod/slipstream-rust) | QUIC-based DNS tunnel (archived by its author) |

---

## 📖 Farsi Guide

For a complete guide in Farsi covering every command, flag, and scenario, see [GUIDE.md](GUIDE.md).

---

## 💖 Donate

If this project helps you, consider supporting development: [samnet.dev/donate](https://www.samnet.dev/donate/)

---

## 📜 License

MIT

---
---

<div dir="rtl">

# 🔍 findns

**اسکنر سریع و چندپروتکلی برای پیدا کردن DNS resolverهای سازگار با تانل DNS**

از هر دو پروتکل **UDP** و **DoH (DNS-over-HTTPS)** پشتیبانی می‌کند و تانل‌ها را به صورت واقعی (end-to-end) با [DNSTT](https://www.bamsoftware.com/software/dnstt/)، [VayDNS](https://github.com/net2share/vaydns) و [Slipstream](https://github.com/Mygod/slipstream-rust) تست می‌کند.

> 🌐 ساخته شده برای **شبکه‌های محدود** — جایی که پیدا کردن یک resolver کارآمد یعنی تفاوت بین اتصال و انزوا.

---

## ✨ امکانات

| امکان | توضیح |
|-------|-------|
| 🔄 **اسکن UDP + DoH** | تست هم DNS ساده (پورت 53) و هم DNS-over-HTTPS (پورت 443) |
| 🔗 **پایپلاین کامل** | Ping → NXDOMAIN → Tunnel → E2E با یک دستور (EDNS اختیاری است) |
| 🛡️ **تشخیص هایجک** | شناسایی resolverهایی که جواب جعلی برمی‌گردانند |
| 📏 **تست EDNS** | پیدا کردن resolverهایی که payload بزرگ پشتیبانی می‌کنند (تانل سریع‌تر) |
| 🚇 **تست واقعی تانل** | واقعاً کلاینت DNSTT/VayDNS/Slipstream را اجرا می‌کند و اتصال را تأیید می‌کند |
| 📥 **دانلود لیست resolver** | دانلود خودکار از منابع عمومی |
| 🌍 **resolverهای محلی** | لیست داخلی 7,800+ آی‌پی resolver منطقه‌ای |
| ⚡ **همزمانی بالا** | 50 worker موازی — هزاران resolver در چند دقیقه اسکن می‌شود |
| 📋 **خروجی JSON** | خروجی هر اسکن ورودی اسکن بعدی می‌شود |
| 🌐 **ورودی CIDR** | رنج آی‌پی مثل `185.51.200.0/24` را می‌خواند و به صورت خودکار باز می‌کند |
| 🖥️ **رابط کاربری ترمینال (TUI)** | رابط تعاملی کامل — بدون نیاز به حفظ فلگ‌ها |
| 🔌 **کاملاً آفلاین** | بدون تنظیم: resolverهای داخلی خودکار بارگذاری می‌شوند، نیازی به `-i` یا `-o` نیست |

---

## 🏗️ نحوه کار

</div>

```
          شبکه محدود                            |      اینترنت آزاد
                                               |
  📱 کلاینت ──[UDP:53]──→ Resolver ──[UDP:53]──→ 🖥️ سرور DNSTT
  📱 کلاینت ──[HTTPS:443]──→ DoH Resolver ────→ 🖥️ سرور DNSTT
                                               |
              ↑ اسکنر این قسمت را تست می‌کند ↑
```

<div dir="rtl">

### 🤔 چرا DoH مهم است؟

| پروتکل | پورت | قابل شناسایی | وضعیت در شبکه‌های محدود |
|---------|------|-------------|----------------|
| 🔴 UDP DNS | 53 | کاملاً قابل مشاهده | تحت نظارت، اغلب مسدود |
| 🔴 DoT | 853 | TLS روی پورت شناخته شده | از سال ۲۰۲۰ مسدود |
| 🟢 **DoH** | **443** | **شبیه HTTPS معمولی** | **سخت برای شناسایی** |
| 🔴 DoQ | 443/UDP | مبتنی بر QUIC | QUIC در تمام ISPها غیرفعال |

سرور DNSTT **همیشه** روی پورت 53 گوش می‌دهد. اما **کلاینت** می‌تواند با resolver واسط از طریق پروتکل‌های مختلف ارتباط برقرار کند. DoH کوئری‌های DNS را داخل HTTPS معمولی قرار می‌دهد و برای فایروال‌ها تقریباً نامرئی است.

---

## 📦 نصب

### از سورس

</div>

```bash
git clone https://github.com/SamNet-dev/findns.git
cd findns
go build -o findns ./cmd
```

<div dir="rtl">

### Go Install

</div>

```bash
go install github.com/SamNet-dev/findns/cmd@latest
mv "$(go env GOPATH)/bin/cmd" "$(go env GOPATH)/bin/findns"   # Go نام برنامه را cmd می‌گذارد
```

<div dir="rtl">

### دانلود باینری

باینری‌های آماده برای Linux (x64، ARM64، ARMv7)، macOS و Windows در صفحه [Releases](https://github.com/SamNet-dev/findns/releases) موجود است.

</div>

```bash
# مثال: Linux x64
curl -LO https://github.com/SamNet-dev/findns/releases/latest/download/findns-linux-amd64
chmod +x findns-linux-amd64
./findns-linux-amd64 --help
```

<div dir="rtl">

### پیش‌نیازها

- **Go 1.24+** برای بیلد از سورس
- **dnstt-client** — فقط برای تست e2e با DNSTT (`--pubkey`). از [صفحه Release پروژه findns](https://github.com/SamNet-dev/findns/releases/latest) دانلود کنید. این نسخه فلگ `-mtu` را دارد که `--query-size` به آن نیاز دارد. نسخه اصلی (`go install www.bamsoftware.com/git/dnstt.git/dnstt-client@latest`) هم کار می‌کند، ولی بدون `--query-size`
- **vaydns-client** — فقط برای تست e2e با VayDNS (`--pubkey` همراه با `--vaydns`). از [صفحه Release پروژه VayDNS](https://github.com/net2share/vaydns/releases) دانلود کنید
- **slipstream-client** — فقط برای تست e2e با Slipstream (`--cert`). نسخه لینوکس x64 در [Release پروژه findns](https://github.com/SamNet-dev/findns/releases/latest) و بقیه در [Release پروژه slipstream-rust](https://github.com/Mygod/slipstream-rust/releases) است
- **ping** — برای مرحله ping. اگر سیستم برنامه `ping` نداشته باشد، `scan` این مرحله را رد می‌کند

> **پیدا کردن باینری:** findns این کلاینت‌ها را در سه مسیر جستجو می‌کند: ۱) `PATH` سیستم ۲) پوشه فعلی ۳) کنار فایل findns. ساده‌ترین روش: فایل را کنار findns بگذارید. نام فایل‌های دانلودی مثل `dnstt-client-linux` هم شناخته می‌شود.
>
> بدون `--pubkey` هم اسکنر resolverهای سازگار با تانل DNS را پیدا می‌کند (ping، nxdomain، tunnel delegation و با `--edns` تست EDNS، بدون نیاز به dnstt-client).

---

## 🪟 راهنمای ویندوز

ویندوز به طور کامل پشتیبانی می‌شود. دو روش برای شروع:

### روش ۱: دانلود باینری (ساده‌ترین)

1. به صفحه [Releases](https://github.com/SamNet-dev/findns/releases) بروید
2. فایل `findns-windows-amd64.exe` را دانلود کنید
3. نام آن را به `findns.exe` تغییر دهید (اختیاری)
4. **cmd** یا **PowerShell** را در همان پوشه باز کنید
5. اجرا کنید:

</div>

```powershell
.\findns.exe --help
```

<div dir="rtl">

> نیازی به نصب Go نیست — فقط دانلود و اجرا کنید.

### روش ۲: بیلد از سورس

نیاز به **Go 1.24+** از [go.dev/dl](https://go.dev/dl/) دارد.

</div>

```powershell
git clone https://github.com/SamNet-dev/findns.git
cd findns
go build -o findns.exe ./cmd
```

<div dir="rtl">

### اجرا

در تمام دستورات به جای `findns` از `.\findns.exe` استفاده کنید:

</div>

```powershell
# دریافت لیست resolverها
.\findns.exe fetch -o resolvers.txt

# اسکن کامل
.\findns.exe scan -i resolvers.txt -o results.json --domain t.example.com

# با تست e2e
.\findns.exe scan -i resolvers.txt -o results.json --domain t.example.com --pubkey <hex-pubkey>
```

<div dir="rtl">

> **نکته:** برای شکستن دستور طولانی، آخر خط در PowerShell بک‌تیک `` ` `` و در cmd علامت `^` بگذارید.

### پیش‌نیازها

- **dnstt-client.exe** — کنار `findns.exe` قرار دهید یا در PATH اضافه کنید (فقط برای تست e2e DNSTT)
- **vaydns-client-windows-amd64.exe** و **slipstream-client.exe** — مثل بالا (فقط برای تست e2e با VayDNS و Slipstream)

### مشکلات رایج

| مشکل | راه حل |
|------|--------|
| مرحله ping برای همه resolverها فیل می‌شود | شاید ICMP مسدود است: `--skip-ping` را اضافه کنید |
| `dnstt-client` پیدا نمی‌شود | فایل `dnstt-client.exe` را کنار `findns.exe` قرار دهید یا پوشه‌اش را به PATH اضافه کنید |
| PowerShell اجرا را بلاک می‌کند | از `cmd.exe` استفاده کنید یا `Set-ExecutionPolicy RemoteSigned -Scope CurrentUser` را اجرا کنید |
| دستورات طولانی خطا می‌دهند | از بک‌تیک `` ` `` (PowerShell) یا `^` (cmd) برای ادامه خط استفاده کنید |

---

## 🚀 شروع سریع

### 🖥️ حالت تعاملی (ساده‌ترین روش)

</div>

```bash
findns tui
```

<div dir="rtl">

یک رابط کاربری ترمینال کامل باز می‌شود که شما را قدم به قدم راهنمایی می‌کند: انتخاب حالت (UDP/DoH)، انتخاب لیست ریزالور، تنظیمات اسکن، و مشاهده نتایج. نیازی به فلگ نیست — فقط دنبال کنید.

### 0️⃣ اسکن آفلاین بدون تنظیم (ساده‌ترین)

بدون نیاز به هیچ فلگ اضافه — findns به صورت خودکار 7,800+ resolver ایرانی داخلی را بارگذاری می‌کند و نتایج را در `results.json` ذخیره می‌کند:

</div>

```bash
# فقط با دامنه اسکن کنید — بقیه خودکار است
findns scan --domain t.example.com

# با تست e2e
findns scan --domain t.example.com --pubkey <hex-pubkey>
```

<div dir="rtl">

> بدون `-i`؟ از resolverهای داخلی استفاده می‌شود. بدون `-o`؟ در `results.json` ذخیره می‌شود. فایل `results_ips.txt` هم خودکار ساخته می‌شود.

### 1️⃣ دریافت لیست Resolverها

</div>

```bash
# 📥 دانلود resolverهای UDP جهانی
findns fetch -o resolvers.txt

# 🌍 شامل 7,800+ resolver شناخته‌شده ایرانی (بدون اینترنت)
findns fetch -o resolvers.txt --local

# 🔒 دانلود آدرس‌های DoH
findns fetch -o doh-resolvers.txt --doh
```

<div dir="rtl">

> اگر دانلود آنلاین شکست بخورد (مثلاً GitHub فیلتر باشد)، `fetch` به صورت خودکار از resolverهای داخلی استفاده می‌کند — نیازی به اینترنت نیست.

### 2️⃣ اجرای اسکن کامل

</div>

```bash
# 🔍 اسکن resolverهای UDP (تمام بررسی‌ها)
findns scan -i resolvers.txt -o results.json --domain t.example.com

# 🔍 اسکن با تست واقعی تانل DNSTT
findns scan -i resolvers.txt -o results.json \
  --domain t.example.com --pubkey <hex-pubkey>

# 🔒 اسکن resolverهای DoH
findns scan -i doh-resolvers.txt -o results.json \
  --domain t.example.com --doh

# 🚇 همان اسکن با سرور VayDNS
findns scan -i resolvers.txt -o results.json \
  --domain t.example.com --pubkey <hex-pubkey> --vaydns

# 🔒 اسکن DoH با تست واقعی e2e
findns scan -i doh-resolvers.txt -o results.json \
  --domain t.example.com --pubkey <hex-pubkey> --doh

# 🌐 اسکن مستقیم یک رنج CIDR (بدون نیاز به فایل ورودی)
findns scan --cidr 5.52.0.0/16 --domain t.example.com

# 🌐 اسکن چند رنج CIDR
findns scan --cidr 5.52.0.0/16 --cidr 185.51.200.0/24 --domain t.example.com

# 📏 تنظیم سایز بافر EDNS (کمتر کنید اگر فرگمنتیشن دارید)
findns scan --domain t.example.com --edns --edns-size 900

# ⏸️ اسکن طولانی: بعد از هر 1,000 resolver ذخیره می‌شود. بعد از Ctrl+C همین دستور را
# دوباره بزنید: --resume آن‌هایی را که قبلاً تست شده‌اند رد می‌کند
findns scan --domain t.example.com --batch 1000 --resume
```

<div dir="rtl">

> **تست e2e برای سرور شما سنگین است.** هر تست یک تانل واقعی باز می‌کند. برای VPS ضعیف `--workers 5` یا `--workers 10` بگذارید.

</div>

<div dir="rtl">

### 3️⃣ بررسی نتایج

نتایج به صورت JSON ذخیره می‌شوند (+ فایل `_ips.txt` خودکار). آرایه `passed` شامل resolverهایی است که تمام مراحل را با موفقیت گذرانده‌اند:

</div>

```json
{
  "passed": [
    {"ip": "1.1.1.1", "metrics": {"ping_ms": 4.2, "resolve_ms": 15.3, "edns_max": 1232}}
  ]
}
```

<div dir="rtl">

---

## 📖 دستورات

### 🖥️ `tui` — رابط کاربری ترمینال

</div>

```bash
findns tui
```

<div dir="rtl">

رابط تعاملی ترمینال برای کل فرآیند اسکن. بدون نیاز به فلگ یا فایل — TUI شما را قدم به قدم راهنمایی می‌کند:

1. **انتخاب حالت** — UDP یا DoH
2. **انتخاب ورودی** — در UDP: لیست‌های داخلی (7,854 ریزالور شناخته‌شده، اسکن رنج CIDR)، رنج دلخواه یا فایل دلخواه. در DoH: سرورهای DoH داخلی یا فایل دلخواه
3. **تنظیمات** — دامنه، تعداد worker، تایم‌اوت، گزینه‌ها (رد کردن Ping/NXDOMAIN/EDNS). تست E2E اختیاری است — روشن کنید تا ببینید کدام کلاینت‌ها نصب هستند و pubkey، VayDNS یا cert را تنظیم کنید
4. **پیشرفت زنده** — نوار پیشرفت هر مرحله با تعداد موفق/ناموفق
5. **نتایج** — جدول رتبه‌بندی با اسکرول و تمام متریک‌ها

**کلیدها:** `↑/↓` حرکت، `Tab` فیلد بعدی، `Space` تغییر وضعیت، `Enter` تأیید، `Esc` برگشت، `q` لغو/خروج، `Ctrl+C` توقف و ذخیره (دو بار = خروج فوری). دستور `findns tui` بیشتر فلگ‌های `findns scan` را به عنوان مقدار اولیه قبول می‌کند (`findns tui --help`).

---

### 🎯 `scan` — پایپلاین یکپارچه (پیشنهادی)

به صورت خودکار مراحل مناسب را بر اساس فلگ‌ها ترتیب می‌دهد.

**حالت UDP:** `ping → nxdomain → resolve/tunnel → e2e` (با `--edns` مرحله EDNS اضافه می‌شود)
**حالت DoH:** `doh/resolve/tunnel → doh/e2e`

> وقتی `--domain` تنظیم شود، مرحله `resolve` ساده (رکورد A برای google.com) رد می‌شود — دامنه‌های تانل رکورد A ندارند، بنابراین findns مستقیم به `resolve/tunnel` می‌رود.

| فلگ | توضیح | پیش‌فرض |
|-----|-------|---------|
| `--domain` | دامنه تانل (فعال‌سازی تست تانل/e2e) | — |
| `--pubkey` | کلید عمومی سرور DNSTT یا VayDNS (فعال‌سازی تست e2e) | — |
| `--vaydns` | تست e2e با `vaydns-client` به جای `dnstt-client` | `false` |
| `--cert` | مسیر گواهی Slipstream (فعال‌سازی تست Slipstream). اگر سرور شما Slipstream است همیشه آن را بدهید؛ تست تانل هم به آن وابسته است | — |
| `--query-size` | حداکثر سایز کوئری‌های `dnstt-client` به بایت (0 = بدون محدودیت) | `50` |
| `--doh` | اسکن DoH به جای UDP | `false` |
| `--edns` | فعال‌سازی تست EDNS (resolverهای بدون EDNS حذف می‌شوند) | `false` |
| `--edns-size` | سایز بافر EDNS0 به بایت | `1232` |
| `--cidr` | اسکن مستقیم رنج CIDR (مثلاً `--cidr 5.52.0.0/16`، حداکثر 1 میلیون آی‌پی) | — |
| `--cidr-file` | فایل متنی با یک رنج CIDR در هر خط | — |
| `--batch` | هر بار N resolver اسکن و بعد از هر دسته ذخیره می‌شود | `0` (خاموش) |
| `--resume` | ادامه اسکن قبلی: آی‌پی‌هایی که در فایل خروجی هستند رد می‌شوند | `false` |
| `--skip-ping` | رد کردن مرحله ping | `false` |
| `--skip-nxdomain` | رد کردن بررسی هایجک | `false` |
| `--top` | تعداد نتایج برتر برای نمایش | `10` |
| `--output-ips` | فایل لیست ساده آی‌پی‌های موفق | `<output>_ips.txt` |

---

### 📥 `fetch` — دانلود لیست Resolverها

</div>

```bash
findns fetch -o resolvers.txt           # resolverهای UDP جهانی
findns fetch -o resolvers.txt --local    # + 7,800+ resolver شناخته‌شده ایرانی
findns fetch -o doh-resolvers.txt --doh # آدرس‌های DoH
```

<div dir="rtl">

**سرویس‌های DoH داخلی** شامل:
- 🔵 Google (`dns.google`)
- 🟠 Cloudflare (`cloudflare-dns.com`)
- 🟣 Quad9 (`dns.quad9.net`)
- 🟢 AdGuard, Mullvad, NextDNS, LibreDNS, BlahDNS و بیشتر

---

### 🌍 `local` — resolverهای ایرانی داخلی

داده‌های ایرانی داخل خود برنامه را خروجی می‌دهد — نیازی به اینترنت ندارد.

**دو حالت:**

</div>

```bash
# حالت 1: resolverهای شناخته‌شده (پیش‌فرض — پیشنهادی)
# 7,800+ resolver تأیید‌شده — نرخ موفقیت بالا
findns local -o resolvers.txt

# حالت 2: کشف resolver جدید (--discover)
# از رنج‌های CIDR ایرانی (~10.8M آی‌پی) — اکثراً DNS سرور نیستند
findns local -o candidates.txt --discover

# تنظیم تعداد نمونه در هر subnet
findns local -o candidates.txt --discover --sample 5    # 5 آی‌پی/subnet
findns local -o candidates.txt --discover --sample 50   # 50 آی‌پی/subnet

# اسکن دسته‌ای (بدون تکرار، بدون آی‌پی تکراری)
findns local -o batch1.txt --discover --batch 1000000
findns local -o batch2.txt --discover --batch 1000000 --offset 1000000

# تمام آی‌پی‌ها (هشدار: اسکن روزها طول می‌کشد!)
findns local -o all-iran.txt --discover --full

# نمایش رنج‌های CIDR
findns local --list-ranges
```

<div dir="rtl">

| فلگ | توضیح | پیش‌فرض |
|-----|-------|---------|
| `--discover` | حالت کشف resolver جدید (از CIDR) | `false` |
| `--sample N` | [discover] آی‌پی تصادفی از هر subnet | `10` |
| `--full` | [discover] تمام ~10.8M آی‌پی | `false` |
| `--batch N` | [discover] دقیقاً N آی‌پی (با `--offset`) | `0` |
| `--offset N` | [discover] رد کردن N آی‌پی اول | `0` |
| `--list-ranges` | چاپ رنج‌های CIDR و خروج | `false` |

---

### 🏓 `ping` — بررسی دسترسی‌پذیری ICMP

</div>

```bash
findns ping -i resolvers.txt -o result.json
findns ping -i resolvers.txt -o result.json -c 5 -t 2
```

<div dir="rtl">

📊 **متریک:** `ping_ms` (میانگین RTT)

---

### 🔎 `resolve` — تست Resolve رکورد DNS

</div>

```bash
findns resolve -i resolvers.txt -o result.json --domain google.com
```

<div dir="rtl">

📊 **متریک:** `resolve_ms` (میانگین زمان resolve)

---

### 🔎 `resolve tunnel` — بررسی کوئری تانل

مثل کلاینت‌های تانل، رکورد TXT یک نام تصادفی زیر دامنه تانل را از هر resolver می‌پرسد. اگر جواب از سرور شما بیاید پاس می‌شود. برای این کار NS delegation باید درست و سرور تانل روشن باشد.

</div>

```bash
findns resolve tunnel -i resolvers.txt -o result.json --domain t.example.com
```

<div dir="rtl">

برای سرور Slipstream فلگ `--slipstream` را اضافه کنید، چون به نوع دیگری از کوئری جواب می‌دهد.

📊 **متریک:** `resolve_ms` (میانگین زمان کوئری)

---

### 🛡️ `nxdomain` — تشخیص هایجک DNS

تست اینکه آیا resolver برای دامنه‌های ناموجود جواب صحیح NXDOMAIN برمی‌گرداند. resolverهای هایجک‌کننده جواب جعلی NOERROR برمی‌گردانند — اینها برای تانل **امن نیستند**.

</div>

```bash
findns nxdomain -i resolvers.txt -o result.json
```

<div dir="rtl">

📊 **متریک‌ها:** `nxdomain_ok` (تعداد جواب‌های صحیح)، `hijack` (تعداد جواب‌های جعلی؛ با یک جواب جعلی هم resolver فیل می‌شود)

---

### 📏 `edns` — تست سایز Payload EDNS

تست اینکه resolver چه سایز بافر EDNS را قبول می‌کند (تا مقدار `--edns-size`، پیش‌فرض 1232). نشان می‌دهد resolver اصلاً EDNS را پشتیبانی می‌کند یا نه، که برای تانل سریع لازم است. جواب‌ها کوچک هستند، پس ثابت نمی‌کند جواب‌های بزرگ از شبکه شما رد می‌شوند؛ این را فقط تست e2e نشان می‌دهد. برای سرور Slipstream فلگ `--slipstream` را اضافه کنید.

</div>

```bash
findns edns -i resolvers.txt -o result.json --domain t.example.com

# تست با بافر بزرگتر (مثلاً 4096 بایت)
findns edns -i resolvers.txt -o result.json --domain t.example.com --edns-size 4096
```

<div dir="rtl">

📊 **متریک:** `edns_max` (بزرگترین سایز بافر قبول‌شده به بایت)

---

### 🚇 `e2e dnstt` — تست واقعی تانل DNSTT (UDP)

واقعاً `dnstt-client` را اجرا می‌کند و بررسی می‌کند که از آن سر تانل داده برگردد. پشت تانل می‌تواند پروکسی SOCKS5 (با رمز یا بدون رمز) یا SSH باشد.

</div>

```bash
findns e2e dnstt -i resolvers.txt -o result.json \
  --domain t.example.com --pubkey <hex-pubkey>
```

<div dir="rtl">

📊 **متریک:** `e2e_ms` (زمان از شروع تا اتصال موفق)

---

### 🚇 `e2e vaydns` — تست واقعی تانل VayDNS

همان تست با `vaydns-client`. برای resolverهای DoH فلگ `--doh` را اضافه کنید.

</div>

```bash
findns e2e vaydns -i resolvers.txt -o result.json \
  --domain t.example.com --pubkey <hex-pubkey>
```

<div dir="rtl">

📊 **متریک:** `e2e_ms`

---

### 🚇 `e2e slipstream` — تست واقعی تانل Slipstream

</div>

```bash
findns e2e slipstream -i resolvers.txt -o result.json \
  --domain s.example.com --cert /path/to/cert.pem
```

<div dir="rtl">

📊 **متریک:** `e2e_ms`

---

### 🔒 `doh resolve` — تست Resolve از طریق DoH

تست resolve رکورد DNS از طریق DoH (HTTPS POST با `application/dns-message`).

</div>

```bash
findns doh resolve -i doh-resolvers.txt -o result.json --domain google.com
```

<div dir="rtl">

---

### 🔒 `doh tunnel` — بررسی کوئری تانل از طریق DoH

</div>

```bash
findns doh tunnel -i doh-resolvers.txt -o result.json --domain t.example.com
```

<div dir="rtl">

---

### 🔒 `doh e2e` — تست واقعی تانل DNSTT از طریق DoH

`dnstt-client -doh <url>` را اجرا و اتصال تانل را تأیید می‌کند.

</div>

```bash
findns doh e2e -i doh-resolvers.txt -o result.json \
  --domain t.example.com --pubkey <hex-pubkey>
```

<div dir="rtl">

---

### ⛓️ `chain` — پایپلاین سفارشی

هر ترکیبی از مراحل را اجرا کنید. فقط resolverهایی که هر مرحله را پاس کنند به مرحله بعد می‌روند.

</div>

```bash
findns chain -i resolvers.txt -o result.json \
  --step "ping" \
  --step "resolve:domain=google.com" \
  --step "nxdomain" \
  --step "edns:domain=t.example.com" \
  --step "resolve/tunnel:domain=t.example.com" \
  --step "e2e/dnstt:domain=t.example.com,pubkey=<key>"
```

<div dir="rtl">

مثال chain با DoH:

</div>

```bash
findns chain -i doh-resolvers.txt -o result.json \
  --step "doh/resolve:domain=google.com" \
  --step "doh/resolve/tunnel:domain=t.example.com" \
  --step "doh/e2e:domain=t.example.com,pubkey=<key>"
```

<div dir="rtl">

**تمام مراحل موجود:**

| مرحله | پارامترهای الزامی | متریک‌ها | توضیح |
|-------|-------------------|----------|-------|
| `ping` | — | `ping_ms` | بررسی دسترسی‌پذیری ICMP |
| `resolve` | `domain` | `resolve_ms` | resolve رکورد A |
| `resolve/tunnel` | `domain` | `resolve_ms` | رسیدن کوئری تانل به سرور شما |
| `nxdomain` | — | `hijack`, `nxdomain_ok` | بررسی صحت NXDOMAIN |
| `edns` | `domain` | `edns_max` | تست سایز بافر EDNS |
| `e2e/dnstt` | `domain`, `pubkey` | `e2e_ms` | تست واقعی تانل DNSTT |
| `e2e/vaydns` | `domain`, `pubkey` | `e2e_ms` | تست واقعی تانل VayDNS |
| `e2e/slipstream` | `domain` (`cert` اختیاری است) | `e2e_ms` | تست واقعی تانل Slipstream |
| `doh/resolve` | `domain` | `resolve_ms` | resolve از طریق DoH |
| `doh/resolve/tunnel` | `domain` | `resolve_ms` | رسیدن کوئری تانل به سرور شما از طریق DoH |
| `doh/e2e` | `domain`, `pubkey` | `e2e_ms` | تست واقعی تانل DNSTT از طریق DoH |
| `doh/e2e/vaydns` | `domain`, `pubkey` | `e2e_ms` | تست واقعی تانل VayDNS از طریق DoH |

فرمت مراحل: `type:key=val,key=val`. پارامترهای اختیاری: `count`, `timeout`. مراحل `doh/` آدرس URL تست می‌کنند و بقیه آی‌پی، پس نمی‌توانند در یک chain باشند.

| فلگ | توضیح | پیش‌فرض |
|-----|-------|---------|
| `--edns-size` | سایز بافر EDNS0 به بایت | `1232` |
| `--query-size` | حداکثر سایز کوئری‌های `dnstt-client` به بایت (0 = بدون محدودیت) | `50` |

---

## ⚙️ فلگ‌های عمومی

| فلگ | مخفف | توضیح | پیش‌فرض |
|-----|------|-------|---------|
| `--input` | `-i` | فایل ورودی (متن یا JSON). اگر داده نشود، از 7,800+ resolver ایرانی داخلی استفاده می‌شود | لیست داخلی |
| `--output` | `-o` | فایل خروجی JSON | `results.json` |
| `--timeout` | `-t` | تایم‌اوت هر تلاش (ثانیه) | 3 |
| `--count` | `-c` | تعداد تلاش برای هر IP/URL | 3 |
| `--workers` | | تعداد workerهای موازی | 50 |
| `--e2e-timeout` | | تایم‌اوت تست‌های e2e (ثانیه) | 30 |
| `--include-failed` | | اسکن IPهای فیل‌شده از ورودی JSON | false |
| `--version` | `-v` | نمایش نسخه برنامه | |

---

## 📄 فرمت ورودی / خروجی

### ورودی

فایل متنی ساده با هر خط یک ورودی. از آی‌پی، رنج CIDR و آدرس DoH پشتیبانی می‌کند:

</div>

```text
# resolverهای UDP (هر خط یک آی‌پی)
8.8.8.8
1.1.1.1
9.9.9.9

# رنج‌های CIDR (خودکار باز می‌شوند)
185.51.200.0/24
10.202.10.0/28

# resolverهای DoH (آدرس کامل)
https://dns.google/dns-query
https://cloudflare-dns.com/dns-query
https://dns.quad9.net/dns-query
```

<div dir="rtl">

**پشتیبانی CIDR:** رنج‌هایی مثل `1.2.3.0/24` به صورت خودکار به آی‌پی‌های تکی باز می‌شوند (آدرس‌های network و broadcast حذف می‌شوند). برای اسکن بلوک‌های آی‌پی منطقه‌ای مفید است. در صورت بازشدن بیش از 100,000 آی‌پی هشدار نمایش داده می‌شود. یک فایل حداکثر حدود 16.7 میلیون آی‌پی می‌تواند داشته باشد.

هر چیزی بعد از اولین فاصله، ویرگول یا `#` در هر خط نادیده گرفته می‌شود، و پورت هم همین‌طور. findns همیشه از پورت 53 استفاده می‌کند.

همچنین می‌تواند خروجی JSON اسکن قبلی را به عنوان ورودی بپذیرد (فقط ورودی‌های `passed` به صورت پیش‌فرض استفاده می‌شوند). فایل ورودی نمی‌تواند همان فایل خروجی باشد.

### خروجی

JSON با نتایج ساختاریافته:

</div>

```json
{
  "domain": "t.example.com",
  "pipeline": ["ping", "nxdomain", "edns", "resolve/tunnel", "e2e/dnstt"],
  "steps": [
    {
      "name": "ping",
      "tested": 10000,
      "passed": 9200,
      "failed": 800,
      "duration_secs": 15.1
    }
  ],
  "passed": [
    {
      "ip": "1.1.1.1",
      "metrics": {
        "ping_ms": 4.2,
        "resolve_ms": 15.3,
        "edns_max": 1232,
        "e2e_ms": 3200.5
      }
    }
  ],
  "failed": [
    {"ip": "9.9.9.9"}
  ]
}
```

<div dir="rtl">

اگر اسکن را با Ctrl+C متوقف کنید، نتایج تا همان لحظه با `"interrupted": true` ذخیره می‌شود. resolverهایی که بعضی مراحل را پاس کرده‌اند ولی تا آخر تست نشده‌اند زیر `partial` می‌آیند، نه زیر `passed`. دستور `scan --resume` آن‌ها را دوباره تست می‌کند.

---

## ❓ سؤالات متداول

**رایگان است؟ آیا به سرور نیاز دارم؟**
خود findns رایگان است و برای پیدا کردن resolver سالم به چیز دیگری نیاز ندارید. ولی برای استفاده از resolver در تانل، به یک سرور شخصی خارج از شبکه محدود نیاز دارید که DNSTT، VayDNS یا Slipstream روی آن اجرا شود، و یک دامنه که به آن سرور وصل باشد. [dnstm-setup](https://github.com/SamNet-dev/dnstm-setup) سرور را قدم به قدم نصب می‌کند. تنظیم دامنه در [GUIDE.md](GUIDE.md#tunnel-domain) توضیح داده شده است.

**یک resolver چه مدت کار می‌کند؟**
کسی نمی‌تواند زمان مشخصی قول بدهد: به resolver، اینترنت شما و فیلترینگ بستگی دارد و findns آن را اندازه نگرفته است. از نتایج چند resolver نگه دارید، نه فقط اولی. وقتی تانل کند یا قطع شد، لیست خود را دوباره تست کنید و آن‌هایی را که پاس می‌شوند نگه دارید:

</div>

```bash
findns scan -i results.json -o today.json --domain t.example.com --pubkey <hex-pubkey>
```

<div dir="rtl">

**با MasterDnsVPN کار می‌کند؟**
برای پیدا کردن resolver بله: `findns scan --domain <your-domain>` بررسی می‌کند که resolver به سرور شما می‌رسد. آی‌پی‌های `results_ips.txt` را در لیست resolverهای کلاینت MasterDnsVPN بگذارید؛ خود آن کلاینت سرعت و سایز بسته‌ها را تست می‌کند. findns برای آن تست e2e ندارد.

---

## 🙏 تقدیر

این پروژه با الهام از [net2share/dnst-scanner](https://github.com/net2share/dnst-scanner) ساخته شده و با پشتیبانی DoH، بررسی NXDOMAIN/EDNS، پایپلاین اسکن، رابط کاربری ترمینال، رفع مشکلات چندسکویی و CI بازسازی و گسترش یافته است.

---

## 🔗 پروژه‌های مرتبط

| پروژه | توضیح |
|-------|-------|
| [dnstm](https://github.com/net2share/dnstm) | مدیریت تانل DNS (سرور) |
| [dnstm-setup](https://github.com/SamNet-dev/dnstm-setup) | ویزارد نصب تعاملی dnstm |
| [ir-resolvers](https://github.com/net2share/ir-resolvers) | لیست resolverهای محلی (7,800+ IP) |
| [dnstt](https://www.bamsoftware.com/software/dnstt/) | تانل DNS با پشتیبانی DoH/DoT |
| [VayDNS](https://github.com/net2share/vaydns) | تانل DNS بر پایه dnstt |
| [slipstream-rust](https://github.com/Mygod/slipstream-rust) | تانل DNS مبتنی بر QUIC (توسعه آن متوقف شده) |

---

## 📖 راهنمای کامل فارسی

برای راهنمای جامع فارسی شامل تمام دستورات، فلگ‌ها و سناریوها، فایل [GUIDE.md](GUIDE.md) را ببینید.

---

## 💖 حمایت مالی

اگر این پروژه به شما کمک کرد، از توسعه آن حمایت کنید: [samnet.dev/donate](https://www.samnet.dev/donate/)

---

## 📜 لایسنس

MIT

</div>
