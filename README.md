<h1 align="center">◈ NetworkScan Pro v2.0</h1>

<p align="center">
  <strong>A full-featured Terminal UI (TUI) & CLI Network Operations Center</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10+-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/UI-Textual%20TUI-cyan.svg" alt="Textual TUI">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg" alt="Platform">
  <img src="https://img.shields.io/badge/version-2.0.0-emerald.svg" alt="Version 2.0.0">
</p>

---

## ✨ What's New in v2.0

NetworkScan Pro has been rebuilt from the ground up with a **clean async engine architecture (`netscan.core`)** and a **full interactive Textual TUI (`netscan.tui`)** with mouse & keyboard support, live sparklines, command palette, theme switcher, and SQLite scan history.

### 🖥️ 10 Interactive TUI Workspaces

| Key | Workspace | Capabilities |
|-----|-----------|--------------|
| `1` | **Dashboard Command Center** | Live local/public IP cards, real-time dual RX/TX sparklines, Quick Target Launcher, active interfaces, recent scans |
| `2` | **Port & Vulnerability Scanner** | High-speed `asyncio` TCP scanner, presets (`Common`, `Web`, `Databases`, `Top 100`, custom), live banner grabbing, CVE/misconfiguration risk inspector |
| `3` | **Live Ping & Jitter Monitor** | Real-time RTT sparkline, continuous mode, packet loss, min/avg/max/jitter cards, TCP fallback when ICMP is blocked |
| `4` | **Visual Traceroute** | Live hop-by-hop table, reverse DNS, ASCII latency bars, hop latency profile sparkline |
| `5` | **DNS Suite & Benchmark** | Query `ALL`, `A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, `SOA`, `CAA`, `PTR`, custom nameservers, and public DNS resolver speed benchmark |
| `6` | **SSL / TLS Inspector** | Certificate chain verification, cipher & protocol audit, expiry countdown, SANs list, and automated `A+`–`F` security grading |
| `7` | **LAN Device Discovery** | Auto-detected local subnet sweep, ARP MAC & OUI vendor lookup, one-click handoff to Port Scanner |
| `8` | **Real-Time Bandwidth Monitor** | Per-interface live RX/TX throughput, peak tracking, dual live sparklines, packet & error counters |
| `9` | **GeoIP & World Map** | IP geolocation, ASN/ISP intelligence, proxy/hosting flags, and terminal world map pinpoint |
| `0` | **Scan History & Exporter** | Searchable SQLite history browser with one-click export to **JSON**, **Markdown**, and **CSV** |

### ⌨️ Global Shortcuts

- `1`–`9`, `0` — Switch workspace views
- `Ctrl+P` — Command Palette (fuzzy search views, actions, and themes)
- `Ctrl+B` — Toggle left navigation sidebar
- `Ctrl+T` — Cycle color themes (`tokyo-night`, `dracula`, `nord`, `catppuccin-mocha`, `gruvbox`, `monokai`)
- `?` — Open Keyboard Shortcuts overlay
- `Ctrl+Q` — Quit

---

## 🚀 Installation

```bash
git clone https://github.com/Wian47/CLI-NetworkScanner.git
cd CLI-NetworkScanner
pip install -e .
```

### Launch the TUI

```bash
netscan
# or directly:
python networkscanner.py
# jump straight into a specific workspace:
netscan tui --view scanner
```

### Headless CLI Mode (for scripting & automation)

All diagnostic engines are also available as fast headless CLI subcommands with optional `--json` output:

```bash
netscan scan 127.0.0.1 --ports 22,80,443
netscan ping 1.1.1.1 --count 4
netscan trace cloudflare.com --max-hops 15
netscan dns github.com --type ALL
netscan ssl github.com
netscan geoip 8.8.8.8
netscan discover --network 192.168.1.0/24
netscan netinfo --type local
netscan --json check
```

---

## 🧪 Running Tests

```bash
pytest
```

---

## 📄 License

MIT License — see [LICENSE](LICENSE).
