"""Async LAN device discovery with subnet auto-detection, ARP parsing, and OUI vendor lookup."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import shutil
import socket
import time
from collections.abc import Callable

import psutil

from netscan.core.models import DiscoveredDevice
from netscan.core.ping import ping_once

# Common OUI prefixes for offline MAC vendor identification
OUI_VENDORS: dict[str, str] = {
    "00:0C:29": "VMware", "00:50:56": "VMware", "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM", "00:15:5D": "Microsoft Hyper-V", "02:42:AC": "Docker",
    "DC:A6:32": "Raspberry Pi", "B8:27:EB": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi", "D8:3A:DD": "Raspberry Pi",
    "00:1A:2B": "Ayecom", "3C:22:FB": "Apple", "A4:83:E7": "Apple", "F0:18:98": "Apple",
    "AC:DE:48": "Apple", "00:03:93": "Apple", "14:7D:DA": "Apple",
    "00:1B:63": "Apple", "70:56:81": "Apple",
    "00:1E:C9": "Dell", "18:03:73": "Dell", "F8:BC:12": "Dell",
    "00:1D:09": "Dell", "3C:D9:2B": "HP", "00:17:A4": "HP",
    "00:1A:A0": "Dell", "B4:2E:99": "Giga-Byte", "D8:BB:C1": "Micro-Star",
    "00:1B:21": "Intel", "3C:A9:F4": "Intel", "8C:8D:28": "Intel", "A4:34:D9": "Intel",
    "00:0E:C6": "ASIX", "00:E0:4C": "Realtek", "50:3E:AA": "TP-Link",
    "C0:25:E9": "TP-Link", "98:DA:C4": "TP-Link", "B0:BE:76": "TP-Link",
    "00:14:BF": "Linksys", "20:AA:4B": "Linksys", "00:1F:33": "Netgear",
    "A0:40:A0": "Netgear", "04:D9:F5": "ASUS", "2C:FD:A1": "ASUS",
    "74:83:C2": "Ubiquiti", "FC:EC:DA": "Ubiquiti", "F0:9F:C2": "Ubiquiti",
    "00:18:0A": "Cisco Meraki", "00:1B:D5": "Cisco", "00:26:0B": "Cisco",
    "34:CE:00": "Xiaomi", "28:6C:07": "Xiaomi", "7C:2F:80": "Samsung",
    "8C:F5:A3": "Samsung", "B4:79:A7": "Samsung", "E4:F0:42": "Google",
    "F4:F5:D8": "Google", "30:FD:38": "Google", "18:B4:30": "Nest",
    "FC:65:DE": "Amazon", "44:65:0D": "Amazon", "A0:02:DC": "Amazon",
    "00:04:4B": "NVIDIA", "48:B0:2D": "NVIDIA", "B8:AC:6F": "Dell",
    "00:11:32": "Synology", "00:08:9B": "QNAP",
}

_ARP_LINE_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3}).*?([0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2})",
    re.I,
)


def lookup_vendor(mac: str) -> str:
    if not mac:
        return "Unknown"
    norm = mac.upper().replace("-", ":")
    prefix = norm[:8]
    return OUI_VENDORS.get(prefix, "Unknown")


def detect_local_subnets() -> list[str]:
    """Return candidate local IPv4 CIDR subnets from active non-loopback interfaces."""
    subnets: list[str] = []
    stats = psutil.net_if_stats()
    for iface, addrs in psutil.net_if_addrs().items():
        st = stats.get(iface)
        if st and not st.isup:
            continue
        for addr in addrs:
            if addr.family == socket.AF_INET and addr.address and not addr.address.startswith("127."):
                if addr.address.startswith("169.254."):
                    continue
                mask = addr.netmask or "255.255.255.0"
                try:
                    net = ipaddress.IPv4Network(f"{addr.address}/{mask}", strict=False)
                    # Cap huge private nets like /16 to /24 around the local IP for fast discovery
                    if net.prefixlen < 24:
                        net = ipaddress.IPv4Network(f"{addr.address}/24", strict=False)
                    cidr = str(net)
                    if cidr not in subnets:
                        subnets.append(cidr)
                except ValueError:
                    continue
    return subnets or ["127.0.0.0/30"]


async def _read_arp_table() -> dict[str, str]:
    """Read OS ARP cache mapping IP -> MAC address."""
    mapping: dict[str, str] = {}
    cmd = None
    if shutil.which("ip"):
        cmd = ["ip", "neigh"]
    elif shutil.which("arp"):
        cmd = ["arp", "-a"]
    if not cmd:
        return mapping
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=3.0)
        text = (out_b or b"").decode("utf-8", errors="replace")
        for line in text.splitlines():
            m = _ARP_LINE_RE.search(line)
            if m:
                ip, mac = m.group(1), m.group(2).upper().replace("-", ":")
                if mac != "FF:FF:FF:FF:FF:FF" and mac != "00:00:00:00:00:00":
                    mapping[ip] = mac
    except Exception:
        pass
    return mapping


async def _resolve_hostname(ip: str) -> str:
    loop = asyncio.get_running_loop()
    try:
        host, _, _ = await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, ip), timeout=0.8)
        return host
    except Exception:
        return ""


async def discover_devices(
    network_cidr: str,
    *,
    concurrency: int = 64,
    timeout: float = 1.0,
    on_progress: Callable[[int, int, DiscoveredDevice | None], None] | None = None,
    cancel_event: asyncio.Event | None = None,
) -> list[DiscoveredDevice]:
    """Discover active hosts on an IPv4 CIDR subnet asynchronously."""
    net = ipaddress.IPv4Network(network_cidr.strip(), strict=False)
    hosts = [str(ip) for ip in net.hosts()]
    if not hosts:
        hosts = [str(net.network_address)]

    sem = asyncio.Semaphore(max(1, concurrency))
    found: list[DiscoveredDevice] = []
    completed = 0
    total = len(hosts)

    async def probe(ip: str) -> None:
        nonlocal completed
        if cancel_event and cancel_event.is_set():
            return
        async with sem:
            if cancel_event and cancel_event.is_set():
                return
            device: DiscoveredDevice | None = None
            sample = await ping_once(ip, seq=1, timeout=timeout)
            if sample.success:
                hostname = await _resolve_hostname(ip)
                device = DiscoveredDevice(
                    ip=ip,
                    hostname=hostname,
                    rtt_ms=sample.rtt_ms,
                    method=sample.method,
                )
                found.append(device)
            completed += 1
            if on_progress:
                on_progress(completed, total, device)

    await asyncio.gather(*(probe(ip) for ip in hosts), return_exceptions=True)

    # Enrich discovered devices with ARP MAC addresses & vendors
    arp = await _read_arp_table()
    for dev in found:
        if dev.ip in arp:
            dev.mac = arp[dev.ip]
            dev.vendor = lookup_vendor(dev.mac)

    found.sort(key=lambda d: ipaddress.IPv4Address(d.ip))
    return found
