"""Local interface inspection, public IP lookup, and live bandwidth sampling."""

from __future__ import annotations

import asyncio
import platform
import socket
import time
from typing import Any

import psutil
import requests

from netscan.core.models import BandwidthSample, InterfaceInfo


def format_bytes(num_bytes: float) -> str:
    """Human-readable byte formatter (e.g. 1.42 MB)."""
    val = float(max(0.0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.2f} TB"


def format_rate(bps: float) -> str:
    """Human-readable bytes/sec formatter (e.g. 420.5 KB/s)."""
    return f"{format_bytes(bps)}/s"


def get_primary_local_ip() -> str:
    """Return the primary outbound local IPv4 address without sending packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return str(s.getsockname()[0])
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"


def get_system_summary() -> dict[str, str]:
    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "python": platform.python_version(),
        "local_ip": get_primary_local_ip(),
    }


def get_interfaces() -> list[InterfaceInfo]:
    """Collect detailed status, addresses, and IO counters for all network interfaces."""
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    counters = psutil.net_io_counters(pernic=True)

    interfaces: list[InterfaceInfo] = []
    for name, addr_list in addrs.items():
        ipv4 = ""
        netmask = ""
        ipv6 = ""
        mac = ""
        for a in addr_list:
            if a.family == socket.AF_INET:
                ipv4 = a.address or ""
                netmask = a.netmask or ""
            elif a.family == socket.AF_INET6:
                if not ipv6:
                    ipv6 = (a.address or "").split("%")[0]
            elif getattr(psutil, "AF_LINK", None) == a.family or str(a.family).endswith("AF_PACKET"):
                mac = a.address or ""

        st = stats.get(name)
        io = counters.get(name)
        interfaces.append(
            InterfaceInfo(
                name=name,
                is_up=bool(st.isup) if st else False,
                ipv4=ipv4,
                netmask=netmask,
                ipv6=ipv6,
                mac=mac,
                speed_mbps=int(st.speed) if st else 0,
                mtu=int(st.mtu) if st else 0,
                bytes_sent=int(io.bytes_sent) if io else 0,
                bytes_recv=int(io.bytes_recv) if io else 0,
                packets_sent=int(io.packets_sent) if io else 0,
                packets_recv=int(io.packets_recv) if io else 0,
                errin=int(io.errin) if io else 0,
                errout=int(io.errout) if io else 0,
            )
        )
    interfaces.sort(key=lambda i: (not i.is_up, i.name == "lo", i.name))
    return interfaces


def _fetch_public_ip_sync(timeout: float = 4.0) -> dict[str, Any]:
    endpoints = [
        ("https://ipinfo.io/json", "ipinfo"),
        ("https://api.ipify.org?format=json", "ipify"),
    ]
    for url, kind in endpoints:
        try:
            resp = requests.get(url, timeout=timeout)
            if resp.status_code == 200:
                j = resp.json()
                if kind == "ipinfo":
                    return {
                        "ip": j.get("ip", ""),
                        "city": j.get("city", ""),
                        "region": j.get("region", ""),
                        "country": j.get("country", ""),
                        "org": j.get("org", ""),
                        "timezone": j.get("timezone", ""),
                    }
                return {"ip": j.get("ip", "")}
        except Exception:
            continue
    return {"ip": "Unavailable", "error": "Could not reach public IP service"}


async def get_public_ip(timeout: float = 4.0) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _fetch_public_ip_sync, timeout)


class BandwidthSampler:
    """Stateful real-time bandwidth sampler using psutil IO counters."""

    def __init__(self) -> None:
        self._last_time: float | None = None
        self._last_io: dict[str, Any] = {}

    def sample(self, interface: str = "ALL") -> BandwidthSample:
        now = time.monotonic()
        pernic = psutil.net_io_counters(pernic=True)
        if interface != "ALL" and interface in pernic:
            cur = pernic[interface]
            rx_bytes, tx_bytes = cur.bytes_recv, cur.bytes_sent
            rx_pkts, tx_pkts = cur.packets_recv, cur.packets_sent
        else:
            tot = psutil.net_io_counters()
            rx_bytes, tx_bytes = tot.bytes_recv, tot.bytes_sent
            rx_pkts, tx_pkts = tot.packets_recv, tot.packets_sent

        prev = self._last_io.get(interface)
        if prev is None or self._last_time is None:
            rx_bps = tx_bps = rx_pps = tx_pps = 0.0
        else:
            dt = max(0.05, now - prev[0])
            rx_bps = max(0.0, (rx_bytes - prev[1]) / dt)
            tx_bps = max(0.0, (tx_bytes - prev[2]) / dt)
            rx_pps = max(0.0, (rx_pkts - prev[3]) / dt)
            tx_pps = max(0.0, (tx_pkts - prev[4]) / dt)

        self._last_time = now
        self._last_io[interface] = (now, rx_bytes, tx_bytes, rx_pkts, tx_pkts)
        return BandwidthSample(
            interface=interface,
            rx_bps=rx_bps,
            tx_bps=tx_bps,
            total_rx_bytes=rx_bytes,
            total_tx_bytes=tx_bytes,
            rx_pps=rx_pps,
            tx_pps=tx_pps,
        )
