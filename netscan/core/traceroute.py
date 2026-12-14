"""Cross-platform async traceroute engine with live hop streaming."""

from __future__ import annotations

import asyncio
import platform
import re
import shutil
import socket
import time
from collections.abc import Callable

from netscan.core.models import TraceHop, TraceSummary

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_RTT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*ms", re.I)
_HOP_START_RE = re.compile(r"^\s*(\d+)\s+(.*)$")


async def _reverse_dns(ip: str) -> str:
    if not ip or ip == "*":
        return "*"
    loop = asyncio.get_running_loop()
    try:
        host, _, _ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, ip),
            timeout=1.0,
        )
        return host
    except Exception:
        return ip


def _parse_hop_line(line: str) -> TraceHop | None:
    m = _HOP_START_RE.match(line)
    if not m:
        return None
    hop_num = int(m.group(1))
    rest = m.group(2).strip()
    if not rest:
        return None

    rtts = [float(x) for x in _RTT_RE.findall(rest)]
    ip_m = _IP_RE.search(rest)
    if not ip_m:
        if "*" in rest or "timed out" in rest.lower():
            return TraceHop(hop=hop_num, ip="*", hostname="*", rtt_ms=None, timed_out=True)
        return None

    ip = ip_m.group(1)
    # Extract hostname if present before (ip)
    hostname = ip
    paren_m = re.search(r"([a-zA-Z0-9._-]+)\s+\(" + re.escape(ip) + r"\)", rest)
    if paren_m:
        hostname = paren_m.group(1)

    avg_rtt = sum(rtts) / len(rtts) if rtts else None
    return TraceHop(
        hop=hop_num,
        ip=ip,
        hostname=hostname,
        rtt_ms=avg_rtt,
        rtts_ms=rtts,
        timed_out=False,
    )


async def run_traceroute(
    target: str,
    *,
    max_hops: int = 20,
    timeout: float = 2.0,
    on_hop: Callable[[TraceHop], None] | None = None,
    cancel_event: asyncio.Event | None = None,
) -> TraceSummary:
    """Trace the network path to target, streaming hops as they arrive."""
    start = time.perf_counter()
    try:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(target, None, family=socket.AF_INET)
        resolved_ip = str(infos[0][4][0])
    except Exception as exc:
        return TraceSummary(
            target=target,
            resolved_ip="",
            max_hops=max_hops,
            error=f"Could not resolve '{target}': {exc}",
        )

    system = platform.system().lower()
    cmd: list[str] | None = None
    wait_sec = max(1, int(round(timeout)))

    if system == "windows" and shutil.which("tracert"):
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", str(int(timeout * 1000)), resolved_ip]
    elif shutil.which("traceroute"):
        if system == "darwin":
            cmd = ["traceroute", "-m", str(max_hops), "-w", str(wait_sec), "-q", "2", resolved_ip]
        else:
            cmd = ["traceroute", "-m", str(max_hops), "-w", str(wait_sec), "-q", "2", resolved_ip]
    elif shutil.which("tracepath"):
        cmd = ["tracepath", "-m", str(max_hops), resolved_ip]

    hops: list[TraceHop] = []
    reached = False

    if cmd:
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            assert proc.stdout is not None
            while True:
                if cancel_event and cancel_event.is_set():
                    proc.terminate()
                    break
                try:
                    raw_line = await asyncio.wait_for(proc.stdout.readline(), timeout=timeout + 3.0)
                except asyncio.TimeoutError:
                    proc.terminate()
                    break
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                hop = _parse_hop_line(line)
                if hop:
                    if hop.ip != "*" and hop.hostname == hop.ip:
                        hop.hostname = await _reverse_dns(hop.ip)
                    hops.append(hop)
                    if hop.ip == resolved_ip:
                        reached = True
                    if on_hop:
                        on_hop(hop)
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                proc.kill()
        except Exception as exc:
            return TraceSummary(
                target=target,
                resolved_ip=resolved_ip,
                max_hops=max_hops,
                hops=hops,
                reached=reached,
                duration_s=time.perf_counter() - start,
                error=str(exc),
            )
    else:
        # Fallback when no system traceroute binary is installed:
        # measure direct reachability to the destination as hop 1
        t0 = time.perf_counter()
        rtt_ms: float | None = None
        for port in (443, 80):
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(resolved_ip, port), timeout=timeout)
                rtt_ms = (time.perf_counter() - t0) * 1000.0
                w.close()
                try:
                    await w.wait_closed()
                except Exception:
                    pass
                reached = True
                break
            except ConnectionRefusedError:
                rtt_ms = (time.perf_counter() - t0) * 1000.0
                reached = True
                break
            except Exception:
                continue
        host = await _reverse_dns(resolved_ip)
        hop = TraceHop(
            hop=1,
            ip=resolved_ip if reached else "*",
            hostname=host if reached else "*",
            rtt_ms=rtt_ms,
            rtts_ms=[rtt_ms] if rtt_ms is not None else [],
            timed_out=not reached,
        )
        hops.append(hop)
        if on_hop:
            on_hop(hop)

    return TraceSummary(
        target=target,
        resolved_ip=resolved_ip,
        max_hops=max_hops,
        hops=hops,
        reached=reached,
        duration_s=time.perf_counter() - start,
    )
