"""Cross-platform async ping engine with real-time sample streaming and TCP fallback."""

from __future__ import annotations

import asyncio
import platform
import re
import shutil
import socket
import statistics
import time
from collections.abc import Callable

from netscan.core.models import PingSample, PingSummary

_RTT_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.I)
_TTL_RE = re.compile(r"ttl[=:]\s*(\d+)", re.I)


def _build_single_ping_cmd(target: str, timeout: float) -> list[str]:
    system = platform.system().lower()
    timeout_sec = max(1, int(round(timeout)))
    if system == "windows":
        return ["ping", "-n", "1", "-w", str(int(timeout * 1000)), target]
    if system == "darwin":
        return ["ping", "-c", "1", "-W", str(int(timeout * 1000)), target]
    # Linux / BSD
    return ["ping", "-c", "1", "-W", str(timeout_sec), target]


async def ping_once(target: str, seq: int, timeout: float = 2.0) -> PingSample:
    """Send a single ICMP ping via system ping, falling back to TCP connect ping if unavailable."""
    if shutil.which("ping"):
        cmd = _build_single_ping_cmd(target, timeout)
        t0 = time.perf_counter()
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout + 2.0)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            out = (stdout_b or b"").decode("utf-8", errors="replace")
            if proc.returncode == 0:
                rtt_m = _RTT_RE.search(out)
                ttl_m = _TTL_RE.search(out)
                rtt = float(rtt_m.group(1)) if rtt_m else elapsed_ms
                ttl = int(ttl_m.group(1)) if ttl_m else None
                return PingSample(seq=seq, success=True, rtt_ms=rtt, ttl=ttl, method="icmp")
            err_text = (stderr_b or b"").decode("utf-8", errors="replace").strip()
            return PingSample(seq=seq, success=False, method="icmp", error=err_text or "Request timed out")
        except asyncio.TimeoutError:
            return PingSample(seq=seq, success=False, method="icmp", error="Timed out")
        except Exception:
            pass

    # Fallback: TCP connect ping on port 443 / 80
    for port in (443, 80):
        t0 = time.perf_counter()
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(target, port), timeout=timeout)
            rtt = (time.perf_counter() - t0) * 1000.0
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return PingSample(seq=seq, success=True, rtt_ms=rtt, method=f"tcp:{port}")
        except ConnectionRefusedError:
            # Host replied with RST -> host IS reachable!
            rtt = (time.perf_counter() - t0) * 1000.0
            return PingSample(seq=seq, success=True, rtt_ms=rtt, method=f"tcp-rst:{port}")
        except Exception:
            continue
    return PingSample(seq=seq, success=False, method="tcp", error="Unreachable")


async def run_ping(
    target: str,
    *,
    count: int = 4,
    interval: float = 0.8,
    timeout: float = 2.0,
    continuous: bool = False,
    on_sample: Callable[[PingSample, PingSummary], None] | None = None,
    cancel_event: asyncio.Event | None = None,
) -> PingSummary:
    """Ping a host repeatedly, streaming each sample and running stats."""
    try:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(target, None, family=socket.AF_INET)
        resolved_ip = str(infos[0][4][0])
    except Exception as exc:
        return PingSummary(
            target=target,
            resolved_ip="",
            sent=0,
            received=0,
            loss_pct=100.0,
            error=f"Could not resolve '{target}': {exc}",
        )

    samples: list[PingSample] = []
    seq = 0

    while True:
        if cancel_event and cancel_event.is_set():
            break
        if not continuous and seq >= count:
            break
        seq += 1
        sample = await ping_once(resolved_ip, seq=seq, timeout=timeout)
        samples.append(sample)
        summary = _build_summary(target, resolved_ip, samples)
        if on_sample:
            on_sample(sample, summary)
        if not continuous and seq >= count:
            break
        if cancel_event and cancel_event.is_set():
            break
        await asyncio.sleep(max(0.1, interval))

    return _build_summary(target, resolved_ip, samples)


def _build_summary(target: str, resolved_ip: str, samples: list[PingSample]) -> PingSummary:
    sent = len(samples)
    rtts = [s.rtt_ms for s in samples if s.success and s.rtt_ms is not None]
    received = len(rtts)
    loss_pct = ((sent - received) / sent * 100.0) if sent > 0 else 100.0

    min_ms = min(rtts) if rtts else None
    avg_ms = statistics.mean(rtts) if rtts else None
    max_ms = max(rtts) if rtts else None
    jitter_ms: float | None = None
    if len(rtts) >= 2:
        diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
        jitter_ms = statistics.mean(diffs)

    return PingSummary(
        target=target,
        resolved_ip=resolved_ip,
        sent=sent,
        received=received,
        loss_pct=loss_pct,
        min_ms=min_ms,
        avg_ms=avg_ms,
        max_ms=max_ms,
        jitter_ms=jitter_ms,
        samples=list(samples),
    )
