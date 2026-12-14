"""IP geolocation with local caching and terminal world map renderer."""

from __future__ import annotations

import asyncio
import json
import socket
import time
from pathlib import Path
from typing import Any

import requests

from netscan.config import Config
from netscan.core.models import GeoIPResult

_CACHE_TTL_SECONDS = 86400  # 24 hours

# Compact 40x14 world map silhouette for crisp terminal rendering
_WORLD_MAP_ROWS = [
    "   ..----..             ..---....       ",
    "  /        \\   ..     /          \\..    ",
    "  \\   NA    | /  \\   /   EUROPE     \\   ",
    "   \\       /  |  |  |  .----.  ASIA  \\  ",
    "    \\..   |    --   | /      \\       |  ",
    "       \\  |         |/ AFRICA \\     /   ",
    "        \\ \\         |          |  ./    ",
    "         | \\.       \\         /  /      ",
    "          \\  \\       \\       /   ..     ",
    "           |SA\\       \\     /   /  \\    ",
    "           |   |       \\   /   | AU |   ",
    "           |  /         \\_/     \\__/    ",
    "           | /                          ",
    "            '                           ",
]


def render_world_map(lat: float | None, lon: float | None, label: str = "") -> str:
    """Render an ASCII world map with a highlighted coordinate marker."""
    grid = [list(row) for row in _WORLD_MAP_ROWS]
    height = len(grid)
    width = len(grid[0])

    if lat is not None and lon is not None:
        x = int(round((lon + 180.0) / 360.0 * (width - 1)))
        y = int(round((90.0 - lat) / 180.0 * (height - 1)))
        x = max(0, min(width - 1, x))
        y = max(0, min(height - 1, y))
        grid[y][x] = "◉"

    lines = ["".join(r) for r in grid]
    if lat is not None and lon is not None:
        coord_str = f"  ◉ {label} ({lat:.4f}°, {lon:.4f}°)" if label else f"  ◉ ({lat:.4f}°, {lon:.4f}°)"
        lines.append(coord_str)
    return "\n".join(lines)


def _cache_path() -> Path:
    Config.CACHE_DIR.mkdir(parents=True, exist_ok=True)
    return Config.CACHE_DIR / "geoip_cache.json"


def _load_cache() -> dict[str, Any]:
    path = _cache_path()
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_cache(cache: dict[str, Any]) -> None:
    try:
        _cache_path().write_text(json.dumps(cache, indent=2), encoding="utf-8")
    except Exception:
        pass


def _lookup_sync(target: str, timeout: float = 5.0) -> GeoIPResult:
    query = target.strip()
    try:
        ip = socket.gethostbyname(query)
    except Exception as exc:
        return GeoIPResult(query=query, error=f"Could not resolve '{query}': {exc}")

    cache = _load_cache()
    entry = cache.get(ip)
    if entry and (time.time() - entry.get("_ts", 0)) < _CACHE_TTL_SECONDS:
        data = dict(entry)
        data.pop("_ts", None)
        data["query"] = query
        data["cached"] = True
        return GeoIPResult(**data)

    # Try ip-api.com first
    try:
        url = Config.GEOIP_APIS[0].format(ip=ip)
        resp = requests.get(url, timeout=timeout)
        if resp.status_code == 200:
            j = resp.json()
            if j.get("status") == "success":
                res = GeoIPResult(
                    query=query,
                    ip=j.get("query", ip),
                    country=j.get("country", ""),
                    country_code=j.get("countryCode", ""),
                    region=j.get("regionName", ""),
                    city=j.get("city", ""),
                    postal=j.get("zip", ""),
                    lat=j.get("lat"),
                    lon=j.get("lon"),
                    timezone=j.get("timezone", ""),
                    isp=j.get("isp", ""),
                    org=j.get("org", ""),
                    asn=j.get("as", ""),
                    reverse_dns=j.get("reverse", ""),
                    is_mobile=bool(j.get("mobile", False)),
                    is_proxy=bool(j.get("proxy", False)),
                    is_hosting=bool(j.get("hosting", False)),
                )
                cached_dict = res.to_dict()
                cached_dict["_ts"] = time.time()
                cache[ip] = cached_dict
                _save_cache(cache)
                return res
    except Exception:
        pass

    # Fallback: ipinfo.io
    try:
        url = Config.GEOIP_APIS[1].format(ip=ip)
        resp = requests.get(url, timeout=timeout)
        if resp.status_code == 200:
            j = resp.json()
            lat, lon = None, None
            if j.get("loc") and "," in j["loc"]:
                parts = j["loc"].split(",", 1)
                lat, lon = float(parts[0]), float(parts[1])
            res = GeoIPResult(
                query=query,
                ip=j.get("ip", ip),
                country=j.get("country", ""),
                country_code=j.get("country", ""),
                region=j.get("region", ""),
                city=j.get("city", ""),
                postal=j.get("postal", ""),
                lat=lat,
                lon=lon,
                timezone=j.get("timezone", ""),
                isp=j.get("org", ""),
                org=j.get("org", ""),
                reverse_dns=j.get("hostname", ""),
            )
            cached_dict = res.to_dict()
            cached_dict["_ts"] = time.time()
            cache[ip] = cached_dict
            _save_cache(cache)
            return res
    except Exception as exc:
        return GeoIPResult(query=query, ip=ip, error=f"Geolocation API lookup failed: {exc}")

    return GeoIPResult(query=query, ip=ip, error="Geolocation unavailable (private IP or API limit).")


async def lookup_geoip(target: str, timeout: float = 5.0) -> GeoIPResult:
    """Resolve IP geolocation asynchronously."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _lookup_sync, target, timeout)
