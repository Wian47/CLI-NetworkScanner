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

MARKER = "◉"
_LAND: tuple[bytes, int] | None = None


def _land() -> tuple[bytes, int]:
    global _LAND
    if _LAND is None:
        import base64
        import zlib

        from netscan.core import worldmask

        _LAND = (zlib.decompress(base64.b64decode("".join(worldmask.DATA))), (worldmask.WIDTH + 7) // 8)
    return _LAND


def map_bounds() -> tuple[float, float]:
    """Top and bottom latitudes covered by the map."""
    from netscan.core import worldmask

    return float(worldmask.TOP), float(worldmask.BOTTOM)


def map_size_for(width: int, height: int) -> tuple[int, int]:
    """Largest map, in terminal cells, that keeps true proportions inside width x height.

    Each cell holds two vertically stacked square pixels (a half block).
    """
    from netscan.core import worldmask

    ratio = worldmask.WIDTH / worldmask.HEIGHT
    w = max(12, width)
    h = max(3, round(w / ratio / 2))
    if h > height:
        h = max(3, height)
        w = max(12, round(h * 2 * ratio))
    return w, h


def land_pixels(px_w: int, px_h: int) -> list[list[bool]]:
    """Downsample the land mask to px_w x px_h pixels (True = land)."""
    from netscan.core import worldmask

    data, stride = _land()
    sx, sy = worldmask.WIDTH / px_w, worldmask.HEIGHT / px_h
    grid: list[list[bool]] = []
    for py in range(px_h):
        y0 = int(py * sy)
        y1 = max(y0 + 1, int((py + 1) * sy))
        row = []
        for px in range(px_w):
            x0 = int(px * sx)
            x1 = max(x0 + 1, int((px + 1) * sx))
            hits = total = 0
            for yy in range(y0, y1):
                base = yy * stride
                for xx in range(x0, x1):
                    total += 1
                    if data[base + xx // 8] & (0x80 >> (xx % 8)):
                        hits += 1
            row.append(hits * 3 >= total)  # at least a third land keeps islands
        grid.append(row)
    return grid


def pin_pixel(lat: float, lon: float, px_w: int, px_h: int) -> tuple[int, int]:
    top, bottom = map_bounds()
    x = int((lon + 180.0) / 360.0 * px_w)
    y = int((top - lat) / (top - bottom) * px_h)
    return max(0, min(px_w - 1, x)), max(0, min(px_h - 1, y))


def render_world_map(
    lat: float | None,
    lon: float | None,
    label: str = "",
    width: int = 72,
    height: int = 18,
) -> str:
    """Plain-text half-block world map with MARKER at lat/lon (for the CLI)."""
    w, h = map_size_for(width, height)
    px = land_pixels(w, h * 2)
    pin = pin_pixel(lat, lon, w, h * 2) if lat is not None and lon is not None else None
    glyph = {(False, False): " ", (True, False): "▀", (False, True): "▄", (True, True): "█"}
    lines = []
    for cy in range(h):
        row = []
        for cx in range(w):
            if pin and pin[0] == cx and pin[1] // 2 == cy:
                row.append(MARKER)
            else:
                row.append(glyph[(px[cy * 2][cx], px[cy * 2 + 1][cx])])
        lines.append("".join(row).rstrip())
    if pin:
        where = f"{label}  " if label else ""
        lines.append(f"{MARKER} {where}{lat:.2f}, {lon:.2f}")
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
