"""Centralized configuration for NetworkScan Pro."""

from __future__ import annotations

import os
from pathlib import Path


class Config:
    """Application defaults and directory paths."""

    APP_NAME = "NetworkScan Pro"
    DATA_DIR = Path("data")
    REPORTS_DIR = Path("reports")
    CACHE_DIR = Path.home() / ".cache" / "networkscan"
    DB_FILE = DATA_DIR / "scan_history.db"

    DEFAULT_TIMEOUT = 1.5
    DEFAULT_CONCURRENCY = 100
    DEFAULT_PING_COUNT = 4
    DEFAULT_MAX_HOPS = 20
    DEFAULT_PORT = 443

    PORT_PRESETS: dict[str, list[int]] = {
        "Common (20)": [
            21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
            443, 445, 993, 995, 1433, 3306, 3389, 5432, 8080, 8443,
        ],
        "Web (12)": [80, 443, 3000, 3001, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000],
        "Databases (10)": [1433, 1521, 3306, 5432, 5984, 6379, 7474, 9042, 9200, 27017],
        "Top 100": [
            7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111,
            113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465,
            513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
            1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
            2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009,
            5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001,
            6379, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999,
            10000, 27017, 32768, 49152, 49153, 49154, 49155,
        ],
    }

    COMMON_PORTS = PORT_PRESETS["Common (20)"]

    DNS_RESOLVERS: list[tuple[str, str]] = [
        ("Cloudflare", "1.1.1.1"),
        ("Google", "8.8.8.8"),
        ("Quad9", "9.9.9.9"),
        ("OpenDNS", "208.67.222.222"),
    ]

    GEOIP_APIS = [
        "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query",
        "https://ipinfo.io/{ip}/json",
    ]

    @classmethod
    def ensure_dirs(cls) -> None:
        cls.DATA_DIR.mkdir(parents=True, exist_ok=True)
        cls.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        cls.CACHE_DIR.mkdir(parents=True, exist_ok=True)

    @classmethod
    def get_db_path(cls) -> Path:
        cls.DATA_DIR.mkdir(parents=True, exist_ok=True)
        return cls.DB_FILE


if os.environ.get("NETSCAN_TIMEOUT"):
    try:
        Config.DEFAULT_TIMEOUT = float(os.environ["NETSCAN_TIMEOUT"])
    except ValueError:
        pass

if os.environ.get("NETSCAN_CONCURRENCY"):
    try:
        Config.DEFAULT_CONCURRENCY = int(os.environ["NETSCAN_CONCURRENCY"])
    except ValueError:
        pass
