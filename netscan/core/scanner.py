"""High-speed async TCP port scanner, banner grabber, and vulnerability analyzer."""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
import time
from collections.abc import Callable

from netscan.core.models import PortResult, PortScanSummary, VulnFinding

WELL_KNOWN_SERVICES: dict[int, str] = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http",
    110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp", 389: "ldap",
    443: "https", 445: "smb", 465: "smtps", 514: "syslog", 548: "afp",
    587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync", 990: "ftps",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 1723: "pptp",
    2049: "nfs", 2181: "zookeeper", 2375: "docker", 2376: "docker-tls",
    3000: "http-dev", 3128: "squid", 3306: "mysql", 3389: "rdp",
    5000: "http-alt", 5432: "postgresql", 5672: "amqp", 5900: "vnc",
    5984: "couchdb", 6379: "redis", 6443: "kubernetes-api", 7474: "neo4j",
    8000: "http-alt", 8008: "http-alt", 8080: "http-proxy", 8081: "http-alt",
    8443: "https-alt", 8888: "jupyter/http", 9000: "sonarqube/php-fpm",
    9042: "cassandra", 9090: "prometheus", 9200: "elasticsearch",
    9418: "git", 11211: "memcached", 27017: "mongodb",
}

INSECURE_PORT_RULES: dict[int, tuple[str, str, str, str]] = {
    21: (
        "MEDIUM",
        "Unencrypted FTP Service",
        "FTP transmits credentials and data in cleartext.",
        "Migrate to SFTP (SSH) or FTPS (TLS).",
    ),
    23: (
        "HIGH",
        "Cleartext Telnet Exposed",
        "Telnet transmits sessions and passwords without encryption.",
        "Disable Telnet and use SSHv2 instead.",
    ),
    445: (
        "HIGH",
        "SMB File Sharing Exposed",
        "Exposed SMB ports are frequent targets for ransomware and lateral movement.",
        "Restrict port 445 to trusted internal subnets via firewall.",
    ),
    2375: (
        "CRITICAL",
        "Unauthenticated Docker Daemon API",
        "Port 2375 typically exposes the Docker daemon over plaintext HTTP, allowing full host takeover.",
        "Disable TCP socket or enforce mutual TLS on port 2376.",
    ),
    3389: (
        "MEDIUM",
        "RDP Exposed",
        "Remote Desktop Protocol is frequently targeted by brute-force and credential-stuffing attacks.",
        "Place RDP behind a VPN or bastion with MFA and Network Level Authentication.",
    ),
    5900: (
        "HIGH",
        "VNC Remote Desktop Exposed",
        "VNC often uses weak authentication and unencrypted transport.",
        "Tunnel VNC over SSH or VPN.",
    ),
    6379: (
        "HIGH",
        "Redis Port Exposed",
        "Redis instances without ACL/password exposed on the network can lead to data theft or RCE.",
        "Bind Redis to 127.0.0.1 and require strong authentication.",
    ),
    9200: (
        "HIGH",
        "Elasticsearch HTTP API Exposed",
        "Unsecured Elasticsearch clusters can expose sensitive indices.",
        "Enable X-Pack security/TLS and restrict network access.",
    ),
    11211: (
        "HIGH",
        "Memcached Exposed",
        "Memcached has no authentication by default and can be abused for data leaks or amplification.",
        "Bind to localhost or isolate in a private VPC.",
    ),
    27017: (
        "HIGH",
        "MongoDB Port Exposed",
        "Directly exposed MongoDB instances are frequently targeted for extortion.",
        "Enable authentication and restrict access to application servers.",
    ),
}

BANNER_VULN_PATTERNS: list[tuple[re.Pattern[str], str, str, str, str, str]] = [
    (
        re.compile(r"OpenSSH[_\s]+([1-6]\.|7\.[0-6])", re.I),
        "HIGH",
        "Outdated OpenSSH Version",
        "Older OpenSSH releases (< 7.7) contain known user enumeration and auth issues.",
        "Upgrade OpenSSH to a current supported release.",
        "CVE-2018-15473",
    ),
    (
        re.compile(r"Apache/2\.(2\.|4\.([0-3]\d|4[0-9])\b)", re.I),
        "HIGH",
        "Outdated Apache HTTP Server",
        "Apache HTTP Server 2.2 or 2.4 < 2.4.50 has multiple critical vulnerabilities including path traversal.",
        "Upgrade Apache HTTP Server to 2.4.58+.",
        "CVE-2021-41773",
    ),
    (
        re.compile(r"nginx/1\.(1[0-7]|0?\d)\.", re.I),
        "MEDIUM",
        "Outdated nginx Version",
        "Legacy nginx versions are end-of-life and missing security patches.",
        "Upgrade nginx to the latest mainline or stable release.",
        "",
    ),
    (
        re.compile(r"vsftpd\s+2\.3\.4", re.I),
        "CRITICAL",
        "vsftpd 2.3.4 Backdoor",
        "vsftpd 2.3.4 was famously compromised with a remote shell backdoor.",
        "Immediately replace vsftpd with a clean, up-to-date version.",
        "CVE-2011-2523",
    ),
    (
        re.compile(r"PHP/[57]\.", re.I),
        "MEDIUM",
        "End-of-Life PHP Runtime Disclosed",
        "Banner discloses an EOL PHP 5.x or 7.x version.",
        "Upgrade to PHP 8.2+ and set expose_php = Off.",
        "",
    ),
    (
        re.compile(r"Microsoft-IIS/[5-8]\.", re.I),
        "MEDIUM",
        "Legacy Microsoft IIS Server",
        "Legacy IIS version disclosed in HTTP Server header.",
        "Upgrade Windows Server/IIS and remove version headers.",
        "",
    ),
]


def parse_ports(port_spec: str) -> list[int]:
    """Parse a port string like '80,443,8000-8010' into sorted unique valid ports."""
    ports: set[int] = set()
    for part in port_spec.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            start, end = int(bounds[0]), int(bounds[1])
            if start > end:
                start, end = end, start
            start = max(1, start)
            end = min(65535, end)
            ports.update(range(start, end + 1))
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


def guess_service(port: int, banner: str = "") -> str:
    b = banner.lower()
    if b.startswith("ssh-"):
        return "ssh"
    if "http/" in b or "server:" in b:
        return "https" if port in (443, 8443) else "http"
    if "smtp" in b or b.startswith("220 ") and "ftp" not in b:
        return "smtp"
    if "ftp" in b:
        return "ftp"
    if "mysql" in b or "mariadb" in b:
        return "mysql"
    if "redis" in b or "err wrong number" in b:
        return "redis"
    if port in WELL_KNOWN_SERVICES:
        return WELL_KNOWN_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def analyze_vulnerabilities(port: int, service: str, banner: str) -> list[VulnFinding]:
    findings: list[VulnFinding] = []
    if port in INSECURE_PORT_RULES:
        sev, title, desc, rec = INSECURE_PORT_RULES[port]
        findings.append(
            VulnFinding(
                port=port,
                service=service,
                severity=sev,
                title=title,
                description=desc,
                recommendation=rec,
            )
        )
    if banner:
        for pattern, sev, title, desc, rec, cve in BANNER_VULN_PATTERNS:
            if pattern.search(banner):
                findings.append(
                    VulnFinding(
                        port=port,
                        service=service,
                        severity=sev,
                        title=title,
                        description=desc,
                        recommendation=rec,
                        cve=cve,
                    )
                )
    return findings


async def _grab_banner(
    host: str,
    port: int,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    timeout: float,
) -> str:
    """Attempt lightweight protocol-appropriate banner grabbing."""
    http_ports = {80, 8000, 8008, 8080, 8081, 8888, 3000, 5000, 9000, 9200}
    https_ports = {443, 8443}

    try:
        if port in https_ports:
            # Close plain socket and try a quick TLS HEAD
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            r2, w2 = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx, server_hostname=host),
                timeout=timeout,
            )
            try:
                w2.write(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                await w2.drain()
                data = await asyncio.wait_for(r2.read(1024), timeout=timeout)
                return _extract_http_banner(data.decode("utf-8", errors="replace"))
            finally:
                w2.close()
                try:
                    await w2.wait_closed()
                except Exception:
                    pass

        if port in http_ports:
            writer.write(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
            data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
            return _extract_http_banner(data.decode("utf-8", errors="replace"))

        # Generic passive banner (SSH, SMTP, FTP, POP3, IMAP, MySQL)
        try:
            data = await asyncio.wait_for(reader.read(512), timeout=min(timeout, 0.8))
            if data:
                return _clean_banner(data.decode("utf-8", errors="replace"))
        except asyncio.TimeoutError:
            pass

        # Fallback light probe
        writer.write(b"\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(512), timeout=min(timeout, 0.6))
        return _clean_banner(data.decode("utf-8", errors="replace"))
    except Exception:
        return ""


def _extract_http_banner(raw: str) -> str:
    if not raw:
        return ""
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    status = lines[0] if lines else ""
    server = ""
    powered = ""
    for ln in lines[1:]:
        low = ln.lower()
        if low.startswith("server:"):
            server = ln.split(":", 1)[1].strip()
        elif low.startswith("x-powered-by:"):
            powered = ln.split(":", 1)[1].strip()
    parts = [p for p in (server, powered, status if not server else "") if p]
    return " | ".join(parts)[:160]


def _clean_banner(text: str) -> str:
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text)
    return " ".join(cleaned.split())[:160]


async def scan_ports(
    target: str,
    ports: list[int],
    *,
    timeout: float = 1.5,
    concurrency: int = 100,
    grab_banners: bool = True,
    check_vulns: bool = True,
    on_progress: Callable[[int, int, PortResult | None], None] | None = None,
    cancel_event: asyncio.Event | None = None,
) -> PortScanSummary:
    """Scan TCP ports asynchronously with live progress callbacks."""
    start = time.perf_counter()
    try:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(target, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
        resolved_ip = str(infos[0][4][0])
    except Exception as exc:
        return PortScanSummary(
            target=target,
            resolved_ip="",
            total_ports=len(ports),
            error=f"DNS resolution failed for '{target}': {exc}",
        )

    sem = asyncio.Semaphore(max(1, concurrency))
    open_ports: list[PortResult] = []
    closed_count = 0
    filtered_count = 0
    completed = 0
    total = len(ports)

    async def probe(port: int) -> None:
        nonlocal closed_count, filtered_count, completed
        if cancel_event and cancel_event.is_set():
            return
        async with sem:
            if cancel_event and cancel_event.is_set():
                return
            t0 = time.perf_counter()
            found: PortResult | None = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(resolved_ip, port),
                    timeout=timeout,
                )
                latency_ms = (time.perf_counter() - t0) * 1000.0
                banner = ""
                try:
                    if grab_banners:
                        banner = await _grab_banner(target, port, reader, writer, min(timeout, 1.5))
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

                service = guess_service(port, banner)
                findings = analyze_vulnerabilities(port, service, banner) if check_vulns else []
                found = PortResult(
                    port=port,
                    protocol="tcp",
                    state="open",
                    service=service,
                    banner=banner,
                    latency_ms=latency_ms,
                    findings=findings,
                )
                open_ports.append(found)
            except (ConnectionRefusedError, OSError):
                closed_count += 1
            except asyncio.TimeoutError:
                filtered_count += 1
            finally:
                completed += 1
                if on_progress:
                    on_progress(completed, total, found)

    tasks = [asyncio.create_task(probe(p)) for p in ports]
    await asyncio.gather(*tasks, return_exceptions=True)

    open_ports.sort(key=lambda r: r.port)
    return PortScanSummary(
        target=target,
        resolved_ip=resolved_ip,
        total_ports=total,
        open_ports=open_ports,
        closed_count=closed_count,
        filtered_count=filtered_count,
        duration_s=time.perf_counter() - start,
    )
