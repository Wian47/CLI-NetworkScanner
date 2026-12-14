"""Typed data models shared across engines, storage, CLI, and TUI."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class VulnFinding:
    port: int
    service: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    description: str
    recommendation: str
    cve: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PortResult:
    port: int
    protocol: str = "tcp"
    state: str = "open"  # open, closed, filtered
    service: str = "unknown"
    banner: str = ""
    latency_ms: float = 0.0
    findings: list[VulnFinding] = field(default_factory=list)

    @property
    def max_severity(self) -> str:
        order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        if not self.findings:
            return "NONE"
        return max((f.severity for f in self.findings), key=lambda s: order.get(s, 0))

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "service": self.service,
            "banner": self.banner,
            "latency_ms": round(self.latency_ms, 2),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(slots=True)
class PortScanSummary:
    target: str
    resolved_ip: str
    total_ports: int
    open_ports: list[PortResult] = field(default_factory=list)
    closed_count: int = 0
    filtered_count: int = 0
    duration_s: float = 0.0
    error: str = ""

    @property
    def all_findings(self) -> list[VulnFinding]:
        out: list[VulnFinding] = []
        for p in self.open_ports:
            out.extend(p.findings)
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "total_ports": self.total_ports,
            "open_count": len(self.open_ports),
            "closed_count": self.closed_count,
            "filtered_count": self.filtered_count,
            "duration_s": round(self.duration_s, 3),
            "error": self.error,
            "open_ports": [p.to_dict() for p in self.open_ports],
        }


@dataclass(slots=True)
class PingSample:
    seq: int
    success: bool
    rtt_ms: float | None = None
    ttl: int | None = None
    method: str = "icmp"
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PingSummary:
    target: str
    resolved_ip: str
    sent: int
    received: int
    loss_pct: float
    min_ms: float | None = None
    avg_ms: float | None = None
    max_ms: float | None = None
    jitter_ms: float | None = None
    samples: list[PingSample] = field(default_factory=list)
    error: str = ""

    @property
    def reachable(self) -> bool:
        return self.received > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "reachable": self.reachable,
            "sent": self.sent,
            "received": self.received,
            "loss_pct": round(self.loss_pct, 2),
            "min_ms": round(self.min_ms, 2) if self.min_ms is not None else None,
            "avg_ms": round(self.avg_ms, 2) if self.avg_ms is not None else None,
            "max_ms": round(self.max_ms, 2) if self.max_ms is not None else None,
            "jitter_ms": round(self.jitter_ms, 2) if self.jitter_ms is not None else None,
            "error": self.error,
            "samples": [s.to_dict() for s in self.samples],
        }


@dataclass(slots=True)
class TraceHop:
    hop: int
    ip: str = "*"
    hostname: str = "*"
    rtt_ms: float | None = None
    rtts_ms: list[float] = field(default_factory=list)
    timed_out: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "hop": self.hop,
            "ip": self.ip,
            "hostname": self.hostname,
            "rtt_ms": round(self.rtt_ms, 2) if self.rtt_ms is not None else None,
            "rtts_ms": [round(r, 2) for r in self.rtts_ms],
            "timed_out": self.timed_out,
        }


@dataclass(slots=True)
class TraceSummary:
    target: str
    resolved_ip: str
    max_hops: int
    hops: list[TraceHop] = field(default_factory=list)
    reached: bool = False
    duration_s: float = 0.0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "max_hops": self.max_hops,
            "reached": self.reached,
            "duration_s": round(self.duration_s, 3),
            "error": self.error,
            "hops": [h.to_dict() for h in self.hops],
        }


@dataclass(slots=True)
class DNSRecord:
    record_type: str
    value: str
    ttl: int | None = None
    priority: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DNSSummary:
    query: str
    record_type: str
    nameserver: str = "system"
    records: list[DNSRecord] = field(default_factory=list)
    duration_ms: float = 0.0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "record_type": self.record_type,
            "nameserver": self.nameserver,
            "duration_ms": round(self.duration_ms, 2),
            "error": self.error,
            "records": [r.to_dict() for r in self.records],
        }


@dataclass(slots=True)
class DNSBenchmarkResult:
    name: str
    server: str
    latency_ms: float | None
    success: bool
    answer: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SSLIssue:
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SSLReport:
    host: str
    port: int = 443
    valid: bool = False
    grade: str = "F"
    protocol: str = ""
    cipher: str = ""
    cipher_bits: int = 0
    subject: dict[str, str] = field(default_factory=dict)
    issuer: dict[str, str] = field(default_factory=dict)
    not_before: str = ""
    not_after: str = ""
    days_remaining: int = 0
    key_type: str = ""
    key_bits: int = 0
    signature_algorithm: str = ""
    serial_number: str = ""
    sans: list[str] = field(default_factory=list)
    issues: list[SSLIssue] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "valid": self.valid,
            "grade": self.grade,
            "protocol": self.protocol,
            "cipher": self.cipher,
            "cipher_bits": self.cipher_bits,
            "subject": self.subject,
            "issuer": self.issuer,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "days_remaining": self.days_remaining,
            "key_type": self.key_type,
            "key_bits": self.key_bits,
            "signature_algorithm": self.signature_algorithm,
            "serial_number": self.serial_number,
            "sans": self.sans,
            "issues": [i.to_dict() for i in self.issues],
            "error": self.error,
        }


@dataclass(slots=True)
class GeoIPResult:
    query: str
    ip: str = ""
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    postal: str = ""
    lat: float | None = None
    lon: float | None = None
    timezone: str = ""
    isp: str = ""
    org: str = ""
    asn: str = ""
    reverse_dns: str = ""
    is_mobile: bool = False
    is_proxy: bool = False
    is_hosting: bool = False
    cached: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DiscoveredDevice:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = "Unknown"
    rtt_ms: float | None = None
    method: str = "ping"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "mac": self.mac,
            "vendor": self.vendor,
            "rtt_ms": round(self.rtt_ms, 2) if self.rtt_ms is not None else None,
            "method": self.method,
        }


@dataclass(slots=True)
class InterfaceInfo:
    name: str
    is_up: bool
    ipv4: str = ""
    netmask: str = ""
    ipv6: str = ""
    mac: str = ""
    speed_mbps: int = 0
    mtu: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    packets_sent: int = 0
    packets_recv: int = 0
    errin: int = 0
    errout: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class BandwidthSample:
    interface: str
    rx_bps: float
    tx_bps: float
    total_rx_bytes: int
    total_tx_bytes: int
    rx_pps: float = 0.0
    tx_pps: float = 0.0


@dataclass(slots=True)
class ScanRecord:
    id: int
    scan_type: str
    target: str
    timestamp: str
    summary: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
