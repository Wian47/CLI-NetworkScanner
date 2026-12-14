"""DNS lookup suite and public resolver latency benchmark."""

from __future__ import annotations

import asyncio
import time

import dns.exception
import dns.resolver
import dns.reversename

from netscan.config import Config
from netscan.core.models import DNSBenchmarkResult, DNSRecord, DNSSummary

SUPPORTED_RECORD_TYPES = ("ALL", "A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA", "PTR")


def _query_sync(domain: str, rtype: str, nameserver: str | None, timeout: float) -> list[DNSRecord]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    if nameserver and nameserver.strip() and nameserver.strip().lower() != "system":
        resolver.nameservers = [nameserver.strip()]

    target = domain.strip()
    if rtype == "PTR":
        try:
            target = str(dns.reversename.from_address(target))
        except Exception:
            pass

    answers = resolver.resolve(target, rtype)
    ttl = answers.rrset.ttl if answers.rrset else None
    results: list[DNSRecord] = []
    for rdata in answers:
        if rtype == "MX":
            results.append(
                DNSRecord(
                    record_type="MX",
                    value=str(rdata.exchange).rstrip("."),
                    ttl=ttl,
                    priority=int(rdata.preference),
                )
            )
        else:
            results.append(DNSRecord(record_type=rtype, value=str(rdata), ttl=ttl))
    return results


async def lookup_dns(
    query: str,
    record_type: str = "A",
    *,
    nameserver: str | None = None,
    timeout: float = 3.0,
) -> DNSSummary:
    """Resolve DNS records asynchronously."""
    rtype = record_type.upper().strip()
    ns_label = nameserver.strip() if nameserver and nameserver.strip() else "system"
    loop = asyncio.get_running_loop()
    t0 = time.perf_counter()

    if rtype == "ALL":
        types_to_query = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA")

        async def _one(rt: str) -> list[DNSRecord]:
            try:
                return await loop.run_in_executor(None, _query_sync, query, rt, nameserver, timeout)
            except Exception:
                return []

        chunks = await asyncio.gather(*(_one(rt) for rt in types_to_query))
        all_records = [rec for chunk in chunks for rec in chunk]
        duration_ms = (time.perf_counter() - t0) * 1000.0
        err = "" if all_records else f"No DNS records found for '{query}'"
        return DNSSummary(
            query=query,
            record_type="ALL",
            nameserver=ns_label,
            records=all_records,
            duration_ms=duration_ms,
            error=err,
        )

    try:
        records = await loop.run_in_executor(None, _query_sync, query, rtype, nameserver, timeout)
        return DNSSummary(
            query=query,
            record_type=rtype,
            nameserver=ns_label,
            records=records,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )
    except dns.resolver.NXDOMAIN:
        return DNSSummary(
            query=query,
            record_type=rtype,
            nameserver=ns_label,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            error=f"Domain '{query}' does not exist (NXDOMAIN).",
        )
    except dns.resolver.NoAnswer:
        return DNSSummary(
            query=query,
            record_type=rtype,
            nameserver=ns_label,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            error=f"No {rtype} records found for '{query}'.",
        )
    except Exception as exc:
        return DNSSummary(
            query=query,
            record_type=rtype,
            nameserver=ns_label,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            error=str(exc),
        )


async def benchmark_resolvers(domain: str = "cloudflare.com", timeout: float = 3.0) -> list[DNSBenchmarkResult]:
    """Benchmark common public DNS resolvers plus the local system resolver."""
    loop = asyncio.get_running_loop()
    targets: list[tuple[str, str]] = [("System Default", "system"), *Config.DNS_RESOLVERS]

    async def _bench(name: str, server: str) -> DNSBenchmarkResult:
        t0 = time.perf_counter()
        try:
            recs = await loop.run_in_executor(
                None, _query_sync, domain, "A", None if server == "system" else server, timeout
            )
            dt = (time.perf_counter() - t0) * 1000.0
            ans = recs[0].value if recs else ""
            return DNSBenchmarkResult(name=name, server=server, latency_ms=dt, success=True, answer=ans)
        except Exception as exc:
            return DNSBenchmarkResult(name=name, server=server, latency_ms=None, success=False, error=str(exc))

    results = await asyncio.gather(*(_bench(n, s) for n, s in targets))
    return sorted(results, key=lambda r: (not r.success, r.latency_ms if r.latency_ms is not None else 99999.0))
