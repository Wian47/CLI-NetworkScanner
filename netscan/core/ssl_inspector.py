"""SSL/TLS certificate inspector and security grader."""

from __future__ import annotations

import asyncio
import datetime
import socket
import ssl
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from netscan.core.models import SSLIssue, SSLReport


def _name_to_dict(name: x509.Name) -> dict[str, str]:
    out: dict[str, str] = {}
    for attr in name:
        key = attr.oid._name or attr.oid.dotted_string
        out[key] = str(attr.value)
    return out


def _key_info(cert: x509.Certificate) -> tuple[str, int]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA ({pub.curve.name})", pub.key_size
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448
    return type(pub).__name__, 0


def _inspect_sync(host: str, port: int, timeout: float) -> SSLReport:
    clean_host = host.strip().replace("https://", "").replace("http://", "").split("/")[0]
    if ":" in clean_host and port == 443:
        h, _, p = clean_host.partition(":")
        if p.isdigit():
            clean_host, port = h, int(p)

    # First check chain/hostname validity with verified context
    verified_ok = False
    verify_error = ""
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((clean_host, port), timeout=timeout) as sock:
            with vctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                verified_ok = True
                der_bytes = ssock.getpeercert(binary_form=True)
                protocol = ssock.version() or ""
                cipher_tuple = ssock.cipher() or ("", "", 0)
    except ssl.SSLCertVerificationError as exc:
        verify_error = str(exc)
        # Re-connect unverified to still inspect certificate details
        try:
            uctx = ssl.create_default_context()
            uctx.check_hostname = False
            uctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((clean_host, port), timeout=timeout) as sock:
                with uctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                    der_bytes = ssock.getpeercert(binary_form=True)
                    protocol = ssock.version() or ""
                    cipher_tuple = ssock.cipher() or ("", "", 0)
        except Exception as exc2:
            return SSLReport(host=clean_host, port=port, error=f"TLS connection failed: {exc2}")
    except Exception as exc:
        return SSLReport(host=clean_host, port=port, error=f"Connection failed: {exc}")

    if not der_bytes:
        return SSLReport(host=clean_host, port=port, error="Server returned no peer certificate.")

    cert = x509.load_der_x509_certificate(der_bytes)
    now = datetime.datetime.now(datetime.timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_remaining = (not_after - now).days

    key_type, key_bits = _key_info(cert)
    sig_alg = cert.signature_hash_algorithm.name.upper() if cert.signature_hash_algorithm else "UNKNOWN"
    subject = _name_to_dict(cert.subject)
    issuer = _name_to_dict(cert.issuer)

    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = [str(v) for v in ext.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        pass

    issues: list[SSLIssue] = []
    score = 100

    if not verified_ok:
        issues.append(SSLIssue("CRITICAL", "Certificate Verification Failed", verify_error))
        score -= 45

    if days_remaining < 0:
        issues.append(SSLIssue("CRITICAL", "Certificate Expired", f"Expired {abs(days_remaining)} day(s) ago."))
        score -= 50
    elif days_remaining <= 14:
        issues.append(SSLIssue("HIGH", "Expiring Imminently", f"Expires in {days_remaining} day(s)."))
        score -= 20
    elif days_remaining <= 30:
        issues.append(SSLIssue("MEDIUM", "Expiring Soon", f"Expires in {days_remaining} day(s)."))
        score -= 10

    if protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        issues.append(SSLIssue("HIGH", f"Deprecated Protocol ({protocol})", "Upgrade to TLSv1.2 or TLSv1.3."))
        score -= 30
    elif protocol == "TLSv1.2":
        issues.append(SSLIssue("INFO", "TLSv1.2 Negotiated", "TLSv1.3 is recommended for best performance and security."))
        score -= 5

    if key_type == "RSA" and key_bits < 2048:
        issues.append(SSLIssue("HIGH", f"Weak RSA Key ({key_bits}-bit)", "Use at least 2048-bit RSA or ECDSA P-256."))
        score -= 30

    if sig_alg in ("MD5", "SHA1"):
        issues.append(SSLIssue("HIGH", f"Weak Signature Algorithm ({sig_alg})", "Re-issue with SHA-256 or stronger."))
        score -= 30

    if subject == issuer:
        issues.append(SSLIssue("MEDIUM", "Self-Signed Certificate", "Certificate subject matches issuer."))
        score -= 20

    if not issues:
        issues.append(SSLIssue("INFO", "All Checks Passed", "Modern TLS protocol, valid chain, and strong cryptography."))

    if score >= 95 and protocol == "TLSv1.3" and verified_ok:
        grade = "A+"
    elif score >= 88:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return SSLReport(
        host=clean_host,
        port=port,
        valid=verified_ok and days_remaining >= 0,
        grade=grade,
        protocol=protocol,
        cipher=str(cipher_tuple[0]),
        cipher_bits=int(cipher_tuple[2] or 0),
        subject=subject,
        issuer=issuer,
        not_before=not_before.strftime("%Y-%m-%d %H:%M UTC"),
        not_after=not_after.strftime("%Y-%m-%d %H:%M UTC"),
        days_remaining=days_remaining,
        key_type=key_type,
        key_bits=key_bits,
        signature_algorithm=sig_alg,
        serial_number=format(cert.serial_number, "X"),
        sans=sans,
        issues=issues,
    )


async def inspect_ssl(host: str, port: int = 443, timeout: float = 5.0) -> SSLReport:
    """Inspect a host's SSL/TLS certificate asynchronously."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _inspect_sync, host, port, timeout)
