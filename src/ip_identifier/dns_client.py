"""Zero-dependency pure-Python DNS wire-protocol client (UDP/TCP), DoH, and PTR helper."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
import random
import re
import socket
import struct
import subprocess
import time
from typing import Optional, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from . import __version__
from .models import DnsQueryResult, DnsRecord, is_public_ip
from .providers import extract_target_host

DEFAULT_DNS_TIMEOUT = 3.0
DEFAULT_DOH_URL = "https://cloudflare-dns.com/dns-query"
DEFAULT_RESOLVERS: tuple[tuple[str, str], ...] = (
    ("Cloudflare", "1.1.1.1"),
    ("Google", "8.8.8.8"),
    ("Quad9", "9.9.9.9"),
    ("OpenDNS", "208.67.222.222"),
)

TYPE_MAP: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "CAA": 257,
}
TYPE_NAMES: dict[int, str] = {code: name for name, code in TYPE_MAP.items()}
ALL_QUERY_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "SOA")
VALID_DNS_TYPES: tuple[str, ...] = tuple(TYPE_MAP.keys()) + ("ALL",)

RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

_SYSTEM_NAMESERVERS_CACHE: Optional[list[str]] = None
_MAX_COMPRESSION_JUMPS = 20


class DnsProtocolError(Exception):
    """Raised on malformed DNS wire packets or unsupported encoding."""


def _encode_qname(name: str) -> bytes:
    cleaned = name.strip().rstrip(".")
    if not cleaned:
        return b"\x00"
    try:
        ascii_name = cleaned.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise DnsProtocolError(f"Invalid domain name '{name}': {exc}") from exc

    out = bytearray()
    for label in ascii_name.split("."):
        encoded = label.encode("ascii")
        if not encoded or len(encoded) > 63:
            raise DnsProtocolError(f"Invalid DNS label in '{name}'")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def _decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS domain name supporting RFC 1035 label compression pointers."""
    labels: list[str] = []
    pos = offset
    next_offset = offset
    jumped = False
    jumps = 0
    seen_offsets: set[int] = set()
    length = len(packet)

    while True:
        if pos >= length:
            raise DnsProtocolError("Truncated DNS name in response")
        label_len = packet[pos]
        if label_len == 0:
            if not jumped:
                next_offset = pos + 1
            break
        if (label_len & 0xC0) == 0xC0:
            if pos + 1 >= length:
                raise DnsProtocolError("Truncated DNS compression pointer")
            ptr = ((label_len & 0x3F) << 8) | packet[pos + 1]
            if ptr >= length or ptr in seen_offsets or jumps >= _MAX_COMPRESSION_JUMPS:
                raise DnsProtocolError("Invalid DNS compression pointer loop")
            seen_offsets.add(ptr)
            jumps += 1
            if not jumped:
                next_offset = pos + 2
            pos = ptr
            jumped = True
            continue
        if label_len > 63:
            raise DnsProtocolError("Invalid DNS label length")
        pos += 1
        end = pos + label_len
        if end > length:
            raise DnsProtocolError("Truncated DNS label bytes")
        labels.append(packet[pos:end].decode("ascii", errors="replace"))
        pos = end
        if not jumped:
            next_offset = pos

    return ".".join(labels), next_offset


def build_dns_query(name: str, rtype: str = "A", txid: Optional[int] = None) -> tuple[int, bytes]:
    """Build an RFC 1035 DNS query packet (RD=1)."""
    qtype_name = rtype.upper()
    if qtype_name not in TYPE_MAP:
        raise DnsProtocolError(f"Unsupported record type: {rtype}")
    query_id = random.randint(0, 0xFFFF) if txid is None else (txid & 0xFFFF)
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    question = _encode_qname(name) + struct.pack("!HH", TYPE_MAP[qtype_name], 1)
    return query_id, header + question


def _parse_rdata(packet: bytes, rtype_code: int, rdata_offset: int, rdlength: int) -> tuple[str, Optional[int]]:
    rdata_end = rdata_offset + rdlength
    if rdata_end > len(packet):
        raise DnsProtocolError("Truncated DNS RDATA")
    rdata = packet[rdata_offset:rdata_end]

    if rtype_code == 1 and rdlength == 4:
        return socket.inet_ntop(socket.AF_INET, rdata), None
    if rtype_code == 28 and rdlength == 16:
        return socket.inet_ntop(socket.AF_INET6, rdata), None
    if rtype_code in (2, 5, 12):  # NS, CNAME, PTR
        target_name, _ = _decode_name(packet, rdata_offset)
        return target_name, None
    if rtype_code == 15 and rdlength >= 3:  # MX
        pref = struct.unpack_from("!H", packet, rdata_offset)[0]
        exchange, _ = _decode_name(packet, rdata_offset + 2)
        return exchange, pref
    if rtype_code == 16:  # TXT
        chunks: list[str] = []
        pos = rdata_offset
        while pos < rdata_end:
            chunk_len = packet[pos]
            pos += 1
            if pos + chunk_len > rdata_end:
                raise DnsProtocolError("Truncated TXT string")
            chunks.append(packet[pos : pos + chunk_len].decode("utf-8", errors="replace"))
            pos += chunk_len
        return "".join(chunks), None
    if rtype_code == 6:  # SOA
        mname, pos = _decode_name(packet, rdata_offset)
        rname, pos = _decode_name(packet, pos)
        if pos + 20 > rdata_end:
            raise DnsProtocolError("Truncated SOA record")
        serial, refresh, retry, expire, minimum = struct.unpack_from("!IIIII", packet, pos)
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}", None
    if rtype_code == 33 and rdlength >= 7:  # SRV
        priority, weight, port = struct.unpack_from("!HHH", packet, rdata_offset)
        target_name, _ = _decode_name(packet, rdata_offset + 6)
        return f"{weight} {port} {target_name}", priority
    if rtype_code == 257 and rdlength >= 2:  # CAA
        flags = packet[rdata_offset]
        tag_len = packet[rdata_offset + 1]
        if rdata_offset + 2 + tag_len > rdata_end:
            raise DnsProtocolError("Truncated CAA record")
        tag = packet[rdata_offset + 2 : rdata_offset + 2 + tag_len].decode("ascii", errors="replace")
        val = packet[rdata_offset + 2 + tag_len : rdata_end].decode("utf-8", errors="replace")
        return f'{flags} {tag} "{val}"', None
    return rdata.hex(), None


def parse_dns_response(
    packet: bytes,
    expected_txid: Optional[int] = None,
) -> tuple[str, bool, bool, list[DnsRecord]]:
    """Parse a DNS response packet into (rcode, authoritative, truncated, records)."""
    if len(packet) < 12:
        raise DnsProtocolError("DNS response shorter than 12-byte header")

    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack_from("!HHHHHH", packet, 0)
    if expected_txid is not None and txid != expected_txid:
        raise DnsProtocolError(f"Transaction ID mismatch (expected {expected_txid}, got {txid})")

    authoritative = bool(flags & 0x0400)
    truncated = bool(flags & 0x0200)
    rcode_num = flags & 0x000F
    rcode = RCODE_NAMES.get(rcode_num, f"RCODE_{rcode_num}")

    offset = 12
    for _ in range(qdcount):
        _qname, offset = _decode_name(packet, offset)
        offset += 4
        if offset > len(packet):
            raise DnsProtocolError("Truncated DNS question section")

    records: list[DnsRecord] = []
    for _ in range(ancount):
        name, offset = _decode_name(packet, offset)
        if offset + 10 > len(packet):
            raise DnsProtocolError("Truncated DNS answer header")
        rtype_code, _rclass, ttl, rdlength = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        value, priority = _parse_rdata(packet, rtype_code, offset, rdlength)
        offset += rdlength
        rtype_name = TYPE_NAMES.get(rtype_code, f"TYPE{rtype_code}")
        records.append(DnsRecord(name=name, rtype=rtype_name, ttl=ttl, value=value, priority=priority))

    return rcode, authoritative, truncated, records


def _server_family(server: str) -> int:
    try:
        ip_obj = ipaddress.ip_address(server)
        return socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    except ValueError:
        return socket.AF_INET


def _query_udp(server: str, packet: bytes, timeout: float, port: int = 53) -> bytes:
    family = _server_family(server)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, port))
        data, _ = sock.recvfrom(4096)
        return data
    finally:
        sock.close()


def _query_tcp(server: str, packet: bytes, timeout: float, port: int = 53) -> bytes:
    family = _server_family(server)
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((server, port))
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        raw_len = b""
        while len(raw_len) < 2:
            chunk = sock.recv(2 - len(raw_len))
            if not chunk:
                raise DnsProtocolError("TCP DNS connection closed early")
            raw_len += chunk
        msg_len = struct.unpack("!H", raw_len)[0]
        payload = bytearray()
        while len(payload) < msg_len:
            chunk = sock.recv(min(4096, msg_len - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) < msg_len:
            raise DnsProtocolError("Truncated TCP DNS message")
        return bytes(payload)
    finally:
        sock.close()


def detect_system_nameservers() -> list[str]:
    """Detect configured OS DNS resolvers, falling back to public resolvers."""
    global _SYSTEM_NAMESERVERS_CACHE
    if _SYSTEM_NAMESERVERS_CACHE is not None:
        return list(_SYSTEM_NAMESERVERS_CACHE)

    servers: list[str] = []
    if os.name == "nt":
        try:
            proc = subprocess.run(
                ["ipconfig", "/all"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            in_dns_block = False
            ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,})")
            for line in proc.stdout.splitlines():
                if "DNS Servers" in line:
                    in_dns_block = True
                    match = ip_re.search(line.split(":", 1)[-1])
                    if match:
                        candidate = match.group(1).split("%", 1)[0]
                        if _is_valid_ip(candidate) and candidate not in servers:
                            servers.append(candidate)
                    continue
                if in_dns_block:
                    if ":" in line and not line.startswith(" " * 20):
                        in_dns_block = False
                        continue
                    match = ip_re.search(line)
                    if match:
                        candidate = match.group(1).split("%", 1)[0]
                        if _is_valid_ip(candidate) and candidate not in servers:
                            servers.append(candidate)
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    stripped = line.strip()
                    if stripped.startswith("nameserver "):
                        candidate = stripped.split()[1].split("%", 1)[0]
                        if _is_valid_ip(candidate) and candidate not in servers:
                            servers.append(candidate)
        except OSError:
            pass

    if not servers:
        servers = ["1.1.1.1", "8.8.8.8"]
    _SYSTEM_NAMESERVERS_CACHE = list(servers)
    return servers


def _is_valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def normalize_dns_target(raw_target: str, rtype: Optional[str] = None) -> tuple[str, str]:
    """Normalize a DNS query target & type (auto-converts IP literals to PTR)."""
    host = extract_target_host(raw_target)
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.reverse_pointer, "PTR"
    except ValueError:
        return host.rstrip("."), (rtype or "A").upper()


def query_dns(
    raw_target: str,
    rtype: Optional[str] = None,
    server: Optional[str] = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    resolver_label: Optional[str] = None,
    udp_fn=_query_udp,
    tcp_fn=_query_tcp,
) -> DnsQueryResult:
    """Query a single DNS server over UDP (with automatic TCP fallback if truncated)."""
    query_name, qtype = normalize_dns_target(raw_target, rtype)
    if qtype not in TYPE_MAP:
        return DnsQueryResult(
            query=query_name,
            rtype=qtype,
            server=server or "",
            resolver_label=resolver_label,
            error=f"Unsupported record type: {qtype}",
        )

    target_server = server or detect_system_nameservers()[0]
    started = time.perf_counter()
    transport = "udp"

    try:
        txid, packet = build_dns_query(query_name, qtype)
        raw_resp = udp_fn(target_server, packet, timeout)
        rcode, aa, tc, records = parse_dns_response(raw_resp, expected_txid=txid)
        if tc:
            transport = "tcp"
            raw_resp = tcp_fn(target_server, packet, timeout)
            rcode, aa, tc, records = parse_dns_response(raw_resp, expected_txid=txid)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return DnsQueryResult(
            query=query_name,
            rtype=qtype,
            server=target_server,
            resolver_label=resolver_label,
            transport=transport,
            rcode=rcode,
            elapsed_ms=elapsed_ms,
            authoritative=aa,
            truncated=tc,
            records=records,
        )
    except (OSError, DnsProtocolError, ValueError) as exc:
        return DnsQueryResult(
            query=query_name,
            rtype=qtype,
            server=target_server,
            resolver_label=resolver_label,
            transport=transport,
            rcode="ERROR",
            elapsed_ms=(time.perf_counter() - started) * 1000.0,
            error=str(exc),
        )


def query_doh(
    raw_target: str,
    rtype: Optional[str] = None,
    endpoint: str = DEFAULT_DOH_URL,
    timeout: float = 5.0,
    opener=urlopen,
) -> DnsQueryResult:
    """Query a DNS-over-HTTPS JSON endpoint (RFC 8484 JSON style)."""
    query_name, qtype = normalize_dns_target(raw_target, rtype)
    if qtype not in TYPE_MAP:
        return DnsQueryResult(
            query=query_name,
            rtype=qtype,
            server=endpoint,
            transport="doh",
            error=f"Unsupported record type: {qtype}",
        )

    url = f"{endpoint}?{urlencode({'name': query_name, 'type': qtype})}"
    request = Request(
        url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": f"ip-identifier/{__version__}",
        },
    )
    started = time.perf_counter()
    try:
        with opener(request, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Unexpected DoH JSON response")
        rcode_num = int(data.get("Status", 0))
        rcode = RCODE_NAMES.get(rcode_num, f"RCODE_{rcode_num}")
        records: list[DnsRecord] = []
        for ans in data.get("Answer") or []:
            if not isinstance(ans, dict):
                continue
            code = int(ans.get("type", 0))
            rec_type = TYPE_NAMES.get(code, f"TYPE{code}")
            val = str(ans.get("data", "")).strip()
            priority: Optional[int] = None
            if rec_type == "MX" and " " in val:
                parts = val.split(None, 1)
                try:
                    priority = int(parts[0])
                    val = parts[1].rstrip(".")
                except ValueError:
                    pass
            elif rec_type in ("CNAME", "NS", "PTR"):
                val = val.rstrip(".")
            elif rec_type == "TXT":
                val = val.strip('"')
            records.append(
                DnsRecord(
                    name=str(ans.get("name", query_name)).rstrip("."),
                    rtype=rec_type,
                    ttl=int(ans.get("TTL", 0)),
                    value=val,
                    priority=priority,
                )
            )
        return DnsQueryResult(
            query=query_name,
            rtype=qtype,
            server=endpoint,
            transport="doh",
            rcode=rcode,
            elapsed_ms=(time.perf_counter() - started) * 1000.0,
            authoritative=bool(data.get("AA")),
            truncated=bool(data.get("TC")),
            records=records,
        )
    except (HTTPError, URLError, OSError, json.JSONDecodeError, ValueError) as exc:
        return DnsQueryResult(
            query=query_name,
            rtype=qtype,
            server=endpoint,
            transport="doh",
            rcode="ERROR",
            elapsed_ms=(time.perf_counter() - started) * 1000.0,
            error=str(exc),
        )


def query_dns_all(
    raw_target: str,
    server: Optional[str] = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    use_doh: bool = False,
    doh_url: str = DEFAULT_DOH_URL,
) -> DnsQueryResult:
    """Query all common record types concurrently and merge into one result."""
    query_name, norm_type = normalize_dns_target(raw_target, "ALL")
    if norm_type == "PTR":
        if use_doh:
            return query_doh(raw_target, "PTR", endpoint=doh_url, timeout=timeout)
        return query_dns(raw_target, "PTR", server=server, timeout=timeout)

    target_server = doh_url if use_doh else (server or detect_system_nameservers()[0])
    started = time.perf_counter()

    def _one(rec_type: str) -> DnsQueryResult:
        if use_doh:
            return query_doh(query_name, rec_type, endpoint=doh_url, timeout=timeout)
        return query_dns(query_name, rec_type, server=target_server, timeout=timeout)

    with ThreadPoolExecutor(max_workers=len(ALL_QUERY_TYPES)) as executor:
        results = list(executor.map(_one, ALL_QUERY_TYPES))

    merged: list[DnsRecord] = []
    seen: set[tuple[str, str, Optional[int]]] = set()
    for res in results:
        for rec in res.records:
            key = (rec.rtype, rec.value, rec.priority)
            if key not in seen:
                seen.add(key)
                merged.append(rec)

    rcode = "NOERROR" if merged or any(r.rcode == "NOERROR" for r in results) else results[0].rcode
    err = None if merged or any(r.error is None for r in results) else results[0].error
    return DnsQueryResult(
        query=query_name,
        rtype="ALL",
        server=target_server,
        transport="doh" if use_doh else "udp",
        rcode=rcode,
        elapsed_ms=(time.perf_counter() - started) * 1000.0,
        records=merged,
        error=err,
    )


def compare_dns(
    raw_target: str,
    rtype: Optional[str] = None,
    resolvers: Sequence[tuple[str, str]] = DEFAULT_RESOLVERS,
    timeout: float = DEFAULT_DNS_TIMEOUT,
) -> list[DnsQueryResult]:
    """Query multiple resolvers concurrently to check DNS propagation/consistency."""
    def _one(entry: tuple[str, str]) -> DnsQueryResult:
        label, server_ip = entry
        return query_dns(raw_target, rtype=rtype, server=server_ip, timeout=timeout, resolver_label=label)

    with ThreadPoolExecutor(max_workers=min(8, len(resolvers))) as executor:
        return list(executor.map(_one, resolvers))


def is_dns_consistent(results: Sequence[DnsQueryResult]) -> bool:
    """Return True if all successful resolver responses share the same answer set."""
    answer_sets = {
        tuple(sorted((r.rtype, r.priority, r.value.lower()) for r in res.records))
        for res in results
        if res.error is None
    }
    return len(answer_sets) <= 1


def fast_reverse_dns_lookup(
    ip: str,
    timeout: float = 1.0,
    server: Optional[str] = None,
) -> Optional[str]:
    """Strict-timeout UDP PTR lookup for public IPs (avoids slow OS PTR stalls)."""
    if not is_public_ip(ip):
        return None
    target_server = server or detect_system_nameservers()[0]
    res = query_dns(ip, rtype="PTR", server=target_server, timeout=timeout)
    if res.ok and res.records:
        for rec in res.records:
            if rec.rtype == "PTR" and rec.value:
                return rec.value.rstrip(".")
    return None


def fast_reverse_dns_batch(
    ips: Sequence[str],
    timeout: float = 1.0,
    max_workers: int = 8,
) -> dict[str, Optional[str]]:
    """Resolve PTR hostnames concurrently with a strict timeout."""
    unique_ips = list(dict.fromkeys(ip for ip in ips if ip))
    if not unique_ips:
        return {}
    server = detect_system_nameservers()[0]
    workers = min(max_workers, len(unique_ips))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        hostnames = list(executor.map(lambda ip: fast_reverse_dns_lookup(ip, timeout=timeout, server=server), unique_ips))
    return dict(zip(unique_ips, hostnames))
