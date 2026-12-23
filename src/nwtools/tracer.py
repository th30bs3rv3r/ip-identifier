"""Cross-platform parallel traceroute engine with diagnostics and MTR watch mode."""

from __future__ import annotations

from collections import Counter
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
import ctypes
import ipaddress
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Callable, Optional, Protocol, Sequence

from .dns_client import fast_reverse_dns_batch
from .models import HopResult, IPResult, ProbeSample, TcpCheckResult, TraceResult, classify_ip, is_public_ip
from .providers import ProviderError, enrich_ips, resolve_target

DEFAULT_MAX_HOPS = 30
DEFAULT_PROBES = 3
DEFAULT_PROBE_TIMEOUT = 1.5
DEFAULT_WORKERS = 12
DEFAULT_TCP_PORT = 443
DEFAULT_WATCH_INTERVAL = 1.0

# Win32 IP status codes (ipexport.h)
IP_SUCCESS = 0
IP_DEST_NET_UNREACHABLE = 11002
IP_DEST_HOST_UNREACHABLE = 11003
IP_DEST_PROT_UNREACHABLE = 11004
IP_DEST_PORT_UNREACHABLE = 11005
IP_REQ_TIMED_OUT = 11010
IP_TTL_EXPIRED_TRANSIT = 11013
IP_TTL_EXPIRED_REASSEM = 11014
IP_UNREACHABLE_CODES = {
    IP_DEST_NET_UNREACHABLE,
    IP_DEST_HOST_UNREACHABLE,
    IP_DEST_PROT_UNREACHABLE,
    IP_DEST_PORT_UNREACHABLE,
}

# Linux socket error queue constants
SOL_IP = getattr(socket, "SOL_IP", 0)
IP_RECVERR = getattr(socket, "IP_RECVERR", 11)
SOL_IPV6 = getattr(socket, "SOL_IPV6", 41)
IPV6_RECVERR = getattr(socket, "IPV6_RECVERR", 25)
MSG_ERRQUEUE = getattr(socket, "MSG_ERRQUEUE", 0x2000)

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
ICMP_TIME_EXCEEDED = 11
ICMP_DEST_UNREACHABLE = 3

ICMPV6_ECHO_REQUEST = 128
ICMPV6_ECHO_REPLY = 129
ICMPV6_TIME_EXCEEDED = 3
ICMPV6_DEST_UNREACHABLE = 1

SO_EE_ORIGIN_ICMP = 2
SO_EE_ORIGIN_ICMP6 = 3


class ProbeBackend(Protocol):
    """Protocol implemented by platform traceroute backends."""

    name: str

    def probe(self, dest_ip: str, ttl: int, seq: int, timeout_ms: int) -> ProbeSample:
        ...

    def close(self) -> None:
        ...


def _icmp_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for idx in range(0, len(data), 2):
        total += (data[idx] << 8) + data[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _map_win32_status(status: int) -> str:
    if status == IP_SUCCESS:
        return "destination"
    if status in (IP_TTL_EXPIRED_TRANSIT, IP_TTL_EXPIRED_REASSEM):
        return "reply"
    if status in IP_UNREACHABLE_CODES:
        return "unreachable"
    return "timeout"


if os.name == "nt":
    from ctypes import wintypes

    class IP_OPTION_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("Ttl", ctypes.c_ubyte),
            ("Tos", ctypes.c_ubyte),
            ("Flags", ctypes.c_ubyte),
            ("OptionsSize", ctypes.c_ubyte),
            ("OptionsData", ctypes.c_void_p),
        ]

    class ICMP_ECHO_REPLY(ctypes.Structure):
        _fields_ = [
            ("Address", ctypes.c_uint32),
            ("Status", ctypes.c_uint32),
            ("RoundTripTime", ctypes.c_uint32),
            ("DataSize", ctypes.c_uint16),
            ("Reserved", ctypes.c_uint16),
            ("Data", ctypes.c_void_p),
            ("Options", IP_OPTION_INFORMATION),
        ]

    class SOCKADDR_IN6(ctypes.Structure):
        _fields_ = [
            ("sin6_family", ctypes.c_int16),
            ("sin6_port", ctypes.c_uint16),
            ("sin6_flowinfo", ctypes.c_uint32),
            ("sin6_addr", ctypes.c_ubyte * 16),
            ("sin6_scope_id", ctypes.c_uint32),
        ]

    class IPV6_ADDRESS_EX(ctypes.Structure):
        _pack_ = 1
        _fields_ = [
            ("sin6_port", ctypes.c_uint16),
            ("sin6_flowinfo", ctypes.c_uint32),
            ("sin6_addr", ctypes.c_uint16 * 8),
            ("sin6_scope_id", ctypes.c_uint32),
        ]

    class ICMPV6_ECHO_REPLY(ctypes.Structure):
        _fields_ = [
            ("Address", IPV6_ADDRESS_EX),
            ("Status", ctypes.c_uint32),
            ("RoundTripTime", ctypes.c_uint32),
        ]


class WindowsIcmpBackend:
    """Native non-admin Windows traceroute backend using iphlpapi.dll."""

    def __init__(self, ip_version: int) -> None:
        if os.name != "nt":
            raise OSError("WindowsIcmpBackend is only available on Windows")
        self.ip_version = ip_version
        self.name = f"win-icmpv{ip_version}"
        self._api = ctypes.windll.iphlpapi
        self._configure_api()
        self._local = threading.local()
        self._handles: list[int] = []
        self._lock = threading.Lock()
        # Validate handle creation immediately so caller can fall back if blocked.
        _ = self._get_handle()

    def _configure_api(self) -> None:
        self._api.IcmpCreateFile.restype = wintypes.HANDLE
        self._api.IcmpCreateFile.argtypes = []
        self._api.Icmp6CreateFile.restype = wintypes.HANDLE
        self._api.Icmp6CreateFile.argtypes = []
        self._api.IcmpCloseHandle.restype = wintypes.BOOL
        self._api.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
        self._api.IcmpSendEcho.restype = wintypes.DWORD
        self._api.IcmpSendEcho.argtypes = [
            wintypes.HANDLE,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint16,
            ctypes.POINTER(IP_OPTION_INFORMATION),
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        self._api.Icmp6SendEcho2.restype = wintypes.DWORD
        self._api.Icmp6SendEcho2.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(SOCKADDR_IN6),
            ctypes.POINTER(SOCKADDR_IN6),
            ctypes.c_void_p,
            ctypes.c_uint16,
            ctypes.POINTER(IP_OPTION_INFORMATION),
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]

    def _get_handle(self) -> int:
        handle = getattr(self._local, "handle", None)
        if handle is not None:
            return handle
        handle = self._api.IcmpCreateFile() if self.ip_version == 4 else self._api.Icmp6CreateFile()
        invalid = ctypes.c_void_p(-1).value
        if not handle or handle == invalid:
            raise OSError(f"Failed to open Win32 ICMPv{self.ip_version} handle")
        self._local.handle = handle
        with self._lock:
            self._handles.append(handle)
        return handle

    def probe(self, dest_ip: str, ttl: int, seq: int, timeout_ms: int) -> ProbeSample:
        handle = self._get_handle()
        payload = f"ip-id-{ttl:02d}-{seq:04d}".encode("ascii").ljust(32, b"\x00")
        options = IP_OPTION_INFORMATION(Ttl=max(1, min(255, ttl)), Tos=0, Flags=0, OptionsSize=0, OptionsData=None)

        if self.ip_version == 4:
            dest_addr = struct.unpack("<I", socket.inet_pton(socket.AF_INET, dest_ip))[0]
            reply_size = max(ctypes.sizeof(ICMP_ECHO_REPLY) + len(payload) + 64, 256)
            reply_buf = ctypes.create_string_buffer(reply_size)
            start = time.perf_counter()
            count = self._api.IcmpSendEcho(
                handle,
                dest_addr,
                payload,
                len(payload),
                ctypes.byref(options),
                reply_buf,
                reply_size,
                max(100, timeout_ms),
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            if count == 0:
                return ProbeSample(seq=seq, status="timeout")
            reply = ICMP_ECHO_REPLY.from_buffer_copy(reply_buf)
            kind = _map_win32_status(reply.Status)
            if kind == "timeout":
                return ProbeSample(seq=seq, status="timeout")
            addr_ip = socket.inet_ntop(socket.AF_INET, struct.pack("<I", reply.Address))
            rtt = elapsed_ms if reply.RoundTripTime == 0 else float(reply.RoundTripTime)
            if abs(elapsed_ms - rtt) < 5.0:
                rtt = elapsed_ms
            return ProbeSample(seq=seq, ip=addr_ip, rtt_ms=rtt, status=kind)

        # IPv6
        src_sa = SOCKADDR_IN6(sin6_family=socket.AF_INET6)
        dst_bytes = socket.inet_pton(socket.AF_INET6, dest_ip)
        dst_sa = SOCKADDR_IN6(sin6_family=socket.AF_INET6)
        ctypes.memmove(dst_sa.sin6_addr, dst_bytes, 16)
        reply_size = max(ctypes.sizeof(ICMPV6_ECHO_REPLY) + len(payload) + 128, 320)
        reply_buf = ctypes.create_string_buffer(reply_size)
        start = time.perf_counter()
        count = self._api.Icmp6SendEcho2(
            handle,
            None,
            None,
            None,
            ctypes.byref(src_sa),
            ctypes.byref(dst_sa),
            payload,
            len(payload),
            ctypes.byref(options),
            reply_buf,
            reply_size,
            max(100, timeout_ms),
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if count == 0:
            return ProbeSample(seq=seq, status="timeout")
        reply = ICMPV6_ECHO_REPLY.from_buffer_copy(reply_buf)
        kind = _map_win32_status(reply.Status)
        if kind == "timeout":
            return ProbeSample(seq=seq, status="timeout")
        raw_addr = bytes(reply.Address.sin6_addr)
        addr_ip = socket.inet_ntop(socket.AF_INET6, raw_addr)
        rtt = elapsed_ms if reply.RoundTripTime == 0 else float(reply.RoundTripTime)
        if abs(elapsed_ms - rtt) < 5.0:
            rtt = elapsed_ms
        return ProbeSample(seq=seq, ip=addr_ip, rtt_ms=rtt, status=kind)

    def close(self) -> None:
        with self._lock:
            for handle in self._handles:
                try:
                    self._api.IcmpCloseHandle(handle)
                except OSError:
                    pass
            self._handles.clear()


def _parse_errqueue_sender(ancdata: Sequence[tuple[int, int, bytes]], ip_version: int) -> tuple[Optional[str], str]:
    """Parse Linux MSG_ERRQUEUE ancillary data to extract (router_ip, status)."""
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        is_v4 = ip_version == 4 and cmsg_level == SOL_IP and cmsg_type == IP_RECVERR
        is_v6 = ip_version == 6 and cmsg_level == SOL_IPV6 and cmsg_type == IPV6_RECVERR
        if not (is_v4 or is_v6) or len(cmsg_data) < 16:
            continue
        _errno, origin, err_type, _code, _pad, _info, _data = struct.unpack_from("=IBBBBII", cmsg_data, 0)
        offender_offset = 16
        if is_v4 and origin == SO_EE_ORIGIN_ICMP and len(cmsg_data) >= offender_offset + 8:
            ip_bytes = cmsg_data[offender_offset + 4 : offender_offset + 8]
            sender = socket.inet_ntop(socket.AF_INET, ip_bytes)
            if err_type == ICMP_TIME_EXCEEDED:
                return sender, "reply"
            if err_type == ICMP_DEST_UNREACHABLE:
                return sender, "unreachable"
            return sender, "reply"
        if is_v6 and origin == SO_EE_ORIGIN_ICMP6 and len(cmsg_data) >= offender_offset + 24:
            ip_bytes = cmsg_data[offender_offset + 8 : offender_offset + 24]
            sender = socket.inet_ntop(socket.AF_INET6, ip_bytes)
            if err_type == ICMPV6_TIME_EXCEEDED:
                return sender, "reply"
            if err_type == ICMPV6_DEST_UNREACHABLE:
                return sender, "unreachable"
            return sender, "reply"
    return None, "timeout"


class UdpRecvErrBackend:
    """Unprivileged Linux UDP + IP_RECVERR traceroute backend."""

    def __init__(self, ip_version: int) -> None:
        if not hasattr(socket, "MSG_ERRQUEUE"):
            raise OSError("MSG_ERRQUEUE is not supported on this platform")
        self.ip_version = ip_version
        self.name = f"udp-recverr-v{ip_version}"
        # Test creating and configuring a socket upfront.
        test_sock = self._open_socket(ttl=1, timeout_ms=200)
        test_sock.close()

    def _open_socket(self, ttl: int, timeout_ms: int) -> socket.socket:
        family = socket.AF_INET if self.ip_version == 4 else socket.AF_INET6
        sock = socket.socket(family, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        if self.ip_version == 4:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, max(1, min(255, ttl)))
            sock.setsockopt(SOL_IP, IP_RECVERR, 1)
        else:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, max(1, min(255, ttl)))
            sock.setsockopt(SOL_IPV6, IPV6_RECVERR, 1)
        sock.settimeout(max(0.1, timeout_ms / 1000.0))
        return sock

    def probe(self, dest_ip: str, ttl: int, seq: int, timeout_ms: int) -> ProbeSample:
        port = 33434 + ((ttl * 7 + seq) % 500)
        sock = self._open_socket(ttl, timeout_ms)
        try:
            start = time.perf_counter()
            sock.sendto(b"ip-identifier-probe", (dest_ip, port))
            deadline = start + max(0.1, timeout_ms / 1000.0)
            while True:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    return ProbeSample(seq=seq, status="timeout")
                sock.settimeout(remaining)
                try:
                    _data, ancdata, _flags, _addr = sock.recvmsg(512, 512, MSG_ERRQUEUE)
                    elapsed_ms = (time.perf_counter() - start) * 1000.0
                    sender, status = _parse_errqueue_sender(ancdata, self.ip_version)
                    if sender is None:
                        continue
                    if sender == dest_ip or status == "unreachable":
                        return ProbeSample(
                            seq=seq,
                            ip=sender,
                            rtt_ms=elapsed_ms,
                            status="destination" if sender == dest_ip else status,
                        )
                    return ProbeSample(seq=seq, ip=sender, rtt_ms=elapsed_ms, status=status)
                except BlockingIOError:
                    time.sleep(0.005)
                except socket.timeout:
                    return ProbeSample(seq=seq, status="timeout")
        except OSError:
            return ProbeSample(seq=seq, status="timeout")
        finally:
            sock.close()

    def close(self) -> None:
        return None


class RawIcmpBackend:
    """Privileged raw ICMPv4/ICMPv6 traceroute backend (root / CAP_NET_RAW)."""

    def __init__(self, ip_version: int) -> None:
        self.ip_version = ip_version
        self.name = f"raw-icmpv{ip_version}"
        family = socket.AF_INET if ip_version == 4 else socket.AF_INET6
        proto = socket.IPPROTO_ICMP if ip_version == 4 else socket.IPPROTO_ICMPV6
        test_sock = socket.socket(family, socket.SOCK_RAW, proto)
        test_sock.close()

    def probe(self, dest_ip: str, ttl: int, seq: int, timeout_ms: int) -> ProbeSample:
        family = socket.AF_INET if self.ip_version == 4 else socket.AF_INET6
        proto = socket.IPPROTO_ICMP if self.ip_version == 4 else socket.IPPROTO_ICMPV6
        ident = ((os.getpid() & 0xFF) << 8) | (ttl & 0xFF)
        icmp_seq = seq & 0xFFFF

        sock = socket.socket(family, socket.SOCK_RAW, proto)
        try:
            if self.ip_version == 4:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, max(1, min(255, ttl)))
                header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, 0, ident, icmp_seq)
                payload = b"ip-identifier-trace"
                checksum = _icmp_checksum(header + payload)
                packet = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, checksum, ident, icmp_seq) + payload
            else:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, max(1, min(255, ttl)))
                packet = struct.pack("!BBHHH", ICMPV6_ECHO_REQUEST, 0, 0, ident, icmp_seq) + b"ip-identifier-trace"

            start = time.perf_counter()
            deadline = start + max(0.1, timeout_ms / 1000.0)
            sock.sendto(packet, (dest_ip, 0))

            while True:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    return ProbeSample(seq=seq, status="timeout")
                sock.settimeout(remaining)
                try:
                    data, addr = sock.recvfrom(1024)
                except socket.timeout:
                    return ProbeSample(seq=seq, status="timeout")
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                sender_ip = addr[0]

                if self.ip_version == 4:
                    if len(data) < 28:
                        continue
                    ihl = (data[0] & 0x0F) * 4
                    icmp_type = data[ihl]
                    if icmp_type == ICMP_ECHO_REPLY and len(data) >= ihl + 8:
                        r_id, r_seq = struct.unpack("!HH", data[ihl + 4 : ihl + 8])
                        if r_id == ident and r_seq == icmp_seq:
                            return ProbeSample(seq=seq, ip=sender_ip, rtt_ms=elapsed_ms, status="destination")
                    elif icmp_type in (ICMP_TIME_EXCEEDED, ICMP_DEST_UNREACHABLE) and len(data) >= ihl + 8 + 28:
                        inner_ip = ihl + 8
                        inner_ihl = (data[inner_ip] & 0x0F) * 4
                        if len(data) >= inner_ip + inner_ihl + 8:
                            r_id, r_seq = struct.unpack("!HH", data[inner_ip + inner_ihl + 4 : inner_ip + inner_ihl + 8])
                            if r_id == ident and r_seq == icmp_seq:
                                status = "reply" if icmp_type == ICMP_TIME_EXCEEDED else "unreachable"
                                return ProbeSample(seq=seq, ip=sender_ip, rtt_ms=elapsed_ms, status=status)
                else:
                    if len(data) < 8:
                        continue
                    icmp_type = data[0]
                    if icmp_type == ICMPV6_ECHO_REPLY:
                        r_id, r_seq = struct.unpack("!HH", data[4:8])
                        if r_id == ident and r_seq == icmp_seq:
                            return ProbeSample(seq=seq, ip=sender_ip, rtt_ms=elapsed_ms, status="destination")
                    elif icmp_type in (ICMPV6_TIME_EXCEEDED, ICMPV6_DEST_UNREACHABLE) and len(data) >= 8 + 40 + 8:
                        r_id, r_seq = struct.unpack("!HH", data[8 + 40 + 4 : 8 + 40 + 8])
                        if r_id == ident and r_seq == icmp_seq:
                            status = "reply" if icmp_type == ICMPV6_TIME_EXCEEDED else "unreachable"
                            return ProbeSample(seq=seq, ip=sender_ip, rtt_ms=elapsed_ms, status=status)
        except OSError:
            return ProbeSample(seq=seq, status="timeout")
        finally:
            sock.close()

    def close(self) -> None:
        return None


def parse_system_traceroute(output: str, dest_ip: str) -> list[HopResult]:
    """Parse stdout from Linux `traceroute`/`tracepath` or Windows `tracert`."""
    hops: list[HopResult] = []
    line_re = re.compile(r"^\s*(\d+)[:\s]+(.+)$")
    ip_re = re.compile(r"(?:\b\d{1,3}(?:\.\d{1,3}){3}\b|\[?[0-9a-fA-F:]{2,}\]?)")
    rtt_re = re.compile(r"<?(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)

    for raw_line in output.splitlines():
        match = line_re.match(raw_line)
        if not match:
            continue
        ttl = int(match.group(1))
        body = match.group(2).strip()
        if not body or body.lower().startswith("tracing route"):
            continue
        if re.fullmatch(r"[\*\s]+|no reply", body, flags=re.IGNORECASE):
            hops.append(HopResult(ttl=ttl, sent=3, received=0, loss_pct=100.0))
            continue

        found_ips: list[str] = []
        for token in ip_re.findall(body):
            candidate = token.strip("[]")
            try:
                ip_obj = ipaddress.ip_address(candidate)
                normalized = str(ip_obj)
                if normalized not in found_ips:
                    found_ips.append(normalized)
            except ValueError:
                continue

        rtts = [float(v) for v in rtt_re.findall(body)]
        stars = body.count("*")
        probes: list[ProbeSample] = []
        seq = 1
        primary = found_ips[0] if found_ips else None
        for idx, rtt in enumerate(rtts):
            ip_for_sample = found_ips[idx] if idx < len(found_ips) else primary
            status = "destination" if ip_for_sample == dest_ip else "reply"
            probes.append(ProbeSample(seq=seq, ip=ip_for_sample, rtt_ms=rtt, status=status))
            seq += 1
        for _ in range(stars):
            probes.append(ProbeSample(seq=seq, status="timeout"))
            seq += 1

        if not probes and primary:
            status = "destination" if primary == dest_ip else "reply"
            probes.append(ProbeSample(seq=1, ip=primary, status=status))

        hops.append(build_hop_result(ttl, probes))

    return hops


def select_backend(ip_version: int) -> Optional[ProbeBackend]:
    """Select the fastest available native probe backend for this platform."""
    candidates: list[Callable[[], ProbeBackend]] = []
    if os.name == "nt":
        candidates.append(lambda: WindowsIcmpBackend(ip_version))
    else:
        candidates.append(lambda: RawIcmpBackend(ip_version))
        candidates.append(lambda: UdpRecvErrBackend(ip_version))

    for factory in candidates:
        try:
            return factory()
        except OSError:
            continue
    return None


def _run_system_fallback(
    dest_ip: str,
    ip_version: int,
    max_hops: int,
    probes_per_hop: int,
    timeout: float,
) -> tuple[str, list[HopResult]]:
    """Last-resort fallback to system traceroute/tracepath/tracert."""
    wait_s = max(1, int(round(timeout)))
    if shutil.which("traceroute"):
        flag = "-4" if ip_version == 4 else "-6"
        cmd = ["traceroute", flag, "-n", "-m", str(max_hops), "-q", str(probes_per_hop), "-w", str(wait_s), dest_ip]
        method = "system-traceroute"
    elif shutil.which("tracepath"):
        flag = "-4" if ip_version == 4 else "-6"
        cmd = ["tracepath", flag, "-n", "-m", str(max_hops), dest_ip]
        method = "system-tracepath"
    elif shutil.which("tracert"):
        flag = "-4" if ip_version == 4 else "-6"
        cmd = ["tracert", flag, "-d", "-h", str(max_hops), "-w", str(int(timeout * 1000)), dest_ip]
        method = "system-tracert"
    else:
        raise RuntimeError("No traceroute backend available (raw sockets restricted and no system traceroute found)")

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=max(30, max_hops * wait_s * 2))
    return method, parse_system_traceroute(proc.stdout, dest_ip)


def compute_jitter(rtts: Sequence[float]) -> Optional[float]:
    """Mean absolute delta between consecutive RTT samples."""
    if len(rtts) < 2:
        return None
    deltas = [abs(rtts[idx] - rtts[idx - 1]) for idx in range(1, len(rtts))]
    return sum(deltas) / len(deltas)


def build_hop_result(ttl: int, probes: Sequence[ProbeSample]) -> HopResult:
    """Aggregate probe samples for a single TTL into a HopResult."""
    ordered_probes = sorted(probes, key=lambda p: p.seq)
    sent = len(ordered_probes)
    replies = [p for p in ordered_probes if p.status in ("reply", "destination", "unreachable") and p.ip]
    received = len(replies)
    loss_pct = 100.0 if sent == 0 else ((sent - received) / sent) * 100.0

    counts = Counter(p.ip for p in replies if p.ip)
    ips = [ip for ip, _ in counts.most_common()]
    primary_ip = ips[0] if ips else None

    rtts = [p.rtt_ms for p in replies if p.rtt_ms is not None]
    min_ms = min(rtts) if rtts else None
    avg_ms = (sum(rtts) / len(rtts)) if rtts else None
    max_ms = max(rtts) if rtts else None
    jitter_ms = compute_jitter(rtts)

    ip_scope: Optional[str] = None
    if primary_ip:
        try:
            ip_scope = classify_ip(ipaddress.ip_address(primary_ip))
        except ValueError:
            ip_scope = None

    return HopResult(
        ttl=ttl,
        ips=ips,
        primary_ip=primary_ip,
        ip_scope=ip_scope,
        sent=sent,
        received=received,
        loss_pct=loss_pct,
        min_ms=min_ms,
        avg_ms=avg_ms,
        max_ms=max_ms,
        jitter_ms=jitter_ms,
        probes=list(ordered_probes),
    )


def analyze_hops(hops: list[HopResult]) -> tuple[Optional[int], list[dict[str, object]]]:
    """Detect ECMP, packet loss, routing loops, and largest latency spike."""
    seen_public_ttls: dict[str, list[int]] = {}
    prev_avg: Optional[float] = None
    best_jump_ttl: Optional[int] = None
    best_jump_ms = 0.0

    for hop in hops:
        hop.anomalies = []
        if len(hop.ips) > 1:
            hop.anomalies.append("ecmp")
        if 0.0 < hop.loss_pct < 100.0:
            hop.anomalies.append("loss")

        if hop.primary_ip and is_public_ip(hop.primary_ip):
            seen_public_ttls.setdefault(hop.primary_ip, []).append(hop.ttl)

        if hop.avg_ms is not None:
            if prev_avg is not None:
                jump = hop.avg_ms - prev_avg
                if (jump >= 30.0 or (jump >= 15.0 and prev_avg > 0 and hop.avg_ms >= prev_avg * 1.8)) and jump > best_jump_ms:
                    best_jump_ms = jump
                    best_jump_ttl = hop.ttl
            prev_avg = hop.avg_ms

    loops: list[dict[str, object]] = []
    loop_ttls: set[int] = set()
    for ip, ttls in seen_public_ttls.items():
        if len(ttls) >= 2 and (max(ttls) - min(ttls)) >= 2:
            loops.append({"ip": ip, "ttls": ttls})
            loop_ttls.update(ttls)

    for hop in hops:
        if hop.ttl in loop_ttls and "loop" not in hop.anomalies:
            hop.anomalies.append("loop")
        if best_jump_ttl is not None and hop.ttl == best_jump_ttl and "spike" not in hop.anomalies:
            hop.anomalies.append("spike")

    return best_jump_ttl, loops


def check_tcp_reachability(host: str, dest_ip: str, port: int, timeout: float = 2.0) -> TcpCheckResult:
    """Measure TCP handshake reachability and RTT (works non-admin cross-platform)."""
    start = time.perf_counter()
    try:
        with socket.create_connection((dest_ip, port), timeout=timeout):
            rtt_ms = (time.perf_counter() - start) * 1000.0
        return TcpCheckResult(host=host, ip=dest_ip, port=port, reachable=True, rtt_ms=rtt_ms)
    except OSError as exc:
        return TcpCheckResult(host=host, ip=dest_ip, port=port, reachable=False, error=str(exc))


def _enrich_trace_result(
    result: TraceResult,
    do_dns: bool,
    do_geo: bool,
    provider: str,
    geo_timeout: float,
    rdns_resolver: Optional[Callable[[Sequence[str]], dict[str, Optional[str]]]] = None,
    geo_enricher: Callable[..., dict[str, IPResult]] = enrich_ips,
) -> None:
    all_ips = [ip for hop in result.hops for ip in hop.ips]
    unique_ips = list(dict.fromkeys(all_ips))
    if not unique_ips:
        return

    dns_map: dict[str, Optional[str]] = {}
    geo_map: dict[str, IPResult] = {}

    active_rdns = rdns_resolver if rdns_resolver is not None else fast_reverse_dns_batch
    if do_dns and do_geo:
        with ThreadPoolExecutor(max_workers=2) as executor:
            dns_future = executor.submit(active_rdns, unique_ips)
            geo_future = executor.submit(geo_enricher, unique_ips, provider=provider, timeout=geo_timeout)
            dns_map = dns_future.result()
            geo_map = geo_future.result()
    elif do_dns:
        dns_map = active_rdns(unique_ips)
    elif do_geo:
        geo_map = geo_enricher(unique_ips, provider=provider, timeout=geo_timeout)

    countries: list[str] = []
    asns: list[str] = []
    for hop in result.hops:
        if hop.primary_ip:
            geo = geo_map.get(hop.primary_ip)
            hop.geo = geo
            hop.hostname = dns_map.get(hop.primary_ip) or (geo.reverse_dns if geo else None)
            if geo:
                country_label = geo.country_code or geo.country
                if country_label and country_label not in countries:
                    countries.append(country_label)
                asn_label = geo.as_name or geo.asn
                if asn_label and asn_label not in asns:
                    asns.append(asn_label)

    result.countries = countries
    result.asns = asns


def _probe_parallel_round(
    backend: ProbeBackend,
    dest_ip: str,
    max_hops: int,
    probes_per_hop: int,
    timeout_ms: int,
    workers: int,
    seq_offset: int = 0,
) -> tuple[dict[int, list[ProbeSample]], Optional[int]]:
    """Probe TTLs 1..max_hops concurrently, stopping beyond destination TTL."""
    samples_by_ttl: dict[int, list[ProbeSample]] = {ttl: [] for ttl in range(1, max_hops + 1)}
    dest_ttl: Optional[int] = None
    next_ttl = 1
    in_flight: dict[Future[ProbeSample], tuple[int, int]] = {}

    def _submit_ttl(executor: ThreadPoolExecutor, ttl: int) -> None:
        for idx in range(probes_per_hop):
            seq = seq_offset + idx + 1
            fut = executor.submit(backend.probe, dest_ip, ttl, seq, timeout_ms)
            in_flight[fut] = (ttl, seq)

    pool_size = max(1, min(workers, max_hops * probes_per_hop))
    with ThreadPoolExecutor(max_workers=pool_size) as executor:
        while next_ttl <= max_hops and len(in_flight) < pool_size:
            _submit_ttl(executor, next_ttl)
            next_ttl += 1

        while in_flight:
            done, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
            for fut in done:
                ttl, seq = in_flight.pop(fut)
                try:
                    sample = fut.result()
                except Exception:
                    sample = ProbeSample(seq=seq, status="timeout")
                samples_by_ttl[ttl].append(sample)
                if sample.status == "destination" or (sample.ip == dest_ip):
                    if dest_ttl is None or ttl < dest_ttl:
                        dest_ttl = ttl

            while next_ttl <= max_hops and len(in_flight) < pool_size:
                if dest_ttl is not None and next_ttl > dest_ttl:
                    break
                _submit_ttl(executor, next_ttl)
                next_ttl += 1

    return samples_by_ttl, dest_ttl


def _trim_hops(
    samples_by_ttl: dict[int, list[ProbeSample]],
    dest_ttl: Optional[int],
    dest_ip: str,
) -> list[HopResult]:
    """Build HopResult list and trim trailing silent hops beyond destination."""
    if dest_ttl is not None:
        cutoff = dest_ttl
    else:
        responding_ttls = [
            ttl
            for ttl, samples in samples_by_ttl.items()
            if any(s.ip for s in samples)
        ]
        cutoff = max(responding_ttls) if responding_ttls else len(samples_by_ttl)

    hops: list[HopResult] = []
    for ttl in range(1, cutoff + 1):
        samples = samples_by_ttl.get(ttl, [])
        if not samples:
            continue
        hop = build_hop_result(ttl, samples)
        hops.append(hop)
        if hop.primary_ip == dest_ip and dest_ttl is not None and ttl >= dest_ttl:
            break
    return hops


def trace_target(
    raw_target: str,
    max_hops: int = DEFAULT_MAX_HOPS,
    probes_per_hop: int = DEFAULT_PROBES,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    family: Optional[int] = None,
    do_dns: bool = True,
    do_geo: bool = True,
    provider: str = "auto",
    geo_timeout: float = 10.0,
    tcp_port: Optional[int] = DEFAULT_TCP_PORT,
    auto_tcp_check: bool = True,
    force_tcp_check: bool = False,
    backend: Optional[ProbeBackend] = None,
) -> TraceResult:
    """Run a single parallel traceroute to `raw_target`."""
    started = time.perf_counter()
    try:
        dest_ip, hostname, ip_obj = resolve_target(raw_target, family=family)
    except ProviderError as exc:
        return TraceResult(target=raw_target, max_hops=max_hops, probes_per_hop=probes_per_hop, error=str(exc))

    if not dest_ip or ip_obj is None:
        return TraceResult(
            target=raw_target,
            max_hops=max_hops,
            probes_per_hop=probes_per_hop,
            error="Please provide a valid IP address, domain, or URL to trace.",
        )

    display_target = hostname or dest_ip
    ip_version = ip_obj.version
    timeout_ms = max(100, int(timeout * 1000))

    owns_backend = False
    active_backend = backend
    if active_backend is None:
        active_backend = select_backend(ip_version)
        owns_backend = active_backend is not None

    method = active_backend.name if active_backend is not None else "unknown"
    hops: list[HopResult] = []
    dest_ttl: Optional[int] = None

    try:
        if active_backend is not None:
            samples_by_ttl, dest_ttl = _probe_parallel_round(
                active_backend,
                dest_ip=dest_ip,
                max_hops=max_hops,
                probes_per_hop=probes_per_hop,
                timeout_ms=timeout_ms,
                workers=workers,
            )
            hops = _trim_hops(samples_by_ttl, dest_ttl, dest_ip)
        else:
            method, hops = _run_system_fallback(dest_ip, ip_version, max_hops, probes_per_hop, timeout)
            for hop in hops:
                if dest_ip in hop.ips:
                    dest_ttl = hop.ttl
                    break
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        return TraceResult(
            target=display_target,
            resolved_ip=dest_ip,
            ip_version=ip_version,
            method=method,
            max_hops=max_hops,
            probes_per_hop=probes_per_hop,
            error=str(exc),
        )
    finally:
        if owns_backend and active_backend is not None:
            active_backend.close()

    reached = dest_ttl is not None
    bottleneck_ttl, loops = analyze_hops(hops)

    result = TraceResult(
        target=display_target,
        resolved_ip=dest_ip,
        ip_version=ip_version,
        method=method,
        reached=reached,
        max_hops=max_hops,
        probes_per_hop=probes_per_hop,
        rounds=1,
        elapsed_ms=(time.perf_counter() - started) * 1000.0,
        hops=hops,
        bottleneck_ttl=bottleneck_ttl,
        loops=loops,
    )

    # Run TCP reachability check when requested or when ICMP didn't reach the destination.
    if tcp_port is not None and (force_tcp_check or (not reached and auto_tcp_check)):
        result.tcp_check = check_tcp_reachability(display_target, dest_ip, port=tcp_port, timeout=max(1.5, timeout))

    _enrich_trace_result(result, do_dns=do_dns, do_geo=do_geo, provider=provider, geo_timeout=geo_timeout)
    result.elapsed_ms = (time.perf_counter() - started) * 1000.0
    return result


def watch_trace(
    raw_target: str,
    on_round: Optional[Callable[[TraceResult], None]] = None,
    count: Optional[int] = None,
    interval: float = DEFAULT_WATCH_INTERVAL,
    max_hops: int = DEFAULT_MAX_HOPS,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    family: Optional[int] = None,
    do_dns: bool = True,
    do_geo: bool = True,
    provider: str = "auto",
    geo_timeout: float = 10.0,
    tcp_port: Optional[int] = DEFAULT_TCP_PORT,
    auto_tcp_check: bool = True,
    force_tcp_check: bool = False,
    backend: Optional[ProbeBackend] = None,
) -> TraceResult:
    """Run MTR-style repeated probe rounds, accumulating stats per hop."""
    started = time.perf_counter()
    try:
        dest_ip, hostname, ip_obj = resolve_target(raw_target, family=family)
    except ProviderError as exc:
        return TraceResult(target=raw_target, max_hops=max_hops, probes_per_hop=1, error=str(exc))

    if not dest_ip or ip_obj is None:
        return TraceResult(
            target=raw_target,
            max_hops=max_hops,
            probes_per_hop=1,
            error="Please provide a valid IP address, domain, or URL to trace.",
        )

    display_target = hostname or dest_ip
    ip_version = ip_obj.version
    timeout_ms = max(100, int(timeout * 1000))

    owns_backend = False
    active_backend = backend
    if active_backend is None:
        active_backend = select_backend(ip_version)
        if active_backend is None:
            return TraceResult(
                target=display_target,
                resolved_ip=dest_ip,
                ip_version=ip_version,
                max_hops=max_hops,
                probes_per_hop=1,
                error="Continuous --watch mode requires a native ICMP or UDP/IP_RECVERR backend.",
            )
        owns_backend = True

    accumulated: dict[int, list[ProbeSample]] = {ttl: [] for ttl in range(1, max_hops + 1)}
    known_dns: dict[str, Optional[str]] = {}
    known_geo: dict[str, IPResult] = {}
    checked_ips: set[str] = set()
    best_dest_ttl: Optional[int] = None
    last_result = TraceResult(
        target=display_target,
        resolved_ip=dest_ip,
        ip_version=ip_version,
        method=active_backend.name,
        max_hops=max_hops,
        probes_per_hop=1,
    )

    try:
        round_idx = 0
        while count is None or round_idx < count:
            round_idx += 1
            round_samples, dest_ttl = _probe_parallel_round(
                active_backend,
                dest_ip=dest_ip,
                max_hops=max_hops,
                probes_per_hop=1,
                timeout_ms=timeout_ms,
                workers=workers,
                seq_offset=round_idx - 1,
            )
            if dest_ttl is not None and (best_dest_ttl is None or dest_ttl < best_dest_ttl):
                best_dest_ttl = dest_ttl

            for ttl, samples in round_samples.items():
                if samples:
                    accumulated[ttl].extend(samples)

            hops = _trim_hops(accumulated, best_dest_ttl, dest_ip)
            bottleneck_ttl, loops = analyze_hops(hops)

            new_ips = [ip for h in hops for ip in h.ips if ip not in checked_ips]
            if new_ips:
                checked_ips.update(new_ips)
                if do_dns:
                    known_dns.update(fast_reverse_dns_batch(new_ips))
                if do_geo:
                    known_geo.update(enrich_ips(new_ips, provider=provider, timeout=geo_timeout))

            countries: list[str] = []
            asns: list[str] = []
            for hop in hops:
                if hop.primary_ip:
                    geo = known_geo.get(hop.primary_ip)
                    hop.geo = geo
                    hop.hostname = known_dns.get(hop.primary_ip) or (geo.reverse_dns if geo else None)
                    if geo:
                        cl = geo.country_code or geo.country
                        if cl and cl not in countries:
                            countries.append(cl)
                        al = geo.as_name or geo.asn
                        if al and al not in asns:
                            asns.append(al)

            last_result = TraceResult(
                target=display_target,
                resolved_ip=dest_ip,
                ip_version=ip_version,
                method=active_backend.name,
                reached=best_dest_ttl is not None,
                max_hops=max_hops,
                probes_per_hop=round_idx,
                rounds=round_idx,
                elapsed_ms=(time.perf_counter() - started) * 1000.0,
                hops=hops,
                countries=countries,
                asns=asns,
                bottleneck_ttl=bottleneck_ttl,
                loops=loops,
            )

            if on_round is not None:
                on_round(last_result)

            if count is not None and round_idx >= count:
                break
            time.sleep(max(0.0, interval))
    except KeyboardInterrupt:
        pass
    finally:
        if owns_backend:
            active_backend.close()

    if tcp_port is not None and (force_tcp_check or (not last_result.reached and auto_tcp_check)) and last_result.ok:
        last_result.tcp_check = check_tcp_reachability(display_target, dest_ip, port=tcp_port, timeout=max(1.5, timeout))
    last_result.elapsed_ms = (time.perf_counter() - started) * 1000.0
    return last_result
