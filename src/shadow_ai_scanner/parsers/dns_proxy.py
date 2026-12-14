from __future__ import annotations

from datetime import datetime, timezone
import gzip
import ipaddress
from pathlib import Path
import re
from urllib.parse import urlsplit

from ..models import NetworkObservation

# Pi-hole / dnsmasq: "Dec 14 12:00:01 dnsmasq[123]: query[A] chatgpt.com from 192.168.1.44"
PIHOLE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+"
    r"query\[[A-Z0-9]+\]\s+(?P<domain>\S+)\s+from\s+(?P<src_ip>\S+)"
)

# Unbound: "[1734175200] unbound[123:0] info: 192.168.1.44 chatgpt.com. A IN"
UNBOUND_RE = re.compile(
    r"^(?P<ts>(?:\[\d+\]|[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}))\s+"
    r"unbound\[\d+:\d+\]\s+info:\s+(?P<src_ip>\S+)\s+(?P<domain>\S+?)\.?\s+[A-Z]+\s+IN"
)


def _open_text(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def _fmt_epoch(raw: str) -> str:
    try:
        val = float(raw.strip("[]"))
        return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except ValueError:
        return raw


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_dns_log(log_path: Path) -> tuple[list[NetworkObservation], list[str]]:
    """Parses Pi-hole, dnsmasq, and Unbound DNS query logs."""
    observations: list[NetworkObservation] = []
    if not log_path.is_file():
        return observations, []

    with _open_text(log_path) as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            m = PIHOLE_RE.match(line)
            if m:
                observations.append(
                    NetworkObservation(
                        timestamp=m.group("ts"),
                        src_ip=m.group("src_ip"),
                        dst_ip="",
                        dst_port=53,
                        protocol="dns",
                        indicator=m.group("domain"),
                        source_log="dns:pihole",
                    )
                )
                continue

            m = UNBOUND_RE.match(line)
            if m:
                observations.append(
                    NetworkObservation(
                        timestamp=_fmt_epoch(m.group("ts")),
                        src_ip=m.group("src_ip"),
                        dst_ip="",
                        dst_port=53,
                        protocol="dns",
                        indicator=m.group("domain"),
                        source_log="dns:unbound",
                    )
                )

    return observations, [log_path.name]


def parse_squid_log(log_path: Path) -> tuple[list[NetworkObservation], list[str]]:
    """Parses standard Squid access.log lines (CONNECT tunnels and HTTP requests)."""
    observations: list[NetworkObservation] = []
    if not log_path.is_file():
        return observations, []

    with _open_text(log_path) as handle:
        for line in handle:
            parts = line.split()
            if len(parts) < 7:
                continue
            ts = _fmt_epoch(parts[0])
            src_ip = parts[2]
            method = parts[5]
            target = parts[6]

            if method == "CONNECT":
                parsed = urlsplit(f"//{target}")
                host = parsed.hostname or ""
                port = parsed.port or 443
                path = ""
            else:
                parsed = urlsplit(target)
                host = parsed.hostname or ""
                port = parsed.port or 80
                path = parsed.path or ""

            if not host:
                continue

            dst_ip = host if _is_ip(host) else ""
            observations.append(
                NetworkObservation(
                    timestamp=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=port,
                    protocol="proxy",
                    indicator=f"{host}:{port}" if dst_ip else host,
                    source_log="proxy:squid",
                    http_path=path,
                )
            )

    return observations, [log_path.name]