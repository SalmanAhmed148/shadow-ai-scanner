from __future__ import annotations

import gzip
import json
from pathlib import Path

from ..models import NetworkObservation


def _open_text(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def _normalize_eve_ts(raw: str) -> str:
    if not raw:
        return ""
    # Convert "2026-12-14T12:00:00.123456+0000" -> "2026-12-14 12:00:00Z"
    clean = raw.replace("T", " ")
    if "." in clean:
        clean = clean.split(".", 1)[0] + "Z"
    return clean


def parse_suricata_eve(eve_path: Path) -> tuple[list[NetworkObservation], list[str]]:
    observations: list[NetworkObservation] = []
    if not eve_path.is_file():
        return observations, []

    with _open_text(eve_path) as handle:
        for line in handle:
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue

            event_type = ev.get("event_type", "")
            ts = _normalize_eve_ts(str(ev.get("timestamp", "")))
            src_ip = str(ev.get("src_ip", ""))
            dst_ip = str(ev.get("dest_ip", ""))
            try:
                dst_port = int(ev.get("dest_port") or 0)
            except (ValueError, TypeError):
                dst_port = 0
            proto = str(ev.get("proto", "")).lower()

            if event_type == "dns":
                dns_obj = ev.get("dns") or {}
                rrname = dns_obj.get("rrname")
                if not rrname and isinstance(dns_obj.get("queries"), list) and dns_obj["queries"]:
                    rrname = dns_obj["queries"][0].get("rrname")
                if rrname:
                    observations.append(
                        NetworkObservation(
                            timestamp=ts,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=dst_port or 53,
                            protocol="dns",
                            indicator=str(rrname),
                            source_log="suricata:dns",
                        )
                    )

            elif event_type == "tls":
                sni = (ev.get("tls") or {}).get("sni")
                if sni:
                    observations.append(
                        NetworkObservation(
                            timestamp=ts,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=dst_port or 443,
                            protocol="tls",
                            indicator=str(sni),
                            source_log="suricata:tls",
                        )
                    )

            elif event_type == "http":
                http_obj = ev.get("http") or {}
                hostname = http_obj.get("hostname")
                url = str(http_obj.get("url", ""))
                if hostname:
                    observations.append(
                        NetworkObservation(
                            timestamp=ts,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=dst_port or 80,
                            protocol="http",
                            indicator=str(hostname),
                            source_log="suricata:http",
                            http_path=url,
                        )
                    )

            elif event_type == "flow" and dst_ip and dst_port:
                observations.append(
                    NetworkObservation(
                        timestamp=ts,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        protocol=proto or "tcp",
                        indicator=f"{dst_ip}:{dst_port}",
                        source_log="suricata:flow",
                    )
                )

    return observations, [eve_path.name]