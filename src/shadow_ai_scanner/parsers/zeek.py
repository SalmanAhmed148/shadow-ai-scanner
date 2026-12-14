from __future__ import annotations

from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
from typing import Iterator

from ..models import NetworkObservation


def _open_text(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def _fmt_ts(raw_ts: str | float | int) -> str:
    try:
        val = float(raw_ts)
        return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except (ValueError, TypeError):
        return str(raw_ts or "")


def _iter_zeek_records(path: Path) -> Iterator[dict[str, str]]:
    fields: list[str] = []
    unset_field = "-"
    sep = "\t"

    with _open_text(path) as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("{"):
                # Zeek JSON format
                try:
                    obj = json.loads(line)
                    yield {k: "" if v is None else str(v) for k, v in obj.items()}
                except json.JSONDecodeError:
                    continue
                continue

            if line.startswith("#"):
                if line.startswith("#fields"):
                    fields = line.split(sep)[1:]
                elif line.startswith("#unset_field"):
                    parts = line.split(sep)
                    if len(parts) > 1:
                        unset_field = parts[1]
                continue

            if not fields:
                continue

            values = line.split(sep)
            row: dict[str, str] = {}
            for idx, col in enumerate(fields):
                val = values[idx] if idx < len(values) else ""
                row[col] = "" if val == unset_field else val
            yield row


def parse_zeek_dir(zeek_dir: Path) -> tuple[list[NetworkObservation], list[str]]:
    observations: list[NetworkObservation] = []
    parsed_files: list[str] = []

    patterns = ["dns.log*", "ssl.log*", "http.log*", "conn.log*"]
    for pattern in patterns:
        for file_path in sorted(zeek_dir.glob(pattern)):
            if not file_path.is_file():
                continue
            parsed_files.append(file_path.name)
            prefix = file_path.name.split(".", 1)[0]

            for row in _iter_zeek_records(file_path):
                ts = _fmt_ts(row.get("ts", ""))
                src_ip = row.get("id.orig_h", "")
                dst_ip = row.get("id.resp_h", "")
                try:
                    dst_port = int(row.get("id.resp_p") or 0)
                except ValueError:
                    dst_port = 0

                if prefix == "dns" and row.get("query"):
                    observations.append(
                        NetworkObservation(
                            timestamp=ts,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=dst_port or 53,
                            protocol="dns",
                            indicator=row["query"],
                            source_log="zeek:dns",
                        )
                    )
                elif prefix == "ssl" and row.get("server_name"):
                    observations.append(
                        NetworkObservation(
                            timestamp=ts,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=dst_port or 443,
                            protocol="tls",
                            indicator=row["server_name"],
                            source_log="zeek:ssl",
                        )
                    )
                elif prefix == "http" and row.get("host"):
                    observations.append(
                        NetworkObservation(
                            timestamp=ts,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=dst_port or 80,
                            protocol="http",
                            indicator=row["host"],
                            source_log="zeek:http",
                            http_path=row.get("uri", ""),
                        )
                    )
                elif prefix == "conn" and dst_ip and dst_port:
                    observations.append(
                        NetworkObservation(
                            timestamp=ts,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=dst_port,
                            protocol=row.get("proto", "tcp"),
                            indicator=f"{dst_ip}:{dst_port}",
                            source_log="zeek:conn",
                        )
                    )

    return observations, parsed_files