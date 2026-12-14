from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import sqlite3

from .models import Finding


@dataclass
class DiffResult:
    new_findings: list[Finding] = field(default_factory=list)
    new_hosts_by_service: dict[str, list[str]] = field(default_factory=dict)
    total_tracked_services: int = 0


class StateStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path))
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS known_findings (
                finding_key TEXT PRIMARY KEY,
                service_id TEXT NOT NULL,
                service_name TEXT NOT NULL,
                vendor TEXT NOT NULL,
                category TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                first_seen TEXT,
                last_seen TEXT,
                total_hits INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS known_hosts (
                finding_key TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                first_seen TEXT,
                last_seen TEXT,
                PRIMARY KEY (finding_key, src_ip)
            );
            """
        )
        self.conn.commit()

    def sync_and_diff(self, findings: list[Finding]) -> DiffResult:
        cur = self.conn.cursor()
        new_findings: list[Finding] = []
        new_hosts_by_service: dict[str, list[str]] = {}

        for f in findings:
            key = f.finding_key or f.service_id
            cur.execute("SELECT total_hits FROM known_findings WHERE finding_key = ?", (key,))
            row = cur.fetchone()

            if row is None:
                new_findings.append(f)
                cur.execute(
                    """
                    INSERT INTO known_findings
                    (finding_key, service_id, service_name, vendor, category, risk_level, first_seen, last_seen, total_hits)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        key,
                        f.service_id,
                        f.service_name,
                        f.vendor,
                        f.category,
                        f.risk_level,
                        f.first_seen,
                        f.last_seen,
                        f.hit_count,
                    ),
                )
            else:
                cur.execute(
                    """
                    UPDATE known_findings
                    SET last_seen = CASE WHEN ? != '' THEN ? ELSE last_seen END,
                        total_hits = total_hits + ?
                    WHERE finding_key = ?
                    """,
                    (f.last_seen, f.last_seen, f.hit_count, key),
                )

            fresh_hosts: list[str] = []
            for host in sorted(f.src_hosts):
                cur.execute(
                    "SELECT 1 FROM known_hosts WHERE finding_key = ? AND src_ip = ?",
                    (key, host),
                )
                if cur.fetchone() is None:
                    if row is not None:
                        fresh_hosts.append(host)
                    cur.execute(
                        """
                        INSERT INTO known_hosts (finding_key, src_ip, first_seen, last_seen)
                        VALUES (?, ?, ?, ?)
                        """,
                        (key, host, f.first_seen, f.last_seen),
                    )
                else:
                    cur.execute(
                        """
                        UPDATE known_hosts
                        SET last_seen = CASE WHEN ? != '' THEN ? ELSE last_seen END
                        WHERE finding_key = ? AND src_ip = ?
                        """,
                        (f.last_seen, f.last_seen, key, host),
                    )

            if fresh_hosts:
                new_hosts_by_service[f.service_name] = fresh_hosts

        self.conn.commit()
        cur.execute("SELECT COUNT(*) FROM known_findings")
        total_tracked = int(cur.fetchone()[0])
        return DiffResult(
            new_findings=new_findings,
            new_hosts_by_service=new_hosts_by_service,
            total_tracked_services=total_tracked,
        )

    def close(self) -> None:
        self.conn.close()