from __future__ import annotations

import fnmatch
import ipaddress
from pathlib import Path
import yaml

from .models import Finding, LocalLLMSignature, NetworkObservation, ServiceFingerprint

COMMON_WEB_PORTS = {80, 443, 3000, 4000, 5000, 8000, 8080, 8443}


def _normalize_host(raw: str) -> str:
    host = raw.strip().lower().rstrip(".")
    if ":" in host and not host.startswith("["):
        host = host.split(":", 1)[0]
    return host


def _is_private_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


class DetectionEngine:
    def __init__(self, fingerprint_path: Path, policy_path: Path | None = None) -> None:
        self.services: list[ServiceFingerprint] = []
        self.local_llms: list[LocalLLMSignature] = []
        self.policy: dict[str, set[str]] = {
            "approved": set(),
            "restricted": set(),
            "prohibited": set(),
        }
        self._load_fingerprints(fingerprint_path)
        if policy_path and policy_path.exists():
            self._load_policy(policy_path)

    def _load_fingerprints(self, path: Path) -> None:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for item in raw.get("services", []):
            self.services.append(
                ServiceFingerprint(
                    id=item["id"],
                    name=item["name"],
                    vendor=item.get("vendor", "Unknown"),
                    category=item.get("category", "uncategorized"),
                    risk_level=item.get("risk_level", "medium").lower(),
                    risk_reason=item.get("risk_reason", ""),
                    domains=[_normalize_host(d) for d in item.get("domains", [])],
                    sni_patterns=[_normalize_host(s) for s in item.get("sni_patterns", [])],
                    auth_endpoints=[_normalize_host(a) for a in item.get("auth_endpoints", [])],
                )
            )
        for item in raw.get("local_llm_signatures", []):
            self.local_llms.append(
                LocalLLMSignature(
                    id=item["id"],
                    name=item["name"],
                    default_ports=[int(p) for p in item.get("default_ports", [])],
                    http_paths=item.get("http_paths", []),
                    risk_level=item.get("risk_level", "high").lower(),
                    risk_reason=item.get("risk_reason", ""),
                )
            )

    def _load_policy(self, path: Path) -> None:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for status in ("approved", "restricted", "prohibited"):
            self.policy[status] = set(raw.get(status, []))

    def _policy_for(self, service_id: str) -> str:
        for status, ids in self.policy.items():
            if service_id in ids:
                return status
        return "unapproved"

    def _match_host_pattern(self, host: str, pattern: str) -> bool:
        if "*" in pattern:
            return fnmatch.fnmatch(host, pattern)
        return host == pattern or host.endswith("." + pattern)

    def match_observation(self, obs: NetworkObservation) -> tuple[str, str, str, str, str, str] | None:
        """Returns (finding_key, name, vendor, category, risk_level, risk_reason) if matched."""
        host = _normalize_host(obs.indicator)
        if host:
            for svc in self.services:
                patterns = svc.domains + svc.sni_patterns + svc.auth_endpoints
                if any(self._match_host_pattern(host, pat) for pat in patterns):
                    return (
                        svc.id,
                        svc.name,
                        svc.vendor,
                        svc.category,
                        svc.risk_level,
                        svc.risk_reason,
                    )

        # Check internal RFC1918 shadow LLM servers
        if obs.dst_ip and _is_private_ip(obs.dst_ip) and obs.src_ip != obs.dst_ip:
            best_llm: LocalLLMSignature | None = None
            best_score = 0
            for llm in self.local_llms:
                port_match = obs.dst_port in llm.default_ports
                path_match = bool(obs.http_path) and any(
                    obs.http_path.startswith(p) for p in llm.http_paths
                )
                score = 0
                if port_match and path_match:
                    score = 3
                elif path_match:
                    score = 2
                elif port_match and obs.dst_port not in COMMON_WEB_PORTS:
                    score = 1
                if score > best_score:
                    best_score = score
                    best_llm = llm

            if best_llm is not None:
                return (
                    f"{best_llm.id}:{obs.dst_ip}:{obs.dst_port}",
                    f"{best_llm.name} ({obs.dst_ip}:{obs.dst_port})",
                    "Self-Hosted",
                    "local_llm",
                    best_llm.risk_level,
                    best_llm.risk_reason,
                )
                if path_match or (port_match and obs.dst_port not in COMMON_WEB_PORTS):
                    return (
                        f"{llm.id}:{obs.dst_ip}:{obs.dst_port}",
                        f"{llm.name} ({obs.dst_ip}:{obs.dst_port})",
                        "Self-Hosted",
                        "local_llm",
                        llm.risk_level,
                        llm.risk_reason,
                    )
        return None

    def evaluate(self, observations: list[NetworkObservation]) -> list[Finding]:
        findings: dict[str, Finding] = {}
        for obs in observations:
            matched = self.match_observation(obs)
            if not matched:
                continue
            finding_key, name, vendor, category, risk_level, risk_reason = matched
            base_id = finding_key.split(":", 1)[0]
            if finding_key not in findings:
                findings[finding_key] = Finding(
                    service_id=base_id,
                    service_name=name,
                    vendor=vendor,
                    category=category,
                    risk_level=risk_level,
                    risk_reason=risk_reason,
                    policy_status=self._policy_for(base_id),
                    finding_key=finding_key,
                    first_seen=obs.timestamp,
                    last_seen=obs.timestamp,
                )
            f = findings[finding_key]
            f.hit_count += 1
            if obs.src_ip:
                f.src_hosts.add(obs.src_ip)
            if obs.indicator:
                f.indicators_seen.add(obs.indicator)
            f.sources.add(obs.source_log)
            if obs.timestamp:
                if not f.first_seen or obs.timestamp < f.first_seen:
                    f.first_seen = obs.timestamp
                if not f.last_seen or obs.timestamp > f.last_seen:
                    f.last_seen = obs.timestamp

        risk_order = {"high": 0, "medium": 1, "low": 2}
        return sorted(
            findings.values(),
            key=lambda x: (risk_order.get(x.risk_level, 9), -x.hit_count, x.service_name),
        )