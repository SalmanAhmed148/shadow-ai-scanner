from dataclasses import dataclass, field


@dataclass
class ServiceFingerprint:
    id: str
    name: str
    vendor: str
    category: str
    risk_level: str
    risk_reason: str
    domains: list[str] = field(default_factory=list)
    sni_patterns: list[str] = field(default_factory=list)
    auth_endpoints: list[str] = field(default_factory=list)


@dataclass
class LocalLLMSignature:
    id: str
    name: str
    default_ports: list[int]
    http_paths: list[str]
    risk_level: str
    risk_reason: str


@dataclass
class NetworkObservation:
    timestamp: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    indicator: str
    source_log: str
    http_path: str = ""


@dataclass
class Finding:
    service_id: str
    service_name: str
    vendor: str
    category: str
    risk_level: str
    risk_reason: str
    policy_status: str
    finding_key: str = ""
    src_hosts: set[str] = field(default_factory=set)
    indicators_seen: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    hit_count: int = 0
    first_seen: str = ""
    last_seen: str = ""