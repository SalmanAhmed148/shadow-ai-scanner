import gzip
from pathlib import Path
from shadow_ai_scanner.demo import run_demo_scenario
from shadow_ai_scanner.engine import DetectionEngine
from shadow_ai_scanner.models import NetworkObservation
from shadow_ai_scanner.parsers.dns_proxy import parse_dns_log, parse_squid_log
from shadow_ai_scanner.parsers.suricata import parse_suricata_eve
from shadow_ai_scanner.parsers.zeek import parse_zeek_dir
from shadow_ai_scanner.state import StateStore

FP_PATH = Path(__file__).resolve().parents[1] / "data" / "fingerprints.yaml"
POLICY_PATH = Path(__file__).resolve().parents[1] / "examples" / "policy.yaml"


def test_false_positive_immunity():
    engine = DetectionEngine(FP_PATH)
    benign = [
        NetworkObservation("2026-12-14 12:00:00Z", "10.0.0.5", "8.8.8.8", 53, "dns", "google.com", "zeek:dns"),
        NetworkObservation("2026-12-14 12:00:01Z", "10.0.0.5", "1.1.1.1", 443, "tls", "cloudflare.com", "zeek:ssl"),
        NetworkObservation("2026-12-14 12:00:02Z", "10.0.0.5", "140.82.121.4", 443, "tls", "github.com", "zeek:ssl"),
        NetworkObservation("2026-12-14 12:00:03Z", "10.0.0.5", "10.0.0.20", 8080, "tcp", "10.0.0.20:8080", "zeek:conn"),
    ]
    assert engine.evaluate(benign) == []


def test_normalization_and_wildcards():
    engine = DetectionEngine(FP_PATH)
    obs = [
        NetworkObservation("2026-12-14 12:00:00Z", "10.0.0.5", "8.8.8.8", 53, "dns", "ChatGPT.COM.", "zeek:dns"),
        NetworkObservation("2026-12-14 12:00:01Z", "10.0.0.5", "104.18.1.1", 443, "tls", "ws.chatgpt.com:443", "zeek:ssl"),
    ]
    findings = engine.evaluate(obs)
    assert len(findings) == 1
    assert findings[0].service_id == "openai-chatgpt"
    assert findings[0].hit_count == 2


def test_policy_classification():
    engine = DetectionEngine(FP_PATH, policy_path=POLICY_PATH)
    obs = [
        NetworkObservation("2026-12-14 12:00:00Z", "10.0.0.5", "8.8.8.8", 53, "dns", "api.githubcopilot.com", "zeek:dns"),
        NetworkObservation("2026-12-14 12:00:01Z", "10.0.0.5", "8.8.8.8", 53, "dns", "generativelanguage.googleapis.com", "zeek:dns"),
        NetworkObservation("2026-12-14 12:00:02Z", "10.0.0.5", "8.8.8.8", 53, "dns", "chat.deepseek.com", "zeek:dns"),
        NetworkObservation("2026-12-14 12:00:03Z", "10.0.0.5", "8.8.8.8", 53, "dns", "claude.ai", "zeek:dns"),
    ]
    by_id = {f.service_id: f.policy_status for f in engine.evaluate(obs)}
    assert by_id["github-copilot"] == "approved"
    assert by_id["google-ai-studio"] == "restricted"
    assert by_id["deepseek-chat"] == "prohibited"
    assert by_id["anthropic-claude"] == "unapproved"


def test_malformed_and_gzipped_logs(tmp_path: Path):
    # Gzipped Zeek log with a truncated row and a valid row
    gz_dns = tmp_path / "dns.log.gz"
    content = (
        "#separator \\x09\n"
        "#unset_field\t-\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\n"
        "1734175200.0\tC1\t10.0.0.9\n"  # truncated row should not crash
        "1734175201.0\tC2\t10.0.0.9\t50000\t10.0.0.1\t53\tudp\tclaude.ai\n"
    )
    with gzip.open(gz_dns, "wt", encoding="utf-8") as f:
        f.write(content)

    # Suricata EVE with corrupted JSON line
    eve = tmp_path / "eve.json"
    eve.write_text(
        '{"broken_json": \n'
        '{"timestamp":"2026-12-14T12:05:00.000000+0000","event_type":"tls","src_ip":"10.0.0.10","dest_ip":"1.1.1.1","dest_port":443,"tls":{"sni":"perplexity.ai"}}\n',
        encoding="utf-8",
    )

    obs_z, _ = parse_zeek_dir(tmp_path)
    obs_s, _ = parse_suricata_eve(eve)
    findings = DetectionEngine(FP_PATH).evaluate(obs_z + obs_s)
    assert {f.service_id for f in findings} == {"anthropic-claude", "perplexity"}


def test_local_llm_port_and_path_priority():
    engine = DetectionEngine(FP_PATH)
    obs = [
        NetworkObservation("2026-12-14 12:01:00Z", "10.0.0.5", "10.0.0.15", 8000, "http", "10.0.0.15", "suricata:http", "/v1/chat/completions"),
        NetworkObservation("2026-12-14 12:01:05Z", "10.0.0.5", "10.0.0.25", 11434, "tcp", "10.0.0.25:11434", "zeek:conn"),
    ]
    names = {f.service_name for f in engine.evaluate(obs)}
    assert "vLLM Inference Server (10.0.0.15:8000)" in names
    assert "Ollama Inference Server (10.0.0.25:11434)" in names


def test_pihole_and_squid_parsers(tmp_path: Path):
    pihole = tmp_path / "pihole.log"
    pihole.write_text("Dec 14 12:00:01 dnsmasq[10]: query[A] claude.ai from 192.168.1.50\n", encoding="utf-8")

    squid = tmp_path / "access.log"
    squid.write_text("1797250800.000 120 192.168.1.51 TCP_TUNNEL/200 1500 CONNECT api.openai.com:443 - HIER_DIRECT/104.18.7.192 -\n", encoding="utf-8")

    obs_dns, _ = parse_dns_log(pihole)
    obs_sq, _ = parse_squid_log(squid)
    ids = {f.service_id for f in DetectionEngine(FP_PATH).evaluate(obs_dns + obs_sq)}
    assert ids == {"anthropic-claude", "openai-api"}


def test_state_store_diff(tmp_path: Path):
    engine = DetectionEngine(FP_PATH)
    obs = [NetworkObservation("2026-12-14 12:00:00Z", "10.0.0.5", "8.8.8.8", 53, "dns", "chatgpt.com", "zeek:dns")]
    findings = engine.evaluate(obs)
    store = StateStore(tmp_path / "state.db")
    first = store.sync_and_diff(findings)
    second = store.sync_and_diff(findings)
    store.close()
    assert len(first.new_findings) == 1
    assert len(second.new_findings) == 0


def test_demo_command_runs():
    findings, files, total = run_demo_scenario(FP_PATH)
    assert len(files) >= 4
    assert total >= 10
    assert any(f.service_id == "vllm-local" for f in findings)