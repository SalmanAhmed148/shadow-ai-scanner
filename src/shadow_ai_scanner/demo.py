from __future__ import annotations

from pathlib import Path
import tempfile

from .engine import DetectionEngine
from .parsers.dns_proxy import parse_dns_log, parse_squid_log
from .parsers.suricata import parse_suricata_eve
from .parsers.zeek import parse_zeek_dir
from .report import render_html, render_markdown

DEMO_ZEEK_DNS = """#separator \\x09
#unset_field\t-
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery
1797250800.100000\tCD01\t10.20.1.14\t54101\t10.20.0.2\t53\tudp\tchatgpt.com
1797250812.400000\tCD02\t10.20.1.14\t54102\t10.20.0.2\t53\tudp\tauth.openai.com
1797250845.200000\tCD03\t10.20.2.31\t55110\t10.20.0.2\t53\tudp\tapi2.cursor.sh
1797250910.000000\tCD04\t10.20.2.31\t55112\t10.20.0.2\t53\tudp\tapi.githubcopilot.com
1797250960.500000\tCD05\t10.20.3.19\t56201\t10.20.0.2\t53\tudp\tgenerativelanguage.googleapis.com
1797251015.000000\tCD06\t10.20.4.50\t57301\t10.20.0.2\t53\tudp\tchat.deepseek.com
1797251030.000000\tCD07\t10.20.1.88\t58100\t10.20.0.2\t53\tudp\tgithub.com
1797251040.000000\tCD08\t10.20.1.88\t58101\t10.20.0.2\t53\tudp\tcloudflare.com
"""

DEMO_ZEEK_CONN = """#separator \\x09
#unset_field\t-
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto
1797251100.000000\tCC01\t10.20.2.31\t49120\t10.20.9.40\t11434\ttcp
1797251120.000000\tCC02\t10.20.2.45\t49125\t10.20.9.40\t11434\ttcp
1797251150.000000\tCC03\t10.20.1.10\t49130\t10.20.9.10\t8080\ttcp
"""

DEMO_SURICATA_EVE = """{"timestamp":"2026-12-14T14:15:00.000000+0000","event_type":"tls","src_ip":"10.20.1.22","dest_ip":"104.18.32.7","dest_port":443,"proto":"TCP","tls":{"sni":"claude.ai"}}
{"timestamp":"2026-12-14T14:16:30.000000+0000","event_type":"http","src_ip":"10.20.2.52","dest_ip":"10.20.9.41","dest_port":8000,"proto":"TCP","http":{"hostname":"10.20.9.41","url":"/v1/chat/completions"}}
{"timestamp":"2026-12-14T14:18:00.000000+0000","event_type":"tls","src_ip":"10.20.5.12","dest_ip":"172.64.155.10","dest_port":443,"proto":"TCP","tls":{"sni":"openrouter.ai"}}
"""

DEMO_PIHOLE_LOG = """Dec 14 14:20:01 dnsmasq[412]: query[A] perplexity.ai from 10.20.1.14
Dec 14 14:21:15 dnsmasq[412]: query[A] notebooklm.google.com from 10.20.3.19
"""

DEMO_POLICY = """# Example enterprise AI governance policy
approved:
  - github-copilot
  - glean
restricted:
  - google-ai-studio
  - openrouter
prohibited:
  - deepseek-chat
  - deepseek-api
"""


def run_demo_scenario(fp_path: Path, out_dir: Path | None = None):
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        work_dir = out_dir
        cleanup_ctx = None
    else:
        cleanup_ctx = tempfile.TemporaryDirectory(prefix="shadow_ai_demo_")
        work_dir = Path(cleanup_ctx.name)

    try:
        (work_dir / "dns.log").write_text(DEMO_ZEEK_DNS, encoding="utf-8")
        (work_dir / "conn.log").write_text(DEMO_ZEEK_CONN, encoding="utf-8")
        (work_dir / "eve.json").write_text(DEMO_SURICATA_EVE, encoding="utf-8")
        (work_dir / "pihole.log").write_text(DEMO_PIHOLE_LOG, encoding="utf-8")
        policy_file = work_dir / "policy.yaml"
        policy_file.write_text(DEMO_POLICY, encoding="utf-8")

        engine = DetectionEngine(fingerprint_path=fp_path, policy_path=policy_file)
        obs = []
        files: list[str] = []

        for fn in (
            lambda: parse_zeek_dir(work_dir),
            lambda: parse_suricata_eve(work_dir / "eve.json"),
            lambda: parse_dns_log(work_dir / "pihole.log"),
        ):
            o, f = fn()
            obs.extend(o)
            files.extend(f)

        findings = engine.evaluate(obs)
        if out_dir is not None:
            (out_dir / "demo_report.md").write_text(
                render_markdown(findings, files, len(obs)), encoding="utf-8"
            )
            (out_dir / "demo_report.html").write_text(
                render_html(findings, files, len(obs)), encoding="utf-8"
            )
        return findings, files, len(obs)
    finally:
        if cleanup_ctx is not None:
            cleanup_ctx.cleanup()