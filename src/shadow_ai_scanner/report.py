from __future__ import annotations

from datetime import datetime, timezone
import html

from .models import Finding
from .state import DiffResult


def render_markdown(
    findings: list[Finding],
    parsed_files: list[str],
    total_events: int,
    diff_result: DiffResult | None = None,
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    high_cnt = sum(1 for f in findings if f.risk_level == "high")
    med_cnt = sum(1 for f in findings if f.risk_level == "medium")
    low_cnt = sum(1 for f in findings if f.risk_level == "low")
    unique_hosts = sorted({h for f in findings for h in f.src_hosts})

    lines = [
        "# Shadow-AI Network Discovery Report",
        "",
        f"- **Generated (UTC):** {now}",
        f"- **Log Files Parsed ({len(parsed_files)}):** `{', '.join(parsed_files)}`",
        f"- **Network Events Inspected:** {total_events}",
        f"- **AI Services / Internal LLMs Detected:** {len(findings)} (High: {high_cnt}, Medium: {med_cnt}, Low: {low_cnt})",
        f"- **Unique Internal Source Hosts:** {len(unique_hosts)}",
        "",
        "## Telemetry Coverage & Blind-Spot Notice",
        "",
        "This report reflects passive DNS, TLS ClientHello SNI, HTTP proxy, and internal flow telemetry. "
        "Traffic using DNS-over-HTTPS (DoH), DNS-over-TLS (DoT), or TLS Encrypted Client Hello (ECH) "
        "without a TLS-inspecting proxy is invisible to passive network sensors.",
        "",
    ]

    if diff_result is not None:
        lines.extend(
            [
                "## Delta Summary (`--diff`)",
                "",
                f"- **New AI Services Since Last Scan:** {len(diff_result.new_findings)}",
                f"- **Existing Services With New Source Hosts:** {len(diff_result.new_hosts_by_service)}",
                f"- **Total Services Tracked in State DB:** {diff_result.total_tracked_services}",
                "",
            ]
        )

    lines.extend(["## Discovered AI Services & Local LLMs", ""])
    if not findings:
        lines.append("No unsanctioned AI services or internal shadow LLM servers were detected.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Risk | Service | Vendor | Category | Policy | Hosts | Hits | First Seen | Last Seen |",
            "| :--- | :--- | :--- | :--- | :--- | ---: | ---: | :--- | :--- |",
        ]
    )
    for f in findings:
        lines.append(
            f"| **{f.risk_level.upper()}** | {f.service_name} | {f.vendor} | `{f.category}` | "
            f"{f.policy_status} | {len(f.src_hosts)} | {f.hit_count} | "
            f"{f.first_seen or '-'} | {f.last_seen or '-'} |"
        )

    lines.extend(["", "## Risk & Host Breakdown", ""])
    for f in findings:
        hosts_str = ", ".join(f"`{h}`" for h in sorted(f.src_hosts)) or "Unknown"
        inds_str = ", ".join(f"`{i}`" for i in sorted(f.indicators_seen))
        lines.extend(
            [
                f"### {f.service_name} ({f.risk_level.upper()} — `{f.policy_status}`)",
                f"- **Risk Rationale:** {f.risk_reason}",
                f"- **Source Hosts:** {hosts_str}",
                f"- **Observed Indicators:** {inds_str}",
                f"- **Telemetry Sources:** {', '.join(sorted(f.sources))}",
                "",
            ]
        )

    return "\n".join(lines)


def render_html(
    findings: list[Finding],
    parsed_files: list[str],
    total_events: int,
    diff_result: DiffResult | None = None,
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    rows_html = []
    for f in findings:
        badge_cls = f"badge-{html.escape(f.risk_level)}"
        hosts = html.escape(", ".join(sorted(f.src_hosts)))
        inds = html.escape(", ".join(sorted(f.indicators_seen)))
        rows_html.append(
            f"<tr>"
            f"<td><span class='badge {badge_cls}'>{html.escape(f.risk_level.upper())}</span></td>"
            f"<td><strong>{html.escape(f.service_name)}</strong><br><small>{html.escape(f.vendor)}</small></td>"
            f"<td><code>{html.escape(f.category)}</code></td>"
            f"<td>{html.escape(f.policy_status)}</td>"
            f"<td>{hosts}</td>"
            f"<td>{f.hit_count}</td>"
            f"<td><code>{inds}</code></td>"
            f"</tr>"
        )

    diff_banner = ""
    if diff_result is not None:
        diff_banner = (
            f"<div class='note'><strong>Delta Mode Active:</strong> "
            f"{len(diff_result.new_findings)} new service(s) and "
            f"{sum(len(v) for v in diff_result.new_hosts_by_service.values())} new host assignment(s) "
            f"since previous scan ({diff_result.total_tracked_services} total tracked).</div>"
        )

    table_section = (
        "<p>No AI services or internal shadow LLMs detected.</p>"
        if not rows_html
        else (
            "<table><thead><tr>"
            "<th>Risk</th><th>Service</th><th>Category</th><th>Policy</th>"
            "<th>Source Hosts</th><th>Hits</th><th>Indicators</th>"
            "</tr></thead><tbody>" + "".join(rows_html) + "</tbody></table>"
        )
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Shadow-AI Discovery Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #1f2937; background: #f9fafb; }}
  .card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 1.5rem; max-width: 1100px; margin: auto; }}
  h1 {{ margin-top: 0; font-size: 1.5rem; }}
  .meta {{ color: #4b5563; font-size: 0.9rem; margin-bottom: 1rem; }}
  .note {{ background: #eff6ff; border-left: 4px solid #2563eb; padding: 0.75rem 1rem; margin: 1rem 0; font-size: 0.9rem; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 0.65rem; border-bottom: 1px solid #e5e7eb; vertical-align: top; }}
  th {{ background: #f3f4f6; font-weight: 600; }}
  .badge {{ padding: 0.2rem 0.5rem; border-radius: 4px; font-weight: 700; font-size: 0.75rem; }}
  .badge-high {{ background: #fee2e2; color: #991b1b; }}
  .badge-medium {{ background: #fef3c7; color: #92400e; }}
  .badge-low {{ background: #e0f2fe; color: #075985; }}
</style>
</head>
<body>
<div class="card">
  <h1>Shadow-AI Network Discovery Report</h1>
  <div class="meta">
    Generated: {html.escape(now)} | Files: {html.escape(', '.join(parsed_files))} | Events Inspected: {total_events}
  </div>
  <div class="note">
    <strong>Telemetry Coverage Notice:</strong> Passive DNS, TLS SNI, and proxy log inspection cannot observe
    DNS-over-HTTPS (DoH), DNS-over-TLS (DoT), or TLS Encrypted Client Hello (ECH) unless a TLS-inspecting proxy is deployed.
  </div>
  {diff_banner}
  {table_section}
</div>
</body>
</html>
"""