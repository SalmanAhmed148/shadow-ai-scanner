from __future__ import annotations

import argparse
from importlib import resources
import json
from pathlib import Path
from rich.console import Console
from rich.table import Table

from .demo import run_demo_scenario
from .engine import DetectionEngine
from .models import Finding
from .parsers.dns_proxy import parse_dns_log, parse_squid_log
from .parsers.suricata import parse_suricata_eve
from .parsers.zeek import parse_zeek_dir
from .report import render_html, render_markdown
from .state import StateStore

console = Console()


def _default_fingerprints_path() -> Path:
    repo_root_fp = Path(__file__).resolve().parents[2] / "data" / "fingerprints.yaml"
    if repo_root_fp.exists():
        return repo_root_fp
    pkg_fp = resources.files("shadow_ai_scanner").joinpath("data/fingerprints.yaml")
    return Path(str(pkg_fp))


def _print_findings_table(findings: list[Finding], title: str) -> None:
    table = Table(title=title)
    table.add_column("Risk", style="bold")
    table.add_column("Service")
    table.add_column("Category")
    table.add_column("Policy")
    table.add_column("Hosts", justify="right")
    table.add_column("Hits", justify="right")
    table.add_column("Indicators / Endpoints")

    risk_colors = {"high": "red", "medium": "yellow", "low": "cyan"}
    for f in findings:
        color = risk_colors.get(f.risk_level, "white")
        table.add_row(
            f"[{color}]{f.risk_level.upper()}[/{color}]",
            f"{f.service_name} ({f.vendor})",
            f.category,
            f.policy_status,
            str(len(f.src_hosts)),
            str(f.hit_count),
            ", ".join(sorted(f.indicators_seen))[:60],
        )
    console.print(table)


def cmd_scan(args: argparse.Namespace) -> int:
    fp_path = Path(args.fingerprints) if args.fingerprints else _default_fingerprints_path()
    if not fp_path.exists():
        console.print(f"[red]Fingerprint database not found:[/red] {fp_path}")
        return 1

    if args.diff and not args.state_db:
        console.print("[red]--diff requires --state-db <path.db>[/red]")
        return 1

    policy_path = Path(args.policy) if args.policy else None
    engine = DetectionEngine(fingerprint_path=fp_path, policy_path=policy_path)

    observations = []
    parsed_files: list[str] = []

    for z_path_str in args.zeek_dir or []:
        z_dir = Path(z_path_str)
        if not z_dir.is_dir():
            console.print(f"[red]Zeek directory not found:[/red] {z_dir}")
            return 1
        obs, files = parse_zeek_dir(z_dir)
        observations.extend(obs)
        parsed_files.extend(files)

    for suri_str in args.suricata or []:
        s_path = Path(suri_str)
        if not s_path.is_file():
            console.print(f"[red]Suricata EVE file not found:[/red] {s_path}")
            return 1
        obs, files = parse_suricata_eve(s_path)
        observations.extend(obs)
        parsed_files.extend(files)

    for dns_str in args.dns_log or []:
        d_path = Path(dns_str)
        if not d_path.is_file():
            console.print(f"[red]DNS log file not found:[/red] {d_path}")
            return 1
        obs, files = parse_dns_log(d_path)
        observations.extend(obs)
        parsed_files.extend(files)

    for proxy_str in args.proxy_log or []:
        p_path = Path(proxy_str)
        if not p_path.is_file():
            console.print(f"[red]Proxy log file not found:[/red] {p_path}")
            return 1
        obs, files = parse_squid_log(p_path)
        observations.extend(obs)
        parsed_files.extend(files)

    if not parsed_files:
        console.print(
            "[yellow]No supported log files found. Provide --zeek-dir, --suricata, --dns-log, or --proxy-log.[/yellow]"
        )
        return 1

    findings = engine.evaluate(observations)

    diff_result = None
    if args.state_db:
        store = StateStore(Path(args.state_db))
        diff_result = store.sync_and_diff(findings)
        store.close()

    console.print("\n[bold]Shadow-AI Scan Complete[/bold]")
    console.print(f"Files parsed ({len(parsed_files)}): {', '.join(parsed_files)}")
    console.print(f"Total network events inspected: {len(observations)}")
    console.print(
        "[dim]Telemetry Note: Passive DNS/SNI inspection cannot see encrypted DNS (DoH/DoT) "
        "or TLS Encrypted Client Hello (ECH) without a TLS-inspecting proxy.[/dim]\n"
    )

    if diff_result is not None:
        console.print(
            f"[bold cyan]State DB Synced:[/bold cyan] {len(diff_result.new_findings)} new service(s), "
            f"{sum(len(v) for v in diff_result.new_hosts_by_service.values())} new host(s) on existing services "
            f"({diff_result.total_tracked_services} total tracked).\n"
        )

    display_findings = (
        diff_result.new_findings if (args.diff and diff_result is not None) else findings
    )

    if not display_findings:
        msg = (
            "No NEW AI services detected since previous scan."
            if args.diff
            else "No AI services or internal shadow LLMs detected."
        )
        console.print(f"[green]{msg}[/green]")
    else:
        title = (
            "NEW AI Services & Internal LLMs (--diff)"
            if args.diff
            else "Discovered AI Services & Internal LLMs"
        )
        _print_findings_table(display_findings, title)

    if args.json_out:
        out_data = [
            {
                "service_id": f.service_id,
                "service_name": f.service_name,
                "vendor": f.vendor,
                "category": f.category,
                "risk_level": f.risk_level,
                "policy_status": f.policy_status,
                "src_hosts": sorted(f.src_hosts),
                "hit_count": f.hit_count,
                "indicators_seen": sorted(f.indicators_seen),
                "sources": sorted(f.sources),
                "first_seen": f.first_seen,
                "last_seen": f.last_seen,
            }
            for f in display_findings
        ]
        Path(args.json_out).write_text(json.dumps(out_data, indent=2), encoding="utf-8")
        console.print(f"[green]JSON report saved:[/green] {args.json_out}")

    if args.md_out:
        md_text = render_markdown(findings, parsed_files, len(observations), diff_result)
        Path(args.md_out).write_text(md_text, encoding="utf-8")
        console.print(f"[green]Markdown report saved:[/green] {args.md_out}")

    if args.html_out:
        html_text = render_html(findings, parsed_files, len(observations), diff_result)
        Path(args.html_out).write_text(html_text, encoding="utf-8")
        console.print(f"[green]HTML report saved:[/green] {args.html_out}")

    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    fp_path = _default_fingerprints_path()
    out_dir = Path(args.out_dir) if args.out_dir else None
    findings, files, total_obs = run_demo_scenario(fp_path=fp_path, out_dir=out_dir)

    console.print("\n[bold]Shadow-AI Synthetic Enterprise Demo[/bold]")
    console.print(f"Synthetic logs parsed ({len(files)}): {', '.join(files)}")
    console.print(f"Total simulated events inspected: {total_obs}")
    console.print(
        "[dim]Includes simulated Zeek DNS/Conn, Suricata TLS/HTTP, Pi-hole DNS, and a sample governance policy.[/dim]\n"
    )
    _print_findings_table(findings, "Demo Discovered AI Services & Internal LLMs")

    if out_dir is not None:
        console.print(f"\n[green]Demo logs & reports written to:[/green] {out_dir}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="shadow-ai-scanner",
        description="Discover unsanctioned AI services and internal shadow LLMs from network logs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan network logs for AI usage")
    scan_p.add_argument("--zeek-dir", action="append", help="Directory with Zeek dns/ssl/http/conn logs")
    scan_p.add_argument("--suricata", action="append", help="Path to Suricata eve.json(.gz)")
    scan_p.add_argument("--dns-log", action="append", help="Path to Pi-hole/dnsmasq or Unbound log")
    scan_p.add_argument("--proxy-log", action="append", help="Path to Squid access.log")
    scan_p.add_argument("--fingerprints", help="Path to custom fingerprints.yaml")
    scan_p.add_argument("--policy", help="Optional policy.yaml defining approved/prohibited IDs")
    scan_p.add_argument("--state-db", help="SQLite state DB path for tracking first/last seen")
    scan_p.add_argument("--diff", action="store_true", help="Show only newly discovered AI services")
    scan_p.add_argument("--json-out", help="Write findings to JSON file")
    scan_p.add_argument("--md-out", help="Write governance report to Markdown file")
    scan_p.add_argument("--html-out", help="Write governance report to HTML file")
    scan_p.set_defaults(func=cmd_scan)

    demo_p = sub.add_parser("demo", help="Run a zero-setup synthetic enterprise scan demo")
    demo_p.add_argument("--out-dir", help="Optional directory to save generated logs and reports")
    demo_p.set_defaults(func=cmd_demo)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())