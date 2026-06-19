#!/usr/bin/env python3
"""
V Hunt — CLI Entry Point
Usage: vhunt <command> [options]
"""
import sys
import os
import json
import click
from datetime import datetime, timedelta
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.text import Text
from rich import box

console = Console()

BANNER = """
[bold cyan]
  __   __  _  _  _   _  __ _  ____
  \\ \\ / / | || || | | ||  \\ ||_  _|
   \\ V /  | __ || |_| || . ' | | |
    \\_/   |_||_| \\___/ |_|\\_| |_|
[/bold cyan]
[dim]  Cyber Threat Intelligence Fusion & Prediction Platform[/dim]
[dim]  Version 1.0.0 | by V Hunt[/dim]
"""

@click.group()
@click.version_option("1.0.0", prog_name="V Hunt")
def cli():
    """V Hunt — AI-Powered Cyber Threat Intelligence Platform"""
    pass

# ─── INIT ─────────────────────────────────────────────────────────────────────

@cli.command()
def init():
    """Initialize V Hunt database and configuration"""
    console.print(BANNER)
    console.print("[green][*] Initializing V Hunt...[/green]")
    
    from core.config import init_db, DATA_DIR, REPORTS_DIR
    init_db()
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    
    console.print("[green][+] Database initialized[/green]")
    console.print(f"[green][+] Data directory: {DATA_DIR}[/green]")
    console.print(f"[green][+] Reports directory: {REPORTS_DIR}[/green]")
    console.print("\n[yellow]  Next steps:[/yellow]")
    console.print("  1. Add your API keys to [bold].env[/bold] or [bold]config/config.yaml[/bold]")
    console.print("  2. Run [bold]vhunt collect --all[/bold] to fetch initial intelligence")
    console.print("  3. Run [bold]vhunt-web[/bold] to launch the web interface")

# ─── COLLECT ──────────────────────────────────────────────────────────────────

@cli.command()
@click.option("--all", "all_sources", is_flag=True, help="Collect from all sources")
@click.option("--source", multiple=True, help="Specific source(s) to collect from")
@click.option("--days", default=1, show_default=True, help="How many days of data to collect")
@click.option("--vulns", is_flag=True, help="Collect vulnerabilities only")
@click.option("--iocs", is_flag=True, help="Collect IOCs only")
@click.option("--news", is_flag=True, help="Collect news only")
def collect(all_sources, source, days, vulns, iocs, news):
    """Collect threat intelligence from all configured sources"""
    console.print(BANNER)
    from core.config import init_db
    init_db()
    from modules.collector import (
        collect_all_iocs, collect_vulns, fetch_all_news,
        store_iocs, store_vulns, store_news
    )
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        
        if all_sources or iocs or (not vulns and not news):
            task = progress.add_task("[cyan]Collecting IOCs from all sources...", total=None)
            collected = collect_all_iocs(days=days)
            stored = store_iocs(collected)
            progress.update(task, description=f"[green]✓ IOCs: {len(collected)} collected, {stored} stored")
            # Collect MITRE ATT&CK techniques (weekly - cached)
            from modules.collector import collect_mitre_attack
            from core.config import get_db as _gdb
            _mc = _gdb().cursor()
            _mc.execute("SELECT COUNT(*) FROM mitre_techniques")
            _mitre_count = _mc.fetchone()[0]
            if _mitre_count < 100:  # Only fetch if DB is empty or sparse
                task_m = progress.add_task("[cyan]Fetching MITRE ATT&CK framework...", total=None)
                nm = collect_mitre_attack()
                progress.update(task_m, description=f"[green]✓ MITRE: {nm} techniques stored")

            # Auto-generate campaigns from actor activity
            from modules.collector import collect_campaigns_from_actors
            nc = collect_campaigns_from_actors()
            if nc:
                progress.update(task, description=f"[green]✓ Campaigns: {nc} new generated")
        
        if all_sources or vulns or (not iocs and not news):
            task2 = progress.add_task("[cyan]Collecting vulnerabilities...", total=None)
            vulns_list = collect_vulns(days=days)
            stored_v = store_vulns(vulns_list)
            progress.update(task2, description=f"[green]✓ CVEs: {len(vulns_list)} collected, {stored_v} stored")
        
        if all_sources or news:
            task3 = progress.add_task("[cyan]Fetching threat news feeds...", total=None)
            news_items = fetch_all_news(limit_per_source=10)
            stored_n = store_news(news_items)
            progress.update(task3, description=f"[green]✓ News: {len(news_items)} articles, {stored_n} stored")
    
    console.print("\n[bold green][+] Intelligence collection complete![/bold green]")
    console.print("  Run [bold]vhunt stats[/bold] to see database summary")

# ─── IOC LOOKUP ───────────────────────────────────────────────────────────────

@cli.command("ioc-lookup")
@click.option("--value", "-v", required=True, help="IOC value to look up (IP, domain, hash, URL)")
@click.option("--type", "ioc_type", default="auto", help="IOC type: ip|domain|hash|url (auto-detect by default)")
@click.option("--enrich", is_flag=True, default=True, help="Enrich with AI analysis")
@click.option("--json", "output_json", is_flag=True, help="Output as JSON")
def ioc_lookup(value, ioc_type, enrich, output_json):
    """Look up and enrich an IOC (IP, domain, hash, URL)"""
    from core.config import init_db
    init_db()
    from modules.collector import (
        fetch_virustotal_hash, fetch_virustotal_domain,
        fetch_greynoise_ip, fetch_threatminer_ip, fetch_otx_indicator
    )
    from modules.ai_engine import analyze_ioc
    
    # Auto-detect type
    import re
    if ioc_type == "auto":
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", value):
            ioc_type = "ip"
        elif re.match(r"^[a-fA-F0-9]{32,64}$", value):
            ioc_type = "hash"
        elif value.startswith("http"):
            ioc_type = "url"
        else:
            ioc_type = "domain"
    
    console.print(f"\n[bold cyan]V Hunt IOC Lookup[/bold cyan]")
    console.print(f"  Value: [bold]{value}[/bold]")
    console.print(f"  Type:  [bold]{ioc_type.upper()}[/bold]")
    console.print()
    
    enrichment = {}
    
    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console) as progress:
        if ioc_type == "hash":
            t = progress.add_task("[cyan]Querying VirusTotal...", total=None)
            vt = fetch_virustotal_hash(value)
            if vt:
                enrichment["virustotal"] = vt
            progress.update(t, description="[green]✓ VirusTotal")
        
        elif ioc_type == "ip":
            t = progress.add_task("[cyan]Querying GreyNoise...", total=None)
            gn = fetch_greynoise_ip(value)
            if gn:
                enrichment["greynoise"] = gn
            progress.update(t, description="[green]✓ GreyNoise")
            
            t2 = progress.add_task("[cyan]Querying ThreatMiner...", total=None)
            tm = fetch_threatminer_ip(value)
            if tm:
                enrichment["threatminer"] = tm
            progress.update(t2, description="[green]✓ ThreatMiner")
        
        elif ioc_type == "domain":
            t = progress.add_task("[cyan]Querying VirusTotal...", total=None)
            vt = fetch_virustotal_domain(value)
            if vt:
                enrichment["virustotal"] = vt
            progress.update(t, description="[green]✓ VirusTotal")
        
        if enrich:
            t3 = progress.add_task("[cyan]Running AI analysis...", total=None)
            analysis = analyze_ioc(value, ioc_type, enrichment)
            progress.update(t3, description="[green]✓ AI Analysis")
    
    if output_json:
        result = {"ioc": value, "type": ioc_type, "enrichment": enrichment, "analysis": analysis}
        console.print_json(json.dumps(result, indent=2))
        return
    
    # Pretty print
    if enrich and analysis and "error" not in analysis:
        verdict_color = {
            "MALICIOUS": "bold red",
            "SUSPICIOUS": "bold yellow",
            "CLEAN": "bold green",
            "UNKNOWN": "bold white",
        }.get(analysis.get("verdict", "UNKNOWN"), "white")
        
        panel_content = f"""[{verdict_color}]VERDICT: {analysis.get('verdict', 'UNKNOWN')}[/{verdict_color}]
[bold]Risk Score:[/bold] {analysis.get('risk_score', 'N/A')}/10
[bold]Confidence:[/bold] {analysis.get('confidence', 0)}%
[bold]Threat Category:[/bold] {analysis.get('threat_category', 'Unknown')}

[bold]Summary:[/bold]
{analysis.get('summary', 'No summary available')}

[bold]MITRE Techniques:[/bold] {', '.join(analysis.get('mitre_techniques', [])) or 'None identified'}

[bold]Recommendations:[/bold]
""" + "\n".join(f"  • {r}" for r in analysis.get("recommendations", []))
        
        console.print(Panel(panel_content, title=f"[bold]IOC Analysis: {value}[/bold]", border_style="cyan"))
    
    if enrichment:
        for source, data in enrichment.items():
            console.print(f"\n[dim]─── {source.upper()} Data ───[/dim]")
            if isinstance(data, dict):
                for k, v in list(data.items())[:8]:
                    if v and not isinstance(v, (dict, list)):
                        console.print(f"  {k}: [cyan]{v}[/cyan]")

# ─── THREAT FEED ──────────────────────────────────────────────────────────────

@cli.command("threat-feed")
@click.option("--source", default="all", help="Source: all|otx|malwarebazaar|threatfox|urlhaus|nvd")
@click.option("--days", default=7, show_default=True, help="Days of data to show")
@click.option("--type", "ioc_type", default="all", help="IOC type filter: ip|domain|hash|url|all")
@click.option("--limit", default=50, show_default=True, help="Max results")
@click.option("--json", "output_json", is_flag=True, help="Output as JSON")
def threat_feed(source, days, ioc_type, limit, output_json):
    """View latest threat feed from collected intelligence"""
    from core.config import init_db, get_db
    init_db()
    
    conn = get_db()
    c = conn.cursor()
    
    query = "SELECT * FROM iocs WHERE 1=1"
    params = []
    
    if source != "all":
        query += " AND source = ?"
        params.append(source)
    
    if ioc_type != "all":
        query += " AND type = ?"
        params.append(ioc_type)
    
    from datetime import datetime, timedelta
    cutoff = (datetime.utcnow() - timedelta(days=days)).isoformat()
    query += " AND created_at >= ?"
    params.append(cutoff)
    
    query += f" ORDER BY created_at DESC LIMIT {limit}"
    c.execute(query, params)
    rows = c.fetchall()
    conn.close()
    
    if output_json:
        console.print_json(json.dumps([dict(r) for r in rows], indent=2))
        return
    
    if not rows:
        console.print("[yellow]No IOCs found for the specified criteria.[/yellow]")
        console.print("  Try running [bold]vhunt collect --all[/bold] first")
        return
    
    table = Table(title=f"Threat Feed ({len(rows)} IOCs, last {days}d)", box=box.ROUNDED)
    table.add_column("Type", style="cyan", width=8)
    table.add_column("Value", style="white", width=40)
    table.add_column("Source", style="green", width=16)
    table.add_column("Malware", style="red", width=20)
    table.add_column("First Seen", style="dim", width=20)
    
    for row in rows:
        table.add_row(
            row["type"] or "",
            str(row["value"] or "")[:38],
            row["source"] or "",
            row["malware_family"] or "",
            str(row["first_seen"] or row["created_at"] or "")[:19],
        )
    
    console.print(table)

# ─── PREDICT ──────────────────────────────────────────────────────────────────

@cli.command()
@click.option("--from", "date_start", default=None, help="Start date (YYYY-MM-DD)")
@click.option("--to", "date_end", default=None, help="End date (YYYY-MM-DD)")
@click.option("--sector", default=None, help="Target sector focus (Finance, Healthcare, etc.)")
@click.option("--region", default=None, help="Target region focus")
@click.option("--actor", default=None, help="Threat actor to base predictions on")
@click.option("--count", default=3, show_default=True, help="Number of patterns to generate")
@click.option("--json", "output_json", is_flag=True, help="Output as JSON")
def predict(date_start, date_end, sector, region, actor, count, output_json):
    """AI-powered attack pattern prediction using historical intelligence"""
    console.print(BANNER)
    from core.config import init_db
    init_db()
    from modules.ai_engine import predict_novel_attack_pattern
    
    console.print(f"[bold cyan]V Hunt Prediction Engine[/bold cyan]")
    console.print(f"  Date Range: [bold]{date_start or 'all-time'}[/bold] → [bold]{date_end or 'present'}[/bold]")
    if sector:
        console.print(f"  Sector:     [bold]{sector}[/bold]")
    if region:
        console.print(f"  Region:     [bold]{region}[/bold]")
    if actor:
        console.print(f"  Actor:      [bold]{actor}[/bold]")
    console.print(f"  Patterns:   [bold]{count}[/bold]")
    console.print()
    
    technique_hint = f"TTPs associated with {actor}" if actor else None
    
    with Progress(SpinnerColumn(), TextColumn("[cyan]Running AI prediction engine..."), console=console) as p:
        p.add_task("", total=None)
        result = predict_novel_attack_pattern(
            date_start=date_start,
            date_end=date_end,
            focus_sector=sector,
            focus_region=region,
            base_technique=technique_hint,
            num_patterns=count,
        )
    
    if "error" in result:
        console.print(f"[bold red]Error:[/bold red] {result['error']}")
        return
    
    if output_json:
        console.print_json(json.dumps(result, indent=2))
        return
    
    console.print(f"[bold green]✓ Generated {len(result['predictions'])} novel attack patterns[/bold green]")
    console.print(f"  Based on: {result.get('based_on_iocs', 0)} IOCs, {result.get('based_on_vulns', 0)} CVEs\n")
    
    for i, pred in enumerate(result["predictions"], 1):
        level = pred.get("threat_level", "MEDIUM")
        color = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow"}.get(level, "white")
        
        content = f"""[{color}]{level}[/{color}]  Confidence: {pred.get('confidence', 0)}%

[bold]{pred.get('summary', '')}[/bold]

[bold]Attack Flow:[/bold]
"""
        for step in pred.get("attack_flow", [])[:5]:
            content += f"  [{step.get('technique_id', '')}] {step.get('phase', '')} → {step.get('description', '')[:80]}\n"
        
        content += f"\n[bold]Target Sectors:[/bold] {', '.join(pred.get('target_sectors', []))}"
        content += f"\n[bold]MITRE TTPs:[/bold] {', '.join(pred.get('mitre_techniques', []))}"
        content += f"\n\n[bold]Novel Aspects:[/bold]\n"
        for aspect in pred.get("novel_aspects", []):
            content += f"  • {aspect}\n"
        
        content += f"\n[bold]Defensive Actions:[/bold]\n"
        for rec in pred.get("defensive_recommendations", [])[:3]:
            content += f"  • {rec}\n"
        
        console.print(Panel(
            content,
            title=f"[bold]Pattern {i}: {pred.get('title', 'Untitled')}[/bold]  [dim](ID: {pred.get('pattern_id', '')})[/dim]",
            border_style={"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow"}.get(level, "white"),
        ))
        console.print()

# ─── REPORT ───────────────────────────────────────────────────────────────────

@cli.command()
@click.option("--type", "report_type", default="weekly_summary",
              type=click.Choice(["malware_analysis","threat_actor","campaign","vulnerability","weekly_summary","executive","prediction"]),
              help="Report type")
@click.option("--topic", default=None, help="Specific topic or focus area")
@click.option("--output", default="html", type=click.Choice(["html","json","md"]), help="Output format")
@click.option("--save", default=None, help="Save to file path")
def report(report_type, topic, output, save):
    """Generate automated threat intelligence reports"""
    console.print(BANNER)
    from core.config import init_db, REPORTS_DIR
    init_db()
    from modules.ai_engine import generate_threat_report, build_ioc_context, build_vuln_context
    
    console.print(f"[cyan]Generating {report_type} report...[/cyan]")
    
    data = {
        "ioc_summary": build_ioc_context(),
        "vuln_summary": build_vuln_context(),
        "report_focus": topic or report_type,
        "generated_at": datetime.utcnow().isoformat(),
    }
    
    with Progress(SpinnerColumn(), TextColumn("[cyan]AI is writing your report..."), console=console) as p:
        p.add_task("", total=None)
        report_data = generate_threat_report(report_type, data, topic or "")
    
    if "error" in report_data:
        console.print(f"[red]Error: {report_data['error']}[/red]")
        return
    
    # Generate output
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    default_path = REPORTS_DIR / f"vhunt_{report_type}_{timestamp}.{output}"
    save_path = Path(save) if save else default_path
    
    if output == "json":
        content = json.dumps(report_data, indent=2)
    elif output == "md":
        content = f"# {report_data.get('title', 'V Hunt Report')}\n\n"
        content += f"**Classification:** {report_data.get('classification', 'TLP:WHITE')}\n"
        content += f"**Severity:** {report_data.get('severity', '')}\n\n"
        content += f"## Executive Summary\n{report_data.get('summary', '')}\n\n"
        for section in report_data.get("sections", []):
            content += f"## {section['heading']}\n{section['content']}\n\n"
    else:  # html
        from jinja2 import Template
        html_template = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{{ title }}</title>
<style>
  body { font-family: 'Segoe UI', sans-serif; background: #0a0e1a; color: #e0e6f0; margin: 0; padding: 20px; }
  .header { border-left: 4px solid #00d4ff; padding-left: 20px; margin-bottom: 30px; }
  h1 { color: #00d4ff; font-size: 28px; }
  .meta { color: #8899aa; font-size: 13px; }
  .badge { display: inline-block; padding: 3px 10px; border-radius: 4px; font-size: 12px; font-weight: bold; }
  .CRITICAL { background: #ff2244; } .HIGH { background: #ff6600; } .MEDIUM { background: #ffaa00; color: #000; } .LOW { background: #00aa44; }
  .section { background: #111827; border-radius: 8px; padding: 20px; margin: 20px 0; border: 1px solid #1e2d40; }
  .section h2 { color: #00d4ff; border-bottom: 1px solid #1e2d40; padding-bottom: 8px; }
  pre { background: #0d1117; padding: 12px; border-radius: 4px; overflow-x: auto; font-size: 12px; }
  ul { padding-left: 20px; } li { margin: 4px 0; }
  .footer { color: #445566; font-size: 12px; text-align: center; margin-top: 40px; border-top: 1px solid #1e2d40; padding-top: 20px; }
</style>
</head>
<body>
<div class="header">
  <div class="meta">V Hunt CTI Platform | {{ generated_at }}</div>
  <h1>{{ title }}</h1>
  <span class="badge {{ severity }}">{{ severity }}</span>
  <span style="margin-left:10px;color:#8899aa">{{ classification }}</span>
</div>
<div class="section">
  <h2>Executive Summary</h2>
  <p>{{ summary }}</p>
</div>
{% for section in sections %}
<div class="section">
  <h2>{{ section.heading }}</h2>
  <div>{{ section.content | replace('\\n', '<br>') }}</div>
</div>
{% endfor %}
{% if recommendations %}
<div class="section">
  <h2>Recommendations</h2>
  <ul>{% for r in recommendations %}<li>{{ r }}</li>{% endfor %}</ul>
</div>
{% endif %}
<div class="footer">Generated by V Hunt CTI Platform | {{ generated_at }}</div>
</body>
</html>"""
        t = Template(html_template)
        content = t.render(**report_data, generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"))
    
    save_path.parent.mkdir(parents=True, exist_ok=True)
    with open(save_path, "w", encoding="utf-8") as f:
        f.write(content)
    
    console.print(f"\n[bold green]✓ Report generated: {save_path}[/bold green]")
    console.print(f"  Title:    {report_data.get('title', '')}")
    console.print(f"  Severity: {report_data.get('severity', '')}")
    console.print(f"  ID:       {report_data.get('report_id', '')}")

# ─── BLOG ─────────────────────────────────────────────────────────────────────

@cli.command()
@click.option("--topic", "-t", required=True, help="Blog topic (e.g. 'Latest Ransomware Trends')")
@click.option("--style", default="technical", type=click.Choice(["technical","analyst","executive","educational"]))
@click.option("--save", is_flag=True, help="Save to reports directory")
def blog(topic, style, save):
    """Generate a blog-style threat intelligence writeup"""
    console.print(BANNER)
    from core.config import init_db, REPORTS_DIR
    init_db()
    from modules.ai_engine import generate_blog_post, build_ioc_context
    
    console.print(f"[cyan]Writing blog post: {topic}...[/cyan]\n")
    
    source_data = build_ioc_context(limit=50)
    
    with Progress(SpinnerColumn(), TextColumn("[cyan]AI is writing your blog post..."), console=console) as p:
        p.add_task("", total=None)
        post = generate_blog_post(topic, source_data, style)
    
    if "error" in post:
        console.print(f"[red]Error: {post['error']}[/red]")
        return
    
    console.print(Panel(
        f"[bold]{post.get('title', '')}[/bold]\n\n"
        f"[dim]Category: {post.get('category', '')} | Tags: {', '.join(post.get('tags', []))}[/dim]\n\n"
        f"{post.get('summary', '')}",
        title="Blog Post Preview",
        border_style="cyan",
    ))
    
    console.print("\n[bold]Content Preview:[/bold]")
    content_lines = post.get("content", "").split("\n")[:30]
    for line in content_lines:
        if line.startswith("#"):
            console.print(f"[bold cyan]{line}[/bold cyan]")
        elif line.startswith("- ") or line.startswith("* "):
            console.print(f"  [dim]•[/dim] {line[2:]}")
        else:
            console.print(line)
    
    if save:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = REPORTS_DIR / f"blog_{post.get('slug', 'post')}_{timestamp}.md"
        with open(path, "w") as f:
            f.write(f"# {post['title']}\n\n")
            f.write(f"**Category:** {post.get('category', '')}\n")
            f.write(f"**Tags:** {', '.join(post.get('tags', []))}\n\n")
            f.write(post.get("content", ""))
        console.print(f"\n[green]✓ Saved: {path}[/green]")
    
    console.print(f"\n[dim]Post ID: {post.get('post_id', '')} | TLP: {post.get('tlp', 'TLP:WHITE')}[/dim]")

# ─── STATS ────────────────────────────────────────────────────────────────────

@cli.command()
def stats():
    """Show V Hunt database statistics"""
    from core.config import init_db, get_db
    init_db()
    
    conn = get_db()
    c = conn.cursor()
    
    tables = {
        "IOCs": "SELECT COUNT(*), COUNT(DISTINCT source), MAX(created_at) FROM iocs",
        "Vulnerabilities": "SELECT COUNT(*), SUM(CASE WHEN severity='CRITICAL' THEN 1 ELSE 0 END), MAX(created_at) FROM vulnerabilities",
        "Predictions": "SELECT COUNT(*), AVG(confidence), MAX(generated_at) FROM predictions",
        "Reports": "SELECT COUNT(*), NULL, MAX(created_at) FROM reports",
        "Blog Posts": "SELECT COUNT(*), NULL, MAX(created_at) FROM blog_posts",
        "News Items": "SELECT COUNT(*), COUNT(DISTINCT source), MAX(fetched_at) FROM news_feed",
    }
    
    console.print(BANNER)
    console.print("[bold cyan]V Hunt Database Statistics[/bold cyan]\n")
    
    table = Table(box=box.ROUNDED, title="Intelligence Database Summary")
    table.add_column("Category", style="cyan")
    table.add_column("Count", justify="right", style="bold white")
    table.add_column("Detail", style="dim")
    table.add_column("Last Updated", style="dim")
    
    # Get extra detail counts separately since queries only carry 3 cols
    c.execute("SELECT COUNT(DISTINCT type) FROM iocs")
    ioc_types = c.fetchone()[0] or 0
    c.execute("SELECT SUM(in_wild) FROM vulnerabilities")
    vuln_wild = c.fetchone()[0] or 0

    detail_labels = {
        "IOCs":            lambda r: f"{r[1]} sources, {ioc_types} types",
        "Vulnerabilities": lambda r: f"{r[1] or 0} critical, {vuln_wild} in-wild",
        "Predictions":     lambda r: f"avg confidence {r[1]:.0f}%" if r[1] else "",
        "Reports":         lambda r: "",
        "Blog Posts":      lambda r: "",
        "News Items":      lambda r: f"{r[1]} sources",
    }

    for name, query in tables.items():
        try:
            c.execute(query)
            row = c.fetchone()
            count = row[0] or 0
            detail_fn = detail_labels.get(name)
            detail = detail_fn(row) if (detail_fn and row[1] is not None) else ""
            last = str(row[2] or "")[:19] if len(row) > 2 else ""
            table.add_row(name, str(count), detail, last)
        except Exception:
            table.add_row(name, "0", "", "")
    
    conn.close()
    console.print(table)
    
    console.print("\n[dim]Tip: Run [bold]vhunt collect --all[/bold] to refresh intelligence[/dim]")

# ─── OSINT ────────────────────────────────────────────────────────────────────
@cli.command()
@click.argument("target", required=False, default="")
@click.option("--type", "target_type", default="auto",
              type=click.Choice(["auto","ip","domain","email","person","company","username"]),
              help="Target type")
@click.option("--whois", "do_whois", is_flag=True, help="WHOIS lookup")
@click.option("--subdomains", is_flag=True, help="Subdomain enumeration")
@click.option("--shodan", is_flag=True, help="Shodan InternetDB lookup")
@click.option("--geo", is_flag=True, help="IP geolocation")
@click.option("--reverse", is_flag=True, help="Reverse IP lookup")
@click.option("--dns", is_flag=True, help="DNS records lookup")
@click.option("--breach", is_flag=True, help="Breach check (requires HIBP_API_KEY)")
@click.option("--sanctions", is_flag=True, help="Sanctions/watchlist screening")
@click.option("--occrp", is_flag=True, help="OCCRP Aleph investigative search")
@click.option("--company", is_flag=True, help="Company registry lookup")
@click.option("--icij", is_flag=True, help="ICIJ Offshore Leaks search")
@click.option("--ransomware", is_flag=True, help="Ransomware groups/victims feed")
@click.option("--gdelt", is_flag=True, help="GDELT news event search")
@click.option("--dork", default="", help="Google dork query builder")
@click.option("--username", "search_username", default="", help="Username enumeration")
@click.option("--linguistic", default="", help="Linguistic forensics on text")
@click.option("--flight", default="", help="Aircraft callsign tracker")
@click.option("--full", is_flag=True, help="Run full OSINT report on target")
@click.option("--output", default="text", type=click.Choice(["text","json"]))
def osint(target, target_type, do_whois, subdomains, shodan, geo, reverse,
          dns, breach, sanctions, occrp, company, icij, ransomware, gdelt,
          dork, search_username, linguistic, flight, full, output):
    """OSINT Intelligence Module — 4-layer open source intelligence gathering"""
    console.print(BANNER)
    from core.config import init_db
    init_db()
    import modules.osint as _osint

    def _show(data, title="Result"):
        if output == "json":
            console.print_json(json.dumps(data, indent=2))
        else:
            console.print(Panel(
                json.dumps(data, indent=2),
                title=f"[bold cyan]{title}[/bold cyan]",
                border_style="cyan"
            ))

    if full and target:
        console.print(f"[cyan]Running full OSINT report on: [bold]{target}[/bold][/cyan]\n")
        with Progress(SpinnerColumn(), TextColumn("[cyan]Gathering intelligence..."), console=console) as p:
            p.add_task("", total=None)
            result = _osint.full_entity_report(target, target_type)
        _show(result, f"OSINT Report: {target}")
        return

    if do_whois and target:
        _show(_osint.whois_lookup(target), f"WHOIS: {target}")
    if subdomains and target:
        _show(_osint.subdomain_enum(target), f"Subdomains: {target}")
    if shodan and target:
        _show(_osint.shodan_internetdb(target), f"Shodan: {target}")
    if geo and target:
        _show(_osint.ip_geolocation(target), f"Geolocation: {target}")
    if reverse and target:
        _show(_osint.reverse_ip(target), f"Reverse IP: {target}")
    if dns and target:
        _show(_osint.dns_lookup(target), f"DNS: {target}")
    if breach and target:
        from os import getenv
        _show(_osint.breach_check(target, getenv("HIBP_API_KEY","")), f"Breach Check: {target}")
    if sanctions and target:
        _show(_osint.sanctions_check(target), f"Sanctions: {target}")
    if occrp and target:
        _show(_osint.occrp_search(target), f"OCCRP Aleph: {target}")
    if company and target:
        _show(_osint.company_lookup(target), f"Company: {target}")
    if icij and target:
        _show(_osint.icij_offshore_search(target), f"ICIJ Offshore: {target}")
    if ransomware:
        console.print("[cyan]Fetching ransomware intelligence...[/cyan]")
        groups = _osint.ransomware_groups()
        victims = _osint.ransomware_recent_victims()
        _show({"active_groups": groups.get("total_groups",0), "recent_victims": victims.get("recent",[])[:10]}, "Ransomware Feed")
    if gdelt and target:
        _show(_osint.gdelt_search(target), f"GDELT: {target}")
    if dork:
        _show(_osint.google_dork(dork, site=target if target else ""), "Google Dork")
    if search_username:
        _show(_osint.username_search(search_username), f"Username: {search_username}")
    if linguistic:
        console.print("[cyan]Running linguistic forensics analysis...[/cyan]")
        with Progress(SpinnerColumn(), TextColumn("[cyan]Analyzing text patterns..."), console=console) as p:
            p.add_task("", total=None)
            result = _osint.linguistic_analysis(linguistic)
        _show(result, "Linguistic Forensics")
    if flight:
        _show(_osint.flight_tracker(flight), f"Flight: {flight}")

    if not any([target, do_whois, subdomains, shodan, geo, reverse, dns,
                breach, sanctions, occrp, company, icij, ransomware, gdelt,
                dork, search_username, linguistic, flight, full]):
        console.print("[bold cyan]V Hunt OSINT Module — Available Commands[/bold cyan]\n")
        commands = [
            ("IP/Domain Investigation", [
                "vhunt osint 1.2.3.4 --geo --shodan --reverse",
                "vhunt osint evil.com --whois --dns --subdomains",
                "vhunt osint evil.com --full",
            ]),
            ("Person/Entity Investigation", [
                "vhunt osint 'John Smith' --sanctions --occrp --icij",
                "vhunt osint company.com --company",
                "vhunt osint user@email.com --breach",
            ]),
            ("Threat Intelligence", [
                "vhunt osint --ransomware",
                "vhunt osint 'LockBit' --gdelt",
                "vhunt osint --username hackername",
            ]),
            ("Specialist", [
                "vhunt osint --flight BA123",
                "vhunt osint --linguistic 'text to analyze'",
                "vhunt osint --dork 'password filetype:txt' --target example.com",
            ]),
        ]
        for category, cmds in commands:
            console.print(f"[bold]{category}:[/bold]")
            for cmd in cmds:
                console.print(f"  [cyan]{cmd}[/cyan]")
            console.print()


# ─── SIGMA ────────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--ioc", "-i", default="", help="IOC value to generate rule for")
@click.option("--ioc-type", "-t", default="auto", help="IOC type: ip/domain/hash/url")
@click.option("--ttp", default="", help="MITRE technique ID (e.g. T1566.001)")
@click.option("--threat", default="", help="Any threat description for AI generation")
@click.option("--platform", "-p", default="windows", help="Target platform")
@click.option("--bulk", is_flag=True, help="Generate rules for top IOCs in DB")
@click.option("--list", "list_rules", is_flag=True, help="List all generated rules")
@click.option("--min-confidence", default=70, help="Minimum IOC confidence for bulk")
def sigma(ioc, ioc_type, ttp, threat, platform, bulk, list_rules, min_confidence):
    """Sigma Rule Factory — generate exportable detection rules from IOCs and TTPs"""
    console.print(BANNER)
    from core.config import init_db
    init_db()
    from modules.sigma_factory import (
        ioc_to_sigma, ttp_to_sigma, ai_generate_sigma,
        save_sigma_rule, generate_rules_for_ioc_db, list_sigma_rules
    )
    import re

    if list_rules:
        rules = list_sigma_rules()
        if not rules:
            console.print("[yellow]No Sigma rules generated yet.[/yellow]")
            return
        table = Table(box=box.ROUNDED, title=f"Sigma Rules ({len(rules)} total)")
        table.add_column("Filename", style="cyan", width=40)
        table.add_column("Title", width=35)
        table.add_column("Level", width=10)
        table.add_column("Date", style="dim", width=12)
        for r in rules:
            lv = r["level"] or "?"
            lv_color = {"critical":"red","high":"orange3","medium":"yellow","low":"green"}.get(lv,"white")
            table.add_row(r["filename"], r["title"][:35], f"[{lv_color}]{lv}[/{lv_color}]", r["date"])
        console.print(table)
        console.print(f"\n[dim]Rules saved to: /opt/vhunt/sigma/[/dim]")
        return

    if bulk:
        console.print(f"[cyan]Generating Sigma rules for high-confidence IOCs (min confidence: {min_confidence}%)...[/cyan]")
        with Progress(SpinnerColumn(), TextColumn("[cyan]Processing IOCs..."), console=console) as p:
            p.add_task("", total=None)
            saved = generate_rules_for_ioc_db(limit=50, min_confidence=min_confidence)
        console.print(f"[green]✓ Generated {len(saved)} Sigma rules[/green]")
        console.print(f"[dim]Saved to: /opt/vhunt/sigma/[/dim]")
        return

    if ioc:
        # Auto-detect type
        if ioc_type == "auto":
            import re as _re
            if _re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ioc):
                ioc_type = "ip"
            elif _re.match(r"^[a-fA-F0-9]{32,64}$", ioc):
                ioc_type = "hash"
            elif ioc.startswith("http"):
                ioc_type = "url"
            else:
                ioc_type = "domain"

        console.print(f"[cyan]Generating Sigma rule for {ioc_type}: {ioc}[/cyan]")
        rule = ioc_to_sigma(ioc, ioc_type)
        path = save_sigma_rule(rule)
        console.print(f"[green]✓ Rule saved: {path}[/green]\n")

        # Display rule
        import yaml as _yaml
        console.print(Panel(
            _yaml.dump(rule, default_flow_style=False, sort_keys=False),
            title="[bold]Generated Sigma Rule[/bold]",
            border_style="cyan"
        ))
        return

    if ttp:
        console.print(f"[cyan]Generating Sigma rule for MITRE {ttp}...[/cyan]")
        rule = ttp_to_sigma(ttp)
        path = save_sigma_rule(rule)
        console.print(f"[green]✓ Rule saved: {path}[/green]\n")
        import yaml as _yaml
        console.print(Panel(
            _yaml.dump(rule, default_flow_style=False, sort_keys=False),
            title=f"[bold]Sigma Rule — {ttp}[/bold]",
            border_style="cyan"
        ))
        return

    if threat:
        console.print(f"[cyan]AI generating Sigma rules for: {threat}[/cyan]")
        with Progress(SpinnerColumn(), TextColumn("[cyan]AI writing detection rules..."), console=console) as p:
            p.add_task("", total=None)
            rules = ai_generate_sigma(threat, platform=platform)

        saved_paths = []
        for rule in rules:
            if "error" in rule:
                console.print(f"[red]Error: {rule['error']}[/red]")
                continue
            path = save_sigma_rule(rule)
            saved_paths.append(path)
            console.print(f"[green]✓ Saved: {path.name}[/green]")

        if saved_paths:
            console.print(f"\n[bold]{len(saved_paths)} rules saved to /opt/vhunt/sigma/[/bold]")
            # Show first rule
            import yaml as _yaml
            with open(saved_paths[0]) as f:
                console.print(Panel(f.read(), title="[bold]First Generated Rule[/bold]", border_style="cyan"))
        return

    console.print("[yellow]Usage:[/yellow]")
    console.print("  [cyan]vhunt sigma --ioc 1.2.3.4[/cyan]              Generate rule from IP")
    console.print("  [cyan]vhunt sigma --ttp T1566.001[/cyan]            Generate rule from MITRE TTP")
    console.print("  [cyan]vhunt sigma --threat 'LockBit'[/cyan]         AI-generate rules for threat")
    console.print("  [cyan]vhunt sigma --bulk[/cyan]                     Generate rules for top IOCs in DB")
    console.print("  [cyan]vhunt sigma --list[/cyan]                     List all generated rules")


# ─── DECAY ────────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--run", is_flag=True, help="Run decay scoring on all IOCs")
@click.option("--stats", "show_stats", is_flag=True, help="Show decay statistics")
@click.option("--batch", default=10000, help="Batch size for processing")
def decay(run, show_stats, batch):
    """IOC Decay Scoring — auto-expire stale threat indicators"""
    console.print(BANNER)
    from core.config import init_db
    init_db()

    if run:
        from modules.decay import run_decay_update
        console.print("[cyan]Running IOC decay scoring...[/cyan]")
        with Progress(SpinnerColumn(), TextColumn("[cyan]Calculating decay scores..."), console=console) as p:
            p.add_task("", total=None)
            result = run_decay_update(batch_size=batch, verbose=False)

        console.print(f"\n[bold green]✓ Decay scoring complete[/bold green]")
        console.print(f"  Total processed: [bold]{result['total']}[/bold]")
        console.print(f"  [green]Fresh (≥75):[/green]  {result['fresh']}")
        console.print(f"  [yellow]Aging (40-74):[/yellow] {result['aging']}")
        console.print(f"  [red]Stale (<40):[/red]   {result['stale']} ({result['stale_pct']}%)")
        return

    if show_stats:
        from modules.decay import get_decay_stats
        stats = get_decay_stats()

        console.print(f"\n[bold cyan]IOC Decay Statistics[/bold cyan]\n")

        # Overview panel
        console.print(Panel(
            f"Total IOCs: [bold]{stats['total']}[/bold]\n"
            f"[green]Fresh:[/green]  {stats['fresh']} ({round(stats['fresh']/max(stats['total'],1)*100,1)}%)\n"
            f"[yellow]Aging:[/yellow]  {stats['aging']} ({round(stats['aging']/max(stats['total'],1)*100,1)}%)\n"
            f"[red]Stale:[/red]  {stats['stale']} ({round(stats['stale']/max(stats['total'],1)*100,1)}%)\n"
            f"Avg Score: [bold]{stats['avg_score']}[/bold]/100",
            title="[bold]Decay Overview[/bold]",
            border_style="cyan"
        ))

        # By type
        table = Table(box=box.ROUNDED, title="Decay by IOC Type")
        table.add_column("Type", style="cyan")
        table.add_column("Count", justify="right")
        table.add_column("Avg Score", justify="right")
        table.add_column("Stale", justify="right", style="red")
        for t in stats["by_type"]:
            score = round(t["avg_score"] or 0, 1)
            color = "green" if score >= 75 else "yellow" if score >= 40 else "red"
            table.add_row(
                t["type"] or "?",
                str(t["count"]),
                f"[{color}]{score}[/{color}]",
                str(t["stale_count"] or 0),
            )
        console.print(table)
        return

    # Default: show quick summary
    from modules.decay import get_decay_stats
    stats = get_decay_stats()
    if stats["avg_score"] == 0:
        console.print("[yellow]Decay scores not yet calculated. Run: vhunt decay --run[/yellow]")
    else:
        console.print(f"[bold cyan]IOC Decay Status[/bold cyan]")
        console.print(f"  Fresh:  [green]{stats['fresh']}[/green]")
        console.print(f"  Aging:  [yellow]{stats['aging']}[/yellow]")
        console.print(f"  Stale:  [red]{stats['stale']}[/red]")
        console.print(f"  Avg Score: [bold]{stats['avg_score']}[/bold]/100")
    console.print("\n[dim]Run [bold]vhunt decay --run[/bold] to update scores[/dim]")


# ─── HONEYPOT ─────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--start", is_flag=True, help="Start honeypot listeners")
@click.option("--ports", default="2222,8080,2323", help="Comma-separated ports to listen on")
@click.option("--stats", "show_stats", is_flag=True, help="Show honeypot statistics")
@click.option("--duration", default=0, help="Run for N seconds then stop (0=run indefinitely)")
def honeypot(start, ports, show_stats, duration):
    """Honeypot Integration — auto-add scanning IPs as high-confidence IOCs"""
    console.print(BANNER)
    from core.config import init_db
    init_db()

    if show_stats:
        from modules.honeypot import get_honeypot_stats
        stats = get_honeypot_stats()
        console.print(f"\n[bold cyan]Honeypot Statistics[/bold cyan]")
        console.print(f"  Total hits:   [bold]{stats['total_hits']}[/bold]")
        console.print(f"  Unique IPs:   [bold]{stats['unique_ips']}[/bold]")
        console.print(f"  Active ports: [bold]{stats['active_ports']}[/bold]")
        if stats["top_ports"]:
            console.print(f"\n  Top targeted ports:")
            for port, cnt in stats["top_ports"].items():
                console.print(f"    Port {port}: {cnt} hits")
        if stats["recent"]:
            console.print(f"\n  Recent hits:")
            for h in stats["recent"][-5:]:
                console.print(f"    [red]{h['ip']}[/red] → port {h['port']} ({h['service']}) at {h['timestamp'][:19]}")
        return

    if start:
        from modules.honeypot import start_honeypot
        port_list = [int(p.strip()) for p in ports.split(",") if p.strip().isdigit()]
        console.print(f"[cyan]Starting honeypot on ports: {port_list}[/cyan]")
        result = start_honeypot(port_list)

        for s in result["started"]:
            status_color = "green" if "listening" in s["status"] else "red"
            console.print(f"  [{status_color}]{s['status']}[/{status_color}] Port {s['port']} ({s['service']})")

        console.print(f"\n[bold green]✓ {result['total_active']} honeypot port(s) active[/bold green]")
        console.print("[dim]Hitting IPs will be auto-added as 95% confidence IOCs[/dim]")

        if duration > 0:
            import time
            console.print(f"[dim]Running for {duration} seconds...[/dim]")
            time.sleep(duration)
            from modules.honeypot import stop_honeypot
            stop_honeypot()
            console.print("[yellow]Honeypot stopped.[/yellow]")
        else:
            console.print("[dim]Press Ctrl+C to stop[/dim]")
            try:
                import time
                while True:
                    time.sleep(5)
            except KeyboardInterrupt:
                from modules.honeypot import stop_honeypot
                stop_honeypot()
                console.print("\n[yellow]Honeypot stopped.[/yellow]")
        return

    console.print("[yellow]Usage:[/yellow]")
    console.print("  [cyan]vhunt honeypot --start[/cyan]                    Start on default ports")
    console.print("  [cyan]vhunt honeypot --start --ports 2222,8080[/cyan]  Start on specific ports")
    console.print("  [cyan]vhunt honeypot --start --duration 3600[/cyan]    Run for 1 hour")
    console.print("  [cyan]vhunt honeypot --stats[/cyan]                    View hit statistics")
    console.print("\n[dim]Default ports: 2222 (SSH), 8080 (HTTP), 2323 (Telnet)[/dim]")
    console.print("[dim]All hitting IPs are auto-added as high-confidence IOCs[/dim]")


# ─── DARKWEB MONITOR ──────────────────────────────────────────────────────────
@cli.command("darkweb")
@click.option("--scan", is_flag=True, help="Scan paste sites for org keyword mentions")
@click.option("--keyword", "-k", default="", help="Single keyword to check")
@click.option("--dorks", is_flag=True, help="Generate Google dork URLs for manual search")
def darkweb(scan, keyword, dorks):
    """Dark Web & Paste Monitor — detect org data leaks on paste sites"""
    console.print(BANNER)
    from core.config import init_db
    init_db()

    if dorks and keyword:
        from modules.darkweb_monitor import build_paste_dorks
        urls = build_paste_dorks(keyword)
        console.print(f"\n[bold cyan]Paste Site Dork URLs for: {keyword}[/bold cyan]\n")
        for site, url in urls.items():
            if site != "combined":
                console.print(f"  [dim]{site}:[/dim]")
                console.print(f"  [cyan]{url}[/cyan]\n")
        console.print(f"[bold]Combined dork:[/bold]")
        console.print(f"[cyan]{urls.get('combined','')}[/cyan]")
        return

    if keyword:
        from modules.darkweb_monitor import search_github_gists, check_ransomware_leaks, check_breach_databases
        console.print(f"[cyan]Checking '{keyword}' across sources...[/cyan]\n")

        console.print("[bold]GitHub Code Search:[/bold]")
        gh = search_github_gists(keyword)
        if gh:
            for r in gh:
                console.print(f"  [red]⚠[/red] [{r['source']}] {r.get('repo','')} — {r.get('title','')[:50]}")
                console.print(f"    [dim]{r.get('url','')}[/dim]")
        else:
            console.print("  [green]✓ No mentions found on GitHub[/green]")

        console.print("\n[bold]Ransomware Leak Sites:[/bold]")
        rl = check_ransomware_leaks(keyword)
        if rl:
            for r in rl:
                console.print(f"  [bold red]🚨 CRITICAL:[/bold red] {r.get('group','')} — {r.get('title','')[:60]}")
        else:
            console.print("  [green]✓ No mentions in ransomware leak sites[/green]")

        console.print("\n[bold]Breach Database Check:[/bold]")
        bd = check_breach_databases(keyword)
        console.print(f"  Manual check URLs for {keyword}:")
        for name, url in bd["check_urls"].items():
            console.print(f"  [dim]{name}:[/dim] [cyan]{url}[/cyan]")
        return

    if scan:
        from modules.darkweb_monitor import run_paste_monitor
        console.print("[cyan]Running paste site monitor for all configured organizations...[/cyan]")
        with Progress(SpinnerColumn(), TextColumn("[cyan]Scanning sources..."), console=console) as p:
            p.add_task("", total=None)
            result = run_paste_monitor()

        if "error" in result:
            console.print(f"[red]{result['error']}[/red]")
            return

        console.print(f"\n[bold cyan]Paste Monitor Results[/bold cyan]")
        console.print(f"  Keywords checked: [bold]{result['keywords_checked']}[/bold]")
        console.print(f"  GitHub mentions: [bold]{result['github_mentions']}[/bold]")
        console.print(f"  Ransomware leaks: [bold red]{result['ransomware_leaks']}[/bold red]")
        console.print(f"  Alerts stored: [bold]{result['alerts_stored']}[/bold]")

        if result["critical_findings"]:
            console.print("\n[bold red]🚨 CRITICAL FINDINGS:[/bold red]")
            for f in result["critical_findings"]:
                console.print(f"  [red]►[/red] {f.get('group','')} — {f.get('title','')[:60]}")
        else:
            console.print("\n[green]✓ No critical findings[/green]")

        console.print("\n[dim]Google dork URLs generated for manual paste site search.[/dim]")
        console.print("[dim]Run: [bold]vhunt darkweb --keyword yourorg.com --dorks[/bold][/dim]")
        return

    console.print("[yellow]Usage:[/yellow]")
    console.print("  [cyan]vhunt darkweb --scan[/cyan]                     Scan all configured org keywords")
    console.print("  [cyan]vhunt darkweb --keyword acme.com[/cyan]         Check specific keyword")
    console.print("  [cyan]vhunt darkweb --keyword acme.com --dorks[/cyan] Generate Google dork URLs")


# ─── PDF REPORT ───────────────────────────────────────────────────────────────
@cli.command("pdf-report")
@click.option("--output", "-o", default="", help="Output file path")
@click.option("--open", "open_file", is_flag=True, help="Open PDF after generation")
def pdf_report(output, open_file):
    """Generate executive-ready weekly brief PDF report"""
    console.print(BANNER)
    from core.config import init_db
    init_db()

    console.print("[cyan]Generating weekly threat intelligence brief PDF...[/cyan]")

    with Progress(SpinnerColumn(), TextColumn("[cyan]Building PDF report..."), console=console) as p:
        p.add_task("", total=None)
        from modules.pdf_report import generate_weekly_pdf
        path = generate_weekly_pdf(output or None)

    console.print(f"\n[bold green]✓ PDF generated successfully![/bold green]")
    console.print(f"  Saved to: [cyan]{path}[/cyan]")

    if open_file:
        import subprocess
        subprocess.Popen(["xdg-open", path])


# ─── CVE TIMELINE ─────────────────────────────────────────────────────────────
@cli.command("cve-timeline")
@click.option("--days", default=30, help="Look back N days for new CVEs")
@click.option("--limit", default=20, help="Number of CVEs to show")
@click.option("--urgency", default="all",
              type=click.Choice(["all","CRITICAL","HIGH","MEDIUM","LOW"]),
              help="Filter by urgency level")
@click.option("--cve", default="", help="Predict timeline for specific CVE ID")
def cve_timeline(days, limit, urgency, cve):
    """Predictive CVE Exploitation Timeline — predict days until exploitation"""
    console.print(BANNER)
    from core.config import init_db
    init_db()
    from modules.cve_timeline import predict_exploitation_timeline, score_exploitation_risk, get_cve_timeline_stats

    if cve:
        # Single CVE analysis
        from core.config import get_db
        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT * FROM vulnerabilities WHERE cve_id=? LIMIT 1", (cve,))
        row = c.fetchone()
        conn.close()
        if not row:
            console.print(f"[red]CVE {cve} not found in DB.[/red]")
            return
        cve_data = dict(row)
        risk = score_exploitation_risk(cve_data)
        urgency_color = {"CRITICAL":"bold red","HIGH":"red","MEDIUM":"yellow","LOW":"green","MINIMAL":"dim"}.get(risk["urgency"],"white")
        console.print(Panel(
            f"[{urgency_color}]{risk['urgency']}[/{urgency_color}] — {risk['exploitation_window']}\n\n"
            f"Risk Score: [bold]{risk['risk_score']}[/bold]/100\n"
            f"Days to exploitation: [bold]{risk['days_min']}-{risk['days_max']}[/bold] days\n"
            f"Patch priority: [bold]{risk['patch_priority']}[/bold]\n\n"
            f"Risk factors:\n" + "\n".join(f"  • {f}" for f in risk["risk_factors"]),
            title=f"[bold cyan]{cve}[/bold cyan] — CVSS: {cve_data.get('cvss_score','?')}",
            border_style="cyan"
        ))
        return

    # Stats overview
    stats = get_cve_timeline_stats()
    console.print(f"\n[bold cyan]CVE Exploitation Timeline — Last {days} Days[/bold cyan]")
    console.print(f"  New CVEs: [bold]{stats['total']}[/bold] | "
                  f"Critical: [red]{stats['critical']}[/red] | "
                  f"High: [orange3]{stats['high']}[/orange3] | "
                  f"In Wild: [bold red]{stats['in_wild']}[/bold red]\n")

    predictions = predict_exploitation_timeline(days=days, limit=limit)

    if urgency != "all":
        predictions = [p for p in predictions if p["urgency"] == urgency]

    if not predictions:
        console.print("[yellow]No CVEs found matching criteria.[/yellow]")
        return

    table = Table(box=box.ROUNDED, title=f"CVE Exploitation Predictions ({len(predictions)})")
    table.add_column("CVE ID", style="cyan", width=18)
    table.add_column("CVSS", justify="right", width=6)
    table.add_column("Urgency", width=10)
    table.add_column("Timeline", width=22)
    table.add_column("Patch", width=12)
    table.add_column("Key Factor", style="dim", width=30)

    for p in predictions:
        urg = p["urgency"]
        urg_color = {"CRITICAL":"bold red","HIGH":"red","MEDIUM":"yellow","LOW":"green","MINIMAL":"dim"}.get(urg,"white")
        patch_color = {"IMMEDIATE":"red","THIS_WEEK":"orange3","THIS_MONTH":"yellow","ROUTINE":"green"}.get(p["patch_priority"],"white")
        top_factor = p["risk_factors"][0] if p["risk_factors"] else ""
        table.add_row(
            p["cve_id"],
            str(p["cvss_score"] or "?"),
            f"[{urg_color}]{urg}[/{urg_color}]",
            p["exploitation_window"],
            f"[{patch_color}]{p['patch_priority']}[/{patch_color}]",
            top_factor[:30],
        )

    console.print(table)
    console.print(f"\n[dim]Run [bold]vhunt cve-timeline --cve CVE-2026-XXXX[/bold] for detailed analysis[/dim]")


# ─── EMULATE ──────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--actor", "-a", default="", help="Threat actor name (e.g. APT28, LockBit)")
@click.option("--sector", "-s", default="", help="Target sector for exercise")
@click.option("--platform", "-p", default="windows", help="Target platform")
@click.option("--scope", default="full",
              type=click.Choice(["full","initial_access","persistence","lateral"]),
              help="Exercise scope")
@click.option("--list", "list_plans", is_flag=True, help="List saved plans")
@click.option("--output", default="text", type=click.Choice(["text","json"]))
def emulate(actor, sector, platform, scope, list_plans, output):
    """Adversary Emulation Planner — generate purple team exercise plans"""
    console.print(BANNER)
    from core.config import init_db
    init_db()

    if list_plans:
        from modules.emulation import list_emulation_plans
        plans = list_emulation_plans()
        if not plans:
            console.print("[yellow]No emulation plans yet. Run: vhunt emulate --actor APT28[/yellow]")
            return
        table = Table(box=box.ROUNDED, title=f"Emulation Plans ({len(plans)})")
        table.add_column("ID", style="dim", width=6)
        table.add_column("Title", style="cyan", width=50)
        table.add_column("Severity", width=10)
        table.add_column("Created", style="dim", width=12)
        for p in plans:
            sev = p.get("severity","HIGH")
            sev_color = {"CRITICAL":"red","HIGH":"orange3","MEDIUM":"yellow"}.get(sev,"white")
            table.add_row(str(p["id"]), p["title"][:50],
                         f"[{sev_color}]{sev}[/{sev_color}]", (p["created_at"] or "")[:10])
        console.print(table)
        return

    if not actor:
        # Show available actors
        from core.config import get_db
        c = get_db().cursor()
        c.execute("SELECT name, origin, motivation FROM threat_actors ORDER BY name LIMIT 20")
        actors = c.fetchall()
        console.print("\n[bold cyan]Available Threat Actors:[/bold cyan]\n")
        table = Table(box=box.SIMPLE)
        table.add_column("Name", style="cyan")
        table.add_column("Origin", style="dim")
        table.add_column("Motivation", style="dim")
        for a in actors:
            table.add_row(a["name"], a["origin"] or "", a["motivation"] or "")
        console.print(table)
        console.print("\n[dim]Run: [bold]vhunt emulate --actor APT28[/bold][/dim]")
        return

    console.print(f"[cyan]Generating emulation plan for: [bold]{actor}[/bold][/cyan]")
    console.print(f"[dim]Platform: {platform} | Scope: {scope}{' | Sector: '+sector if sector else ''}[/dim]\n")

    with Progress(SpinnerColumn(), TextColumn("[cyan]AI building exercise plan..."), console=console) as p:
        p.add_task("", total=None)
        from modules.emulation import generate_emulation_plan
        plan = generate_emulation_plan(actor, sector, platform, scope)

    if "error" in plan:
        console.print(f"[red]Error: {plan['error']}[/red]")
        return

    if output == "json":
        console.print_json(json.dumps(plan, indent=2))
        return

    # Display plan
    threat_color = {"CRITICAL":"bold red","HIGH":"red","MEDIUM":"yellow"}.get(plan.get("threat_level","HIGH"),"white")
    console.print(Panel(
        f"[{threat_color}]{plan.get('threat_level','HIGH')}[/{threat_color}] — {plan.get('actor_summary','')[:200]}\n\n"
        f"Duration: [bold]{plan.get('duration_days',1)}[/bold] day(s) | "
        f"Prerequisites: {', '.join(plan.get('prerequisites',[])[:3])}",
        title=f"[bold cyan]{plan.get('exercise_title','Emulation Plan')}[/bold cyan]",
        border_style="cyan"
    ))

    # Test phases
    phases = plan.get("test_phases", [])
    if phases:
        console.print(f"\n[bold]📋 Test Phases ({len(phases)}):[/bold]")
        for ph in phases[:5]:
            console.print(f"\n  [cyan]Phase: {ph.get('phase','')}[/cyan] — [{ph.get('technique_id','')}] {ph.get('technique_name','')}")
            console.print(f"  [dim]Objective: {ph.get('objective','')[:100]}[/dim]")

            # Emulation steps
            steps = ph.get("emulation_steps", [])
            if steps:
                for st in steps[:2]:
                    console.print(f"    [yellow]Step {st.get('step','?')}:[/yellow] {st.get('action','')[:80]}")
                    if st.get("command_example"):
                        console.print(f"    [green]$ {st.get('command_example','')[:80]}[/green]")

            # Expected detections
            detections = ph.get("expected_detections", [])
            if detections:
                console.print(f"    [bold]Expected alerts:[/bold]")
                for d in detections[:2]:
                    console.print(f"    [green]✓[/green] {d.get('detection_name','')} ({d.get('data_source','')})")

    # Atomic Red Team
    atomic = plan.get("atomic_red_team_tests", [])
    if atomic:
        console.print(f"\n[bold]⚗  Atomic Red Team Tests:[/bold]")
        for t in atomic[:5]:
            console.print(f"  [cyan]{t.get('technique_id','')}[/cyan] {t.get('test_name','')}")
            console.print(f"  [dim]{t.get('command','')[:80]}[/dim]")

    # Gaps
    gaps = plan.get("defensive_gaps", [])
    if gaps:
        console.print(f"\n[bold red]⚠  Defensive Gaps:[/bold red]")
        for g in gaps[:4]:
            console.print(f"  [red]►[/red] {g}")

    console.print(f"\n[dim]Plan saved to DB (ID: {plan.get('plan_id','?')}). Use --output json for full details.[/dim]")


# ─── CLUSTER ──────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--run", is_flag=True, help="Run full clustering analysis")
@click.option("--days", default=30, help="Look back N days for IOCs")
@click.option("--min-iocs", default=5, help="Minimum IOCs per cluster")
@click.option("--ai-profile", is_flag=True, help="Use AI to profile each cluster")
@click.option("--stats", "show_stats", is_flag=True, help="Show campaign statistics")
def cluster(run, days, min_iocs, ai_profile, show_stats):
    """Campaign Auto-Clustering — group IOCs into threat campaigns"""
    console.print(BANNER)
    from core.config import init_db
    init_db()

    if show_stats:
        from modules.clustering import get_campaign_stats
        stats = get_campaign_stats()
        console.print(f"\n[bold cyan]Campaign Statistics[/bold cyan]")
        console.print(f"  Total campaigns: [bold]{stats['total']}[/bold]\n")
        if stats["recent"]:
            table = Table(box=box.ROUNDED, title="Recent Campaigns")
            table.add_column("Name", style="cyan", width=40)
            table.add_column("Actor", style="dim", width=20)
            table.add_column("Source", style="dim", width=15)
            table.add_column("Created", style="dim", width=12)
            for camp in stats["recent"]:
                table.add_row(
                    camp["name"][:40],
                    camp["actor"] or "Unknown",
                    camp["source"] or "",
                    (camp["created_at"] or "")[:10],
                )
            console.print(table)
        return

    if run:
        console.print(f"[cyan]Running campaign clustering (last {days} days, min {min_iocs} IOCs)...[/cyan]")
        if ai_profile:
            console.print("[yellow]AI profiling enabled — this may take a few minutes[/yellow]")

        with Progress(SpinnerColumn(), TextColumn("[cyan]Clustering IOCs into campaigns..."), console=console) as p:
            p.add_task("", total=None)
            from modules.clustering import run_full_clustering
            result = run_full_clustering(days=days, min_iocs=min_iocs, ai_profile=ai_profile)

        console.print(f"\n[bold green]✓ Clustering complete[/bold green]")
        console.print(f"  Total clusters found: [bold]{result['total_clusters']}[/bold]")
        console.print(f"  Malware family clusters: [bold]{result['family_clusters']}[/bold]")
        console.print(f"  C2 infrastructure clusters: [bold]{result['c2_clusters']}[/bold]")
        console.print(f"  New campaigns stored: [bold green]{result['stored']}[/bold green]")

        if result["clusters"]:
            table = Table(box=box.ROUNDED, title="Top Clusters")
            table.add_column("Cluster", style="cyan", width=35)
            table.add_column("Strategy", style="dim", width=18)
            table.add_column("IOCs", justify="right", style="bold white")
            table.add_column("Confidence", justify="right")
            table.add_column("First Seen", style="dim", width=12)
            for cl in result["clusters"][:15]:
                conf = cl.get("confidence", 0)
                conf_color = "green" if conf >= 80 else "yellow" if conf >= 60 else "dim"
                table.add_row(
                    cl["name"][:35],
                    cl["strategy"],
                    str(cl["ioc_count"]),
                    f"[{conf_color}]{conf}%[/{conf_color}]",
                    (cl.get("first_seen") or "")[:10],
                )
            console.print(table)
        return

    # Default: show status
    from modules.clustering import get_campaign_stats
    stats = get_campaign_stats()
    console.print(f"\n[bold cyan]Campaign Clustering Status[/bold cyan]")
    console.print(f"  Total campaigns in DB: [bold]{stats['total']}[/bold]")
    console.print(f"\n[dim]Commands:[/dim]")
    console.print(f"  [cyan]vhunt cluster --run[/cyan]              Run clustering")
    console.print(f"  [cyan]vhunt cluster --run --ai-profile[/cyan] Run with AI profiling")
    console.print(f"  [cyan]vhunt cluster --stats[/cyan]            Show campaign stats")


# ─── MONITOR ──────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--check", is_flag=True, help="Check new IOCs against monitored orgs")
@click.option("--hours", default=24, help="Look back N hours for new IOCs")
@click.option("--alert", is_flag=True, help="Send alerts via configured channels")
@click.option("--status", is_flag=True, help="Show alert summary")
@click.option("--setup", is_flag=True, help="Show setup instructions")
def monitor(check, hours, alert, status, setup):
    """Monitor target organizations for IOC matches and send alerts"""
    console.print(BANNER)
    from core.config import init_db
    init_db()

    if setup:
        console.print(Panel(
            "Edit [cyan]/opt/vhunt/config/targets.yaml[/cyan] to add your organizations.\n\n"
            "For Telegram alerts:\n"
            "1. Create bot via @BotFather on Telegram\n"
            "2. Get your chat ID via @userinfobot\n"
            "3. Set enabled: true in targets.yaml\n\n"
            "For Slack alerts:\n"
            "1. Create incoming webhook at api.slack.com\n"
            "2. Set webhook_url in targets.yaml",
            title="[bold]Monitor Setup[/bold]",
            border_style="cyan"
        ))
        return

    if status:
        from modules.monitor import get_alert_summary
        summary = get_alert_summary(days=7)
        console.print(f"\n[bold cyan]Alert Summary — Last 7 Days[/bold cyan]")
        console.print(f"[yellow]Unread alerts: {summary['unread']}[/yellow]\n")

        if summary["recent"]:
            table = Table(box=box.ROUNDED, title="Recent Alerts")
            table.add_column("Org", style="cyan")
            table.add_column("IOC", style="bold white")
            table.add_column("Type", style="dim")
            table.add_column("Severity", style="bold")
            table.add_column("Source", style="dim")
            table.add_column("Time", style="dim")
            for a in summary["recent"][:15]:
                sev_color = {"CRITICAL":"red","HIGH":"orange3","MEDIUM":"yellow","LOW":"green"}.get(a["severity"],"white")
                table.add_row(
                    a["org_name"],
                    a["ioc_value"][:40],
                    a["ioc_type"],
                    f"[{sev_color}]{a['severity']}[/{sev_color}]",
                    a["ioc_source"],
                    (a["created_at"] or "")[:16],
                )
            console.print(table)
        else:
            console.print("[dim]No alerts in last 7 days.[/dim]")
        return

    if check:
        from modules.monitor import check_new_iocs, send_alerts, load_targets
        targets = load_targets()
        orgs = targets.get("organizations", [])

        if not orgs:
            console.print("[yellow]No organizations configured. Run: vhunt monitor --setup[/yellow]")
            return

        console.print(f"[cyan]Checking {len(orgs)} monitored organizations against last {hours}h of IOCs...[/cyan]\n")

        with Progress(SpinnerColumn(), TextColumn("[cyan]Scanning IOCs..."), console=console) as p:
            p.add_task("", total=None)
            matches = check_new_iocs(hours=hours)

        if not matches:
            console.print("[green]✓ No new IOC matches found.[/green]")
            return

        # Display matches
        critical = [m for m in matches if m["severity"] == "CRITICAL"]
        high = [m for m in matches if m["severity"] == "HIGH"]
        others = [m for m in matches if m["severity"] not in ("CRITICAL","HIGH")]

        console.print(f"[bold red]⚠  {len(matches)} new matches found![/bold red]\n")

        table = Table(box=box.ROUNDED, title=f"IOC Matches ({len(matches)} total)")
        table.add_column("Org", style="cyan", width=20)
        table.add_column("IOC", style="bold white", width=35)
        table.add_column("Type", style="dim", width=10)
        table.add_column("Severity", width=10)
        table.add_column("Malware", style="red", width=15)
        table.add_column("Match", style="dim", width=25)

        for m in matches[:20]:
            sev_color = {"CRITICAL":"red","HIGH":"orange3","MEDIUM":"yellow","LOW":"green"}.get(m["severity"],"white")
            table.add_row(
                m["org_name"],
                m["ioc_value"][:35],
                m["ioc_type"],
                f"[{sev_color}]{m['severity']}[/{sev_color}]",
                m["malware_family"][:15] if m["malware_family"] else "",
                m["match_type"][:25],
            )

        console.print(table)

        if alert:
            sent = send_alerts(matches)
            if sent:
                console.print(f"\n[green]✓ Alerts sent via {sent} channel(s)[/green]")
            else:
                console.print("\n[yellow]No alert channels configured. Edit targets.yaml to enable.[/yellow]")
        else:
            console.print("\n[dim]Run with --alert to send notifications[/dim]")

        return

    # Default: show status
    from modules.monitor import get_alert_summary, load_targets
    targets = load_targets()
    orgs = targets.get("organizations", [])
    summary = get_alert_summary()

    console.print(f"[bold cyan]Target Monitor Status[/bold cyan]")
    console.print(f"  Monitored orgs: [bold]{len(orgs)}[/bold]")
    console.print(f"  Unread alerts:  [bold red]{summary['unread']}[/bold red]")
    console.print(f"\n[dim]Commands:[/dim]")
    console.print(f"  [cyan]vhunt monitor --check[/cyan]         Check for new IOC matches")
    console.print(f"  [cyan]vhunt monitor --check --alert[/cyan]  Check and send alerts")
    console.print(f"  [cyan]vhunt monitor --status[/cyan]        View recent alerts")
    console.print(f"  [cyan]vhunt monitor --setup[/cyan]         Setup instructions")


# ─── PLAYBOOK ─────────────────────────────────────────────────────────────────
@cli.command()
@click.argument("threat")
@click.option("--type", "input_type", default="auto",
              type=click.Choice(["auto","cve","actor","malware","ttp","description"]),
              help="Input type")
@click.option("--sector", default="", help="Target sector (Finance, Healthcare, etc.)")
@click.option("--region", default="", help="Target region")
@click.option("--maturity", default="intermediate",
              type=click.Choice(["basic","intermediate","advanced"]),
              help="Security maturity level")
@click.option("--output", default="text", type=click.Choice(["text","json"]), help="Output format")
def playbook(threat, input_type, sector, region, maturity, output):
    """Generate a defensive playbook for any threat, actor, CVE, or TTP chain"""
    console.print(BANNER)
    from core.config import init_db
    init_db()
    from modules.defensive_analysis import generate_defensive_playbook

    console.print(f"[cyan]Generating defensive playbook for: [bold]{threat}[/bold][/cyan]\n")

    with Progress(SpinnerColumn(), TextColumn("[cyan]AI building your playbook..."), console=console) as p:
        p.add_task("", total=None)
        result = generate_defensive_playbook(threat, input_type, sector, region, maturity)

    if "error" in result:
        console.print(f"[red]Error: {result['error']}[/red]")
        return

    if output == "json":
        console.print_json(json.dumps(result, indent=2))
        return

    # Rich text output
    level = result.get("threat_level", "HIGH")
    level_color = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "green"}.get(level, "white")

    console.print(Panel(
        f"[{level_color}]{level}[/{level_color}] — {result.get('threat_summary', '')}",
        title=f"[bold cyan]{result.get('title', 'Defensive Playbook')}[/bold cyan]",
        border_style="cyan"
    ))

    # Immediate actions
    if result.get("immediate_actions"):
        console.print("\n[bold red]⚡ Immediate Actions (24h):[/bold red]")
        for a in result["immediate_actions"]:
            console.print(f"  [red]►[/red] {a}")

    # Kill chain defense
    if result.get("kill_chain_defense"):
        console.print("\n[bold cyan]🛡  Kill Chain Defense:[/bold cyan]")
        for phase in result["kill_chain_defense"][:5]:
            console.print(f"  [cyan]{phase.get('phase','?')}[/cyan] ({phase.get('technique_id','')})")
            for ctrl in phase.get("defensive_controls", [])[:2]:
                console.print(f"    • {ctrl}")

    # Detection signatures
    if result.get("detection_signatures"):
        console.print("\n[bold green]🔍 Detection Rules:[/bold green]")
        for sig in result["detection_signatures"][:3]:
            console.print(f"  [{sig.get('type','Sigma')}] [green]{sig.get('name','')}[/green]")
            console.print(f"    [dim]{sig.get('logic','')[:120]}[/dim]")

    # Hunting queries
    if result.get("threat_hunting_queries"):
        console.print("\n[bold yellow]🎯 Threat Hunting Queries:[/bold yellow]")
        for q in result["threat_hunting_queries"][:2]:
            console.print(f"  [yellow]{q.get('hypothesis','')}[/yellow]")
            console.print(f"  [dim]{q.get('query','')[:150]}[/dim]")

    console.print(f"\n[dim]Playbook saved to DB (ID: {result.get('playbook_id', '?')})[/dim]")
    console.print("[dim]Tip: Use --output json for full playbook details[/dim]")


# ─── MITRE ────────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--tactic", "-t", default="", help="Filter by tactic (e.g. initial-access)")
@click.option("--search", "-s", default="", help="Search technique name/description")
@click.option("--platform", "-p", default="", help="Filter by platform (Windows/Linux/macOS)")
@click.option("--top", default=20, help="Number of results to show")
def mitre(tactic, search, platform, top):
    """Browse MITRE ATT&CK techniques stored in V Hunt DB"""
    console.print(BANNER)
    from core.config import init_db, get_db
    init_db()

    conn = get_db()
    c = conn.cursor()

    # Check if we have data
    c.execute("SELECT COUNT(*) FROM mitre_techniques")
    count = c.fetchone()[0]

    if count < 100:
        console.print("[yellow]MITRE ATT&CK data not yet collected. Running fetch...[/yellow]")
        from modules.collector import collect_mitre_attack
        n = collect_mitre_attack()
        console.print(f"[green]✓ Fetched {n} techniques[/green]\n")

    # Build query
    conditions, params = [], []
    if tactic:
        conditions.append("tactic LIKE ?")
        params.append(f"%{tactic}%")
    if search:
        conditions.append("(name LIKE ? OR description LIKE ?)")
        params.extend([f"%{search}%", f"%{search}%"])
    if platform:
        conditions.append("platforms LIKE ?")
        params.append(f"%{platform}%")

    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    c.execute(f"""
        SELECT technique_id, name, tactic, platforms, is_subtechnique
        FROM mitre_techniques {where}
        ORDER BY technique_id ASC LIMIT ?
    """, params + [top])
    rows = c.fetchall()
    conn.close()

    if not rows:
        console.print("[yellow]No techniques found matching your filters.[/yellow]")
        return

    table = Table(box=box.ROUNDED, title=f"MITRE ATT&CK Techniques ({len(rows)} results)")
    table.add_column("ID", style="cyan", width=12)
    table.add_column("Name", style="bold white", width=35)
    table.add_column("Tactic", style="yellow", width=20)
    table.add_column("Platforms", style="dim", width=25)

    for row in rows:
        tactics_raw = row["tactic"] or "[]"
        try:
            tactics = json.loads(tactics_raw)
            tactic_str = ", ".join(tactics[:2])
        except Exception:
            tactic_str = tactics_raw[:30]
        platforms_raw = row["platforms"] or "[]"
        try:
            platforms = json.loads(platforms_raw)
            platform_str = ", ".join(platforms[:3])
        except Exception:
            platform_str = platforms_raw[:25]
        prefix = "  ↳ " if row["is_subtechnique"] else ""
        table.add_row(
            row["technique_id"],
            prefix + (row["name"] or ""),
            tactic_str,
            platform_str,
        )

    console.print(table)
    console.print(f"\n[dim]Total in DB: {count} techniques. Use --tactic, --search, --platform to filter.[/dim]")


# ─── HUNT ──────────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--hypothesis", "-h", required=True, help="Hunting hypothesis")
@click.option("--platform", "-p", default="splunk",
              type=click.Choice(["splunk","elastic","kql","sigma"]),
              help="SIEM platform")
@click.option("--context", "-c", default="", help="Additional context")
@click.option("--output", default="text", type=click.Choice(["text","json"]))
def hunt(hypothesis, platform, context, output):
    """Generate threat hunting queries for a given hypothesis"""
    console.print(BANNER)
    from core.config import init_db
    init_db()
    from modules.defensive_analysis import generate_hunting_queries

    console.print(f"[cyan]Generating [bold]{platform}[/bold] hunting queries...[/cyan]\n")

    with Progress(SpinnerColumn(), TextColumn("[cyan]AI crafting hunting queries..."), console=console) as p:
        p.add_task("", total=None)
        result = generate_hunting_queries(hypothesis, platform, context)

    if "error" in result:
        console.print(f"[red]Error: {result['error']}[/red]")
        return

    if output == "json":
        console.print_json(json.dumps(result, indent=2))
        return

    console.print(Panel(
        f"[cyan]{result.get('hypothesis', hypothesis)}[/cyan]",
        title="[bold]Threat Hunting Mission[/bold]",
        border_style="cyan"
    ))

    if result.get("data_sources_needed"):
        console.print(f"[dim]Data sources needed: {', '.join(result['data_sources_needed'])}[/dim]\n")

    for i, q in enumerate(result.get("queries", []), 1):
        console.print(f"[bold cyan]Query {i}: {q.get('name','')}[/bold cyan]")
        console.print(f"[dim]{q.get('description','')}[/dim]")
        console.print(f"[green]{q.get('query','')}[/green]")
        console.print(f"[dim]FP Rate: {q.get('false_positive_rate','')} — {q.get('false_positive_notes','')}[/dim]\n")


# ─── CORRELATE ────────────────────────────────────────────────────────────────

@cli.command()
@click.option("--from", "date_start", default=None, help="Start date (YYYY-MM-DD)")
@click.option("--to", "date_end", default=None, help="End date (YYYY-MM-DD)")
@click.option("--json", "output_json", is_flag=True, help="Output as JSON")
def correlate(date_start, date_end, output_json):
    """AI correlation analysis of all collected threat intelligence"""
    console.print(BANNER)
    from core.config import init_db
    init_db()
    from modules.ai_engine import correlate_and_analyze
    
    console.print("[cyan]Running AI correlation analysis...[/cyan]")
    
    with Progress(SpinnerColumn(), TextColumn("[cyan]Correlating threat intelligence..."), console=console) as p:
        p.add_task("", total=None)
        result = correlate_and_analyze(date_start, date_end)
    
    if "error" in result:
        console.print(f"[red]Error: {result['error']}[/red]")
        return
    
    if output_json:
        console.print_json(json.dumps(result, indent=2))
        return
    
    level = result.get("overall_threat_level", "MEDIUM")
    level_color = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "green"}.get(level, "white")
    
    console.print(Panel(
        f"Overall Threat Level: [{level_color}]{level}[/{level_color}]\n\n"
        + "\n".join(f"  • {i}" for i in result.get("key_insights", [])),
        title="[bold]Correlation Summary[/bold]",
        border_style="cyan",
    ))
    
    if result.get("emerging_campaigns"):
        console.print("\n[bold]Emerging Campaigns:[/bold]")
        for c in result["emerging_campaigns"][:5]:
            console.print(f"  [red]●[/red] {c.get('name', '')} (confidence: {c.get('confidence', 0)}%)")
            console.print(f"    {c.get('description', '')[:100]}")
    
    if result.get("sector_risk"):
        console.print("\n[bold]Sector Risk Heatmap:[/bold]")
        for sector, risk in sorted(result["sector_risk"].items(), key=lambda x: x[1], reverse=True):
            bar = "█" * int(risk / 10) + "░" * (10 - int(risk / 10))
            color = "red" if risk >= 70 else "yellow" if risk >= 40 else "green"
            console.print(f"  {sector:15} [{color}]{bar}[/{color}] {risk}%")
    
    if result.get("recommended_actions"):
        console.print("\n[bold]Recommended Actions:[/bold]")
        for action in result["recommended_actions"]:
            console.print(f"  [green]▶[/green] {action}")

# ─── CHAT ─────────────────────────────────────────────────────────────────────

@cli.command()
def chat():
    """Interactive AI chat about threat intelligence"""
    console.print(BANNER)
    from core.config import init_db
    init_db()
    from modules.ai_engine import chat_with_intel
    
    console.print("[bold cyan]V Hunt AI Assistant[/bold cyan]")
    console.print("[dim]Ask questions about threats, IOCs, TTPs, campaigns, or predictions.[/dim]")
    console.print("[dim]Type 'exit' or 'quit' to leave.\n[/dim]")
    
    history = []
    
    while True:
        try:
            user_input = console.input("[bold green]You>[/bold green] ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Exiting V Hunt Chat.[/dim]")
            break
        
        if not user_input:
            continue
        if user_input.lower() in ("exit", "quit", "q"):
            console.print("[dim]Goodbye.[/dim]")
            break
        
        with Progress(SpinnerColumn(), TextColumn("[cyan]Thinking..."), console=console, transient=True) as p:
            p.add_task("", total=None)
            response = chat_with_intel(user_input, history)
        
        console.print(f"\n[bold cyan]V Hunt>[/bold cyan] {response}\n")
        
        history.append({"role": "user", "content": user_input})
        history.append({"role": "assistant", "content": response})
        
        # Keep history manageable
        if len(history) > 20:
            history = history[-20:]

# ─── SOURCES ──────────────────────────────────────────────────────────────────

@cli.command()
def sources():
    """List all configured intelligence sources and their status"""
    from core.config import SOURCES, KEYS
    
    console.print(BANNER)
    
    table = Table(title="V Hunt Intelligence Sources", box=box.ROUNDED)
    table.add_column("Source ID", style="cyan", width=20)
    table.add_column("Name", width=35)
    table.add_column("Type", style="dim", width=12)
    table.add_column("Free", width=6)
    table.add_column("Status", width=12)
    
    for source_id, info in sorted(SOURCES.items(), key=lambda x: x[1]["type"]):
        is_free = info.get("free", False)
        key_name = info.get("key")
        
        if is_free and not key_name:
            status = "[green]✓ Ready[/green]"
        elif key_name and KEYS.get(key_name):
            status = "[green]✓ Configured[/green]"
        elif key_name:
            status = "[red]✗ No Key[/red]"
        else:
            status = "[yellow]? Check Config[/yellow]"
        
        table.add_row(
            source_id,
            info.get("name", source_id),
            info.get("type", ""),
            "[green]✓[/green]" if is_free else "[dim]$[/dim]",
            status,
        )
    
    console.print(table)
    console.print(f"\n[dim]Configure API keys in [bold].env[/bold] or [bold]config/config.yaml[/bold][/dim]")

# ─── NEWS ─────────────────────────────────────────────────────────────────────

@cli.command()
@click.option("--source", default="all", help="Filter by news source")
@click.option("--limit", default=20, show_default=True)
@click.option("--live", is_flag=True, help="Fetch live news now")
def news(source, limit, live):
    """View latest threat intelligence news"""
    from core.config import init_db, get_db
    init_db()
    
    if live:
        from modules.collector import fetch_all_news, store_news
        console.print("[cyan]Fetching live news...[/cyan]")
        items = fetch_all_news(limit_per_source=5)
        store_news(items)
        console.print(f"[green]✓ Fetched {len(items)} articles[/green]\n")
    
    conn = get_db()
    c = conn.cursor()
    
    query = "SELECT * FROM news_feed"
    params = []
    if source != "all":
        query += " WHERE source = ?"
        params.append(source)
    query += f" ORDER BY fetched_at DESC LIMIT {limit}"
    c.execute(query, params)
    rows = c.fetchall()
    conn.close()
    
    if not rows:
        console.print("[yellow]No news found. Run [bold]vhunt news --live[/bold] to fetch news.[/yellow]")
        return
    
    for row in rows:
        console.print(f"[bold cyan]{row['source'].upper()}[/bold cyan] | [dim]{str(row['fetched_at'])[:19]}[/dim]")
        console.print(f"  [bold white]{row['title']}[/bold white]")
        if row['summary']:
            console.print(f"  [dim]{str(row['summary'])[:120]}...[/dim]")
        if row['url']:
            console.print(f"  [blue][link={row['url']}]{row['url'][:80]}[/link][/blue]")
        console.print()

# ─── MAIN ─────────────────────────────────────────────────────────────────────

@cli.command("ai")
@click.argument("action", type=click.Choice(["status","test","setup","models","install"]), default="status")
@click.option("--provider", default=None, help="Provider: ollama|groq|gemini|mistral|openrouter|cohere")
@click.option("--model", default=None, help="Model to pull into Ollama")
def ai_cmd(action, provider, model):
    """AI Swarm status and setup. Actions: status, test, setup, models, install"""
    import os
    from modules.ai_provider import (
        check_provider, get_swarm_status, list_ollama_models,
        pull_ollama_model, is_ollama_running, get_status_summary,
        PROVIDER_MODELS, SETUP_GUIDE
    )
    if action == "status":
        console.print()
        console.print(Panel(
            "  [bold]V Hunt AI Swarm[/bold]\n  [dim]"
            + get_status_summary() + "[/dim]",
            title="[bold]AI Status[/bold]", border_style="cyan"
        ))
        swarm = get_swarm_status()
        t = Table(box=box.ROUNDED)
        t.add_column("Provider", style="cyan", width=14)
        t.add_column("Model", width=36)
        t.add_column("Status", width=22)
        for prov in ["ollama","groq","gemini","mistral","openrouter","cohere"]:
            mdl = PROVIDER_MODELS.get(prov, "?")
            if prov == "ollama":
                state = "[green]running[/green]" if is_ollama_running() else "[red]offline[/red]"
            else:
                has_key = bool(os.getenv(prov.upper() + "_API_KEY", "").strip())
                if not has_key:
                    state = "[dim]no key[/dim]"
                else:
                    st = swarm.get(prov, {}).get("state", "available")
                    state = "[yellow]rate limited[/yellow]" if st == "rate_limited" else "[green]ready[/green]"
            t.add_row(prov, mdl[:34], state)
        console.print(t)
    elif action == "test":
        targets = [provider] if provider else ["ollama","groq","gemini","mistral","openrouter","cohere"]
        console.print(f"\n[bold]Testing {len(targets)} provider(s)...[/bold]\n")
        for tgt in targets:
            result = check_provider(tgt)
            if result["ok"]:
                console.print(f"  [{tgt}]  [bold green]OK[/bold green]  [dim]{result['model']}[/dim]")
            else:
                console.print(f"  [{tgt}]  [red]FAILED[/red]  [dim]{result['message'][:80]}[/dim]")
        console.print()
    elif action == "setup":
        console.print("\n[bold cyan]V Hunt AI Provider Setup Guide[/bold cyan]\n")
        for prov, guide in SETUP_GUIDE.items():
            console.print(f"[bold cyan]{prov}[/bold cyan]")
            for line in guide.split('\n'):
                console.print(f"  {line}")
            console.print()
    elif action == "models":
        models = list_ollama_models()
        if models:
            console.print("[bold]Ollama models installed:[/bold]")
            cur = PROVIDER_MODELS.get("ollama", "").split(":")[0]
            for m in models:
                tag = " [green]<-- active[/green]" if cur in m else ""
                console.print(f"  {m}{tag}")
        else:
            console.print("[yellow]No models yet. Run: vhunt ai install --model mistral[/yellow]")
    elif action == "install":
        target = model or "mistral"
        console.print(f"[cyan]Pulling {target}...[/cyan]")
        ok = pull_ollama_model(target)
        if ok:
            console.print(f"[green]Done! Set OLLAMA_MODEL={target} in /opt/vhunt/.env[/green]")
        else:
            console.print(f"[red]Failed. Check: curl http://localhost:11434[/red]")


# ─── MUTATION ENGINE ──────────────────────────────────────────────────────────
try:
    from cli.mutate_cli import mutate_group
    cli.add_command(mutate_group)
except Exception:
    try:
        import sys as _sys, os as _os
        _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
        from mutate_cli import mutate_group
        cli.add_command(mutate_group)
    except Exception:
        pass


if __name__ == "__main__":
    cli()

# ─── STIX 2.1 EXPORT ─────────────────────────────────────────────────────────
@cli.command("stix")
@click.option("--output", "-o", default="", help="Output file path (default: auto-named)")
@click.option("--ioc-type", default="", help="Filter IOCs by type (ip, domain, hash, url, cve)")
@click.option("--actor", default="", help="Filter by threat actor name")
@click.option("--no-iocs", is_flag=True, help="Exclude IOCs")
@click.option("--no-actors", is_flag=True, help="Exclude threat actors")
@click.option("--include-cves", is_flag=True, help="Include CVEs as vulnerabilities")
@click.option("--no-campaigns", is_flag=True, help="Exclude campaigns")
@click.option("--limit", default=500, help="Max IOCs to export (default 500)")
def stix_export(output, ioc_type, actor, no_iocs, no_actors, include_cves, no_campaigns, limit):
    """Export intelligence as STIX 2.1 bundle for MISP/OpenCTI."""
    from modules.stix_export import export_stix
    from pathlib import Path
    import json

    console.print("\n[bold cyan]🔷 V Hunt — STIX 2.1 Export[/bold cyan]\n")

    with console.status("[cyan]Building STIX bundle...[/cyan]"):
        bundle = export_stix(
            include_iocs=not no_iocs,
            include_actors=not no_actors,
            include_cves=include_cves,
            include_campaigns=not no_campaigns,
            ioc_type_filter=ioc_type,
            actor_filter=actor,
            limit=limit,
        )

    meta  = bundle.pop("_meta", {})
    stats = meta.get("stats", {})

    # write file
    if not output:
        ts     = datetime.now().strftime("%Y%m%d_%H%M%S")
        output = f"/opt/vhunt/reports/stix_bundle_{ts}.json"
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w") as f:
        json.dump(bundle, f, indent=2)

    console.print(f"[bold green]✅ STIX 2.1 bundle exported![/bold green]")
    console.print(f"\n[bold]Export Summary:[/bold]")
    console.print(f"  [cyan]IOC Indicators :[/cyan] {stats.get('iocs', 0)}")
    console.print(f"  [cyan]Threat Actors  :[/cyan] {stats.get('actors', 0)}")
    console.print(f"  [cyan]CVEs           :[/cyan] {stats.get('cves', 0)}")
    console.print(f"  [cyan]Campaigns      :[/cyan] {stats.get('campaigns', 0)}")
    console.print(f"  [cyan]Total Objects  :[/cyan] {len(bundle.get('objects', []))}")
    console.print(f"\n[bold]Output:[/bold] [green]{output}[/green]")
    console.print(f"[dim]Compatible with: MISP, OpenCTI, Anomali, IBM QRadar, Splunk ES[/dim]\n")

# ─── ABUSEIPDB ENRICHMENT ─────────────────────────────────────────────────────
@cli.command("abuseipdb")
@click.option("--ip", default="", help="Check a single IP address")
@click.option("--bulk", is_flag=True, help="Enrich all IP IOCs in DB")
@click.option("--limit", default=100, help="Max IPs for bulk enrichment")
@click.option("--show", is_flag=True, help="Show enriched IOCs from DB")
@click.option("--min-score", default=0, help="Min abuse score to show")
def abuseipdb_cmd(ip, bulk, limit, show, min_score):
    """Enrich IP IOCs with AbuseIPDB community abuse scores."""
    from modules.abuseipdb import check_ip, bulk_enrich, get_enriched_iocs
    from rich.table import Table

    console.print("\n[bold cyan]🛡 V Hunt — AbuseIPDB Enrichment[/bold cyan]\n")

    if ip:
        with console.status(f"[cyan]Checking {ip}...[/cyan]"):
            r = check_ip(ip)
        if r.get("error"):
            console.print(f"[red]Error: {r['error']}[/red]")
            return
        score = r.get("abuse_score", 0)
        color = "red" if score >= 75 else "yellow" if score >= 25 else "green"
        console.print(f"[bold]IP:[/bold]           {r['ip']}")
        console.print(f"[bold]Abuse Score:[/bold]  [{color}]{score}%[/{color}]")
        console.print(f"[bold]Total Reports:[/bold] {r['total_reports']}")
        console.print(f"[bold]Last Reported:[/bold] {r['last_reported'] or 'Never'}")
        console.print(f"[bold]Country:[/bold]      {r['country']}")
        console.print(f"[bold]ISP:[/bold]          {r['isp']}")
        console.print(f"[bold]Usage Type:[/bold]   {r['usage_type']}")
        console.print(f"[bold]Tor Exit:[/bold]     {'Yes' if r['is_tor'] else 'No'}")
        console.print(f"[bold]Users:[/bold]        {r['num_distinct_users']}")

    elif bulk:
        console.print(f"[cyan]Bulk enriching up to {limit} IP IOCs...[/cyan]")
        with console.status("[cyan]Querying AbuseIPDB...[/cyan]"):
            result = bulk_enrich(limit=limit)
        stats = result["stats"]
        console.print(f"\n[bold green]✅ Bulk Enrichment Complete![/bold green]")
        console.print(f"  Checked   : {stats['checked']}")
        console.print(f"  Enriched  : {stats['enriched']}")
        console.print(f"  High Risk : [red]{stats['high_risk']}[/red]")
        console.print(f"  Errors    : {stats['errors']}")

        if result["results"]:
            t = Table(show_header=True, header_style="bold cyan")
            t.add_column("IP", style="cyan")
            t.add_column("Score", justify="center")
            t.add_column("Reports", justify="center")
            t.add_column("Country")
            t.add_column("ISP")
            for row in result["results"][:20]:
                score = row["abuse_score"]
                sc    = f"[red]{score}%[/red]" if score >= 75 else f"[yellow]{score}%[/yellow]" if score >= 25 else f"[green]{score}%[/green]"
                t.add_row(row["ip"], sc, str(row["total_reports"]), row.get("country") or "?", (row.get("isp") or "?")[:30])
            console.print(t)

    elif show:
        iocs = get_enriched_iocs(min_score=min_score)
        if not iocs:
            console.print("[yellow]No enriched IOCs found. Run: vhunt abuseipdb --bulk[/yellow]")
            return
        t = Table(show_header=True, header_style="bold cyan")
        t.add_column("IP", style="cyan")
        t.add_column("Score", justify="center")
        t.add_column("Reports", justify="center")
        t.add_column("Country")
        t.add_column("ISP")
        t.add_column("Tor")
        for row in iocs[:30]:
            score = row["abuse_score"]
            sc    = f"[red]{score}%[/red]" if score >= 75 else f"[yellow]{score}%[/yellow]" if score >= 25 else f"[green]{score}%[/green]"
            t.add_row(row["ip"], sc, str(row["total_reports"]), row.get("country") or "?", (row.get("isp") or "?")[:25], "🧅" if row["is_tor"] else "")
        console.print(t)
    else:
        console.print("Usage:")
        console.print("  vhunt abuseipdb --ip 1.2.3.4")
        console.print("  vhunt abuseipdb --bulk --limit 100")
        console.print("  vhunt abuseipdb --show --min-score 50")

# ─── SCHEDULED HUNT AUTOMATION ───────────────────────────────────────────────
@cli.command("hunt-schedule")
@click.option("--add", is_flag=True, help="Add a new hunt schedule")
@click.option("--run", "run_id", default=0, help="Run a specific schedule by ID")
@click.option("--run-all", is_flag=True, help="Run all due schedules")
@click.option("--list", "list_all", is_flag=True, help="List all schedules")
@click.option("--delete", "del_id", default=0, help="Delete schedule by ID")
@click.option("--name", default="", help="Schedule name")
@click.option("--query", default="", help="Hunt query")
@click.option("--type", "qtype", default="keyword", help="Query type: keyword/ip/domain/hash/actor/mitre/malware")
@click.option("--freq", default="daily", help="Frequency: hourly/daily/weekly")
def hunt_schedule_cmd(add, run_id, run_all, list_all, del_id, name, query, qtype, freq):
    """Manage and run scheduled threat hunting queries."""
    from modules.hunt_scheduler import (
        add_schedule, list_schedules, run_schedule,
        run_all_due, delete_schedule, get_stats
    )
    from rich.table import Table

    console.print("\n[bold cyan]🎯 V Hunt — Scheduled Hunt Automation[/bold cyan]\n")

    if add:
        if not name or not query:
            console.print("[red]--name and --query are required[/red]")
            return
        sid = add_schedule(name, query, query_type=qtype, frequency=freq)
        console.print(f"[green]✅ Schedule #{sid} '{name}' added ({freq}, type={qtype})[/green]")

    elif run_id:
        with console.status(f"[cyan]Running schedule #{run_id}...[/cyan]"):
            r = run_schedule(run_id)
        if r.get("error"):
            console.print(f"[red]Error: {r['error']}[/red]")
        else:
            color = "red" if r["hits"] > 0 else "green"
            console.print(f"[bold]Schedule:[/bold] {r['schedule']}")
            console.print(f"[bold]Hits:[/bold]     [{color}]{r['hits']}[/{color}]")
            if r["matched_iocs"]:
                for m in r["matched_iocs"][:10]:
                    console.print(f"  [cyan]{m.get('value')}[/cyan] [{m.get('type')}] — {m.get('threat_actor') or 'unknown actor'}")

    elif run_all:
        with console.status("[cyan]Running all due schedules...[/cyan]"):
            results = run_all_due()
        console.print(f"[green]✅ Ran {len(results)} schedules[/green]")
        for r in results:
            color = "red" if r.get("hits", 0) > 0 else "dim"
            console.print(f"  [{color}]{r.get('schedule','?')} — {r.get('hits',0)} hits[/{color}]")

    elif del_id:
        delete_schedule(del_id)
        console.print(f"[green]✅ Schedule #{del_id} deleted[/green]")

    else:
        schedules = list_schedules()
        if not schedules:
            console.print("[yellow]No schedules yet. Add one:[/yellow]")
            console.print('  vhunt hunt-schedule --add --name "LockBit IPs" --query "LockBit" --type actor --freq daily')
            return
        t = Table(show_header=True, header_style="bold cyan")
        t.add_column("ID", justify="center")
        t.add_column("Name")
        t.add_column("Query")
        t.add_column("Type")
        t.add_column("Freq")
        t.add_column("Last Run")
        t.add_column("Hits", justify="center")
        t.add_column("On", justify="center")
        for s in schedules:
            t.add_row(
                str(s["id"]), s["name"], s["query"][:30],
                s["query_type"], s["frequency"],
                (s["last_run"] or "Never")[:16],
                str(s["hit_count"]),
                "✅" if s["enabled"] else "⏸"
            )
        console.print(t)

# ─── MULTI-TENANT ORG PROFILES ───────────────────────────────────────────────
@cli.command("org")
@click.option("--add", is_flag=True, help="Add a new org profile")
@click.option("--list", "list_all", is_flag=True, help="List all orgs")
@click.option("--check", "check_id", default=0, help="Check org by ID")
@click.option("--check-all", is_flag=True, help="Check all orgs")
@click.option("--delete", "del_id", default=0, help="Delete org by ID")
@click.option("--import-yaml", is_flag=True, help="Import from targets.yaml")
@click.option("--name", default="")
@click.option("--sector", default="")
@click.option("--domains", default="", help="Comma-separated domains")
@click.option("--keywords", default="", help="Comma-separated keywords")
@click.option("--actors", default="", help="Comma-separated threat actors to watch")
@click.option("--threshold", default="MEDIUM", help="LOW/MEDIUM/HIGH/CRITICAL")
@click.option("--min-conf", default=50, help="Minimum IOC confidence score")
def org_cmd(add, list_all, check_id, check_all, del_id, import_yaml,
            name, sector, domains, keywords, actors, threshold, min_conf):
    """Manage multi-tenant organization profiles."""
    from modules.org_profiles import (
        add_org, list_orgs, check_org, check_all_orgs,
        delete_org, import_from_yaml, get_dashboard_stats
    )
    from rich.table import Table

    console.print("\n[bold cyan]🏢 V Hunt — Multi-tenant Org Profiles[/bold cyan]\n")

    if import_yaml:
        n = import_from_yaml()
        console.print(f"[green]✅ Imported {n} orgs from targets.yaml[/green]")

    elif add:
        if not name:
            console.print("[red]--name is required[/red]"); return
        oid = add_org(
            name=name, sector=sector,
            domains=[d.strip() for d in domains.split(",") if d.strip()],
            keywords=[k.strip() for k in keywords.split(",") if k.strip()],
            watchlist_actors=[a.strip() for a in actors.split(",") if a.strip()],
            alert_threshold=threshold, min_confidence=min_conf,
        )
        console.print(f"[green]✅ Org #{oid} '{name}' added[/green]")

    elif check_id:
        with console.status(f"[cyan]Checking org #{check_id}...[/cyan]"):
            r = check_org(check_id)
        if r.get("error"):
            console.print(f"[red]{r['error']}[/red]"); return
        console.print(f"[bold]Org:[/bold]      {r['org']}")
        console.print(f"[bold]Hits:[/bold]     [{'red' if r['hits'] else 'green'}]{r['hits']}[/{'red' if r['hits'] else 'green'}]")
        console.print(f"[bold]New:[/bold]      {r['new_hits']}")
        console.print(f"[bold]Risk:[/bold]     {r['risk_score']}/100")
        if r["matches"]:
            for m in r["matches"][:10]:
                console.print(f"  [red]{m['severity']}[/red] {m['ioc']} [{m['type']}] via {m['match_type']}")

    elif check_all:
        with console.status("[cyan]Checking all orgs...[/cyan]"):
            results = check_all_orgs()
        for r in results:
            color = "red" if r.get("hits",0) > 0 else "green"
            console.print(f"  [{color}]{r.get('org')} — {r.get('hits',0)} hits[/{color}]")

    elif del_id:
        delete_org(del_id)
        console.print(f"[green]✅ Org #{del_id} deleted[/green]")

    else:
        orgs = list_orgs()
        if not orgs:
            console.print("[yellow]No orgs yet. Run: vhunt org --import-yaml[/yellow]")
            return
        t = Table(show_header=True, header_style="bold cyan")
        t.add_column("ID", justify="center")
        t.add_column("Name")
        t.add_column("Sector")
        t.add_column("Threshold")
        t.add_column("Risk", justify="center")
        t.add_column("Hits", justify="center")
        t.add_column("Last Checked")
        for o in orgs:
            risk = o["risk_score"]
            rc   = "red" if risk >= 70 else "yellow" if risk >= 40 else "green"
            t.add_row(
                str(o["id"]), o["name"], o["sector"] or "—",
                o["alert_threshold"], f"[{rc}]{risk}[/{rc}]",
                str(o["total_hits"]),
                (o["last_checked"] or "Never")[:16]
            )
        console.print(t)

# ─── CYBER THREAT REPORTING ───────────────────────────────────────────────────
@cli.command("threat-report")
@click.option("--generate", is_flag=True, help="Generate full CTI report")
@click.option("--sector", default="", help="Focus sector e.g. Finance, Healthcare")
@click.option("--tlp", default="TLP:AMBER", help="TLP rating: TLP:CLEAR/GREEN/AMBER/RED")
@click.option("--days", default=7, help="Intelligence period in days")
@click.option("--no-ai", is_flag=True, help="Skip AI-generated sections")
@click.option("--pdf", is_flag=True, help="Also generate PDF")
@click.option("--output", default="", help="PDF output path")
def threat_report_cmd(generate, sector, tlp, days, no_ai, pdf, output):
    """Generate 2026-standard Diamond Model CTI reports."""
    from modules.cti_report import build_report, generate_pdf, save_report

    console.print("\n[bold cyan]📊 V Hunt — Cyber Threat Reporting[/bold cyan]\n")

    if not generate:
        console.print("Usage: vhunt threat-report --generate [--sector Finance] [--tlp TLP:RED] [--pdf]")
        return

    with console.status("[cyan]Building CTI report...[/cyan]"):
        report = build_report(sector=sector, tlp=tlp, days=days, include_ai=not no_ai)

    meta = report["meta"]
    kn   = report["executive_summary"]["key_numbers"]

    console.print(f"[bold green]✅ Report Generated![/bold green]")
    console.print(f"\n[bold]{meta['title']}[/bold]")
    console.print(f"  TLP        : [yellow]{meta['tlp']}[/yellow]")
    console.print(f"  Period     : Last {meta['period_days']} days")
    console.print(f"  New IOCs   : {kn['new_iocs']}")
    console.print(f"  Critical CVEs : {kn['critical_cves']}")
    console.print(f"  Actors     : {kn['threat_actors']}")
    console.print(f"\n[bold]BLUF:[/bold]")
    console.print(f"  {report['executive_summary']['bluf'][:300]}")

    rid = save_report(report)
    console.print(f"\n[dim]Saved to DB as report #{rid}[/dim]")

    if pdf:
        with console.status("[cyan]Generating PDF...[/cyan]"):
            pdf_path = generate_pdf(report, output or None)
        console.print(f"[green]📄 PDF saved: {pdf_path}[/green]")
