"""
V Hunt — Mutation Engine CLI Commands
Adds `vhunt mutate` command group to the existing CLI.
Import and register this in cli/main.py.
"""
import sys
import os
import json
import click
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.tree import Tree
from rich.text import Text
from rich import box

console = Console()

# ── Color map ─────────────────────────────────────────────────────────────────
LEVEL_STYLE = {
    "CRITICAL": "bold red",
    "HIGH":     "red",
    "MEDIUM":   "yellow",
    "LOW":      "green",
}

NOVELTY_COLOR = {
    "never-seen-in-wild": "bold magenta",
    "rare":               "bold red",
    "uncommon":           "yellow",
    "common":             "dim",
}

STRATEGY_ICONS = {
    "phase_swap":          "⇄",
    "tool_upgrade":        "↑",
    "chain_extension":     "⊕",
    "living_off_the_land": "⬡",
    "fileless":            "⬢",
    "supply_chain":        "◈",
    "ai_augmented":        "✦",
    "sector_adapted":      "◎",
    "combined_threat":     "⊗",
    "zero_day_chain":      "⚡",
    "counter_forensics":   "◉",
    "multi_vector":        "⊞",
}


@click.group("mutate")
def mutate_group():
    """Single-pattern mutation engine — generate never-seen attack variants."""
    pass


# ── vhunt mutate run ──────────────────────────────────────────────────────────
@mutate_group.command("run")
@click.option("--input", "-i", "raw_input", required=True,
              help="Seed attack: CVE ID, campaign name, TTP chain, actor, or free-text description")
@click.option("--type", "seed_type", default="auto",
              type=click.Choice(["auto","campaign","malware","cve","ttp_chain","threat_actor","custom"]),
              help="Type of seed input (auto-detects if omitted)")
@click.option("--variants", "-n", default=10, show_default=True,
              help="Total number of variants to generate (1–20)")
@click.option("--strategy", "-s", multiple=True,
              help="Mutation strategies to apply (repeat for multiple). Default: all 12 strategies")
@click.option("--sector", default=None, help="Focus variants on a specific industry sector")
@click.option("--region", default=None, help="Focus variants on a specific region")
@click.option("--min-novelty", default="uncommon",
              type=click.Choice(["common","uncommon","rare","never-seen-in-wild"]),
              help="Minimum novelty level for generated variants")
@click.option("--no-alts", is_flag=True, default=False,
              help="Skip phase alternative enumeration (faster but less grounded)")
@click.option("--json", "output_json", is_flag=True, help="Output full result as JSON")
@click.option("--save", default=None, help="Save results to a JSON file")
def mutate_run(raw_input, seed_type, variants, strategy, sector, region,
               min_novelty, no_alts, output_json, save):
    """
    Run the full mutation pipeline on a single attack pattern.

    Examples:\n
      vhunt mutate run -i "CVE-2021-44228"\n
      vhunt mutate run -i "APT28" --variants 12 --sector Finance\n
      vhunt mutate run -i "T1566.001, T1059.001, T1071.001" --type ttp_chain\n
      vhunt mutate run -i "LockBit ransomware" -n 8 -s fileless -s ai_augmented\n
      vhunt mutate run -i "SolarWinds SUNBURST supply chain attack" --min-novelty rare
    """
    from core.config import init_db
    init_db()
    from modules.mutation_engine import (
        run_full_mutation, MUTATION_STRATEGIES, init_mutation_tables
    )
    init_mutation_tables()

    console.print()
    console.print(Panel(
        f"[bold cyan]V Hunt Mutation Engine[/bold cyan]\n\n"
        f"  [dim]Seed Input:[/dim]  [bold white]{raw_input}[/bold white]\n"
        f"  [dim]Type:[/dim]        [bold]{seed_type}[/bold]\n"
        f"  [dim]Variants:[/dim]    [bold]{variants}[/bold]\n"
        f"  [dim]Sector:[/dim]      [bold]{sector or 'Any'}[/bold]\n"
        f"  [dim]Region:[/dim]      [bold]{region or 'Any'}[/bold]\n"
        f"  [dim]Min Novelty:[/dim] [bold yellow]{min_novelty}[/bold yellow]",
        title="[bold]⬡ Single Pattern → Never-Seen Variants[/bold]",
        border_style="cyan",
    ))
    console.print()

    strategies_list = list(strategy) if strategy else None
    steps_done = {}

    def progress_cb(step, msg):
        steps_done[step] = msg
        icons = {1: "[cyan]①[/cyan]", 2: "[cyan]②[/cyan]", 3: "[cyan]③[/cyan]"}
        console.print(f"  {icons.get(step, '•')} {msg}")

    with console.status("[cyan]Running mutation pipeline...[/cyan]", spinner="dots"):
        result = run_full_mutation(
            raw_input       = raw_input,
            seed_type       = seed_type,
            num_variants    = min(variants, 20),
            strategies      = strategies_list,
            target_sector   = sector,
            target_region   = region,
            min_novelty     = min_novelty,
            enumerate_alts  = not no_alts,
            progress_cb     = progress_cb,
        )

    if output_json:
        console.print_json(json.dumps(result, indent=2, default=str))
        return

    if save:
        with open(save, "w") as f:
            json.dump(result, f, indent=2, default=str)
        console.print(f"\n[green]✓ Full results saved to: {save}[/green]")

    _render_full_result(result)


def _render_full_result(result: dict):
    """Render the full mutation result to the terminal."""
    seed  = result.get("seed", {})
    tree  = result.get("tree", {})
    variants = tree.get("variants", [])
    valid    = [v for v in variants if "error" not in v]

    # ── Summary banner ────────────────────────────────────────────────────────
    console.print()
    console.print(Panel(
        f"[bold green]✓ Mutation Complete[/bold green]\n\n"
        f"  Seed:      [cyan]{seed.get('name', '')}[/cyan]\n"
        f"  Seed ID:   [dim]{seed.get('seed_id', '')}[/dim]\n"
        f"  Tree ID:   [dim]{tree.get('tree_id', '')}[/dim]\n"
        f"  Phases:    [bold]{len(seed.get('phases', []))}[/bold] original phases parsed\n"
        f"  Variants:  [bold green]{len(valid)}[/bold green] novel attack variants generated\n"
        f"  Strategies:[bold]{', '.join(tree.get('strategies_used', [])[:4])}{'...' if len(tree.get('strategies_used',[]))>4 else ''}[/bold]",
        border_style="green",
        title="[bold]Mutation Results[/bold]",
    ))

    # ── Seed attack summary ───────────────────────────────────────────────────
    console.print(f"\n[bold cyan]SEED ATTACK — {seed.get('name', '')}[/bold cyan]")
    console.print(f"[dim]{seed.get('description', '')}[/dim]\n")

    if seed.get("phases"):
        phase_table = Table(box=box.SIMPLE, show_header=True, header_style="dim")
        phase_table.add_column("Phase", style="dim", width=22)
        phase_table.add_column("Technique ID", style="cyan", width=14)
        phase_table.add_column("Technique Name", style="white", width=35)
        for ph in seed["phases"]:
            phase_table.add_row(
                ph.get("phase", ""),
                ph.get("technique_id", ""),
                ph.get("technique_name", ""),
            )
        console.print(phase_table)

    # ── Variant ranking table ─────────────────────────────────────────────────
    console.print(f"\n[bold]Top {len(valid)} Variants — Ranked by Score[/bold]\n")

    rank_table = Table(box=box.ROUNDED, show_lines=False)
    rank_table.add_column("#",         width=4,  style="dim")
    rank_table.add_column("Variant ID",width=14, style="cyan")
    rank_table.add_column("Title",     width=42)
    rank_table.add_column("Strategy",  width=22, style="dim")
    rank_table.add_column("Threat",    width=10)
    rank_table.add_column("Score",     width=7,  justify="right")
    rank_table.add_column("Novelty",   width=8,  justify="right")
    rank_table.add_column("Danger",    width=7,  justify="right")

    for i, v in enumerate(valid, 1):
        level = v.get("threat_level", "MEDIUM")
        icon  = STRATEGY_ICONS.get(v.get("mutation_type", ""), "•")
        rank_table.add_row(
            str(i),
            v.get("variant_id", ""),
            v.get("title", "")[:40],
            f"{icon} {v.get('mutation_type', '')}",
            f"[{LEVEL_STYLE.get(level,'white')}]{level}[/{LEVEL_STYLE.get(level,'white')}]",
            f"[bold]{v.get('combined_score', 0)}[/bold]",
            str(v.get("novelty_score", 0)),
            str(v.get("danger_score", 0)),
        )

    console.print(rank_table)

    # ── Top 3 variants detailed ───────────────────────────────────────────────
    console.print(f"\n[bold cyan]Top 3 Variants — Detailed View[/bold cyan]")
    for v in valid[:3]:
        _render_variant_card(v)

    # ── Hint ──────────────────────────────────────────────────────────────────
    console.print(f"\n[dim]View any variant:  [bold]vhunt mutate show --id <VARIANT_ID>[/bold][/dim]")
    console.print(f"[dim]View full tree:     [bold]vhunt mutate tree --id {tree.get('tree_id', '')}[/bold][/dim]")
    console.print(f"[dim]Mutate a variant:   [bold]vhunt mutate deeper --id <VARIANT_ID>[/bold][/dim]\n")


def _render_variant_card(v: dict):
    level = v.get("threat_level", "MEDIUM")
    style = LEVEL_STYLE.get(level, "white")
    icon  = STRATEGY_ICONS.get(v.get("mutation_type", ""), "•")

    # Phase breakdown
    phases = v.get("phases", [])
    if isinstance(phases, str):
        try:
            phases = json.loads(phases)
        except Exception:
            phases = []

    phase_lines = ""
    for ph in phases:
        if isinstance(ph, dict):
            changed = "[yellow]✎[/yellow]" if ph.get("changed_from_seed") else "[dim]=[/dim]"
            phase_lines += (
                f"  {changed} [{ph.get('phase',''):22}] "
                f"[cyan]{ph.get('technique_id',''):12}[/cyan] "
                f"{ph.get('technique_name','')[:35]}\n"
            )

    # What changed
    changes = v.get("what_changed", [])
    if isinstance(changes, str):
        try: changes = json.loads(changes)
        except Exception: changes = [changes]
    change_lines = "\n".join(f"  [yellow]▸[/yellow] {c}" for c in changes[:4])

    # Defensive actions
    defenses = v.get("defensive_actions", [])
    if isinstance(defenses, str):
        try: defenses = json.loads(defenses)
        except Exception: defenses = [defenses]
    defense_lines = "\n".join(f"  [green]▶[/green] {d}" for d in defenses[:3])

    content = (
        f"[{style}]{level}[/{style}]  "
        f"[dim]Strategy:[/dim] {icon} {v.get('mutation_type', '')}  "
        f"[dim]Score:[/dim] [bold]{v.get('combined_score', 0)}[/bold]  "
        f"[dim]Novelty:[/dim] {v.get('novelty_score', 0)}  "
        f"[dim]Danger:[/dim] {v.get('danger_score', 0)}\n\n"
        f"[bold white]{v.get('summary', '')}[/bold white]\n\n"
        f"[bold]Attack Chain:[/bold]\n{phase_lines}\n"
        f"[bold]Never-Seen Combination:[/bold]\n"
        f"  [magenta]{v.get('never_seen_combo', 'N/A')}[/magenta]\n\n"
        f"[bold]What Changed vs Seed:[/bold]\n{change_lines}\n\n"
        f"[bold]Why Dangerous:[/bold]\n  {v.get('why_dangerous', '')[:200]}\n\n"
        f"[bold]Defensive Actions:[/bold]\n{defense_lines}"
    )

    console.print(Panel(
        content,
        title=f"[bold]{v.get('variant_id', '')}  {v.get('title', '')}[/bold]",
        border_style={"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow"}.get(level, "white"),
    ))
    console.print()


# ── vhunt mutate show ─────────────────────────────────────────────────────────
@mutate_group.command("show")
@click.option("--id", "variant_id", required=True, help="Variant ID (MV-XXXXXXXX)")
@click.option("--json", "output_json", is_flag=True, help="Output as JSON")
def mutate_show(variant_id, output_json):
    """Show full details of a specific mutation variant."""
    from core.config import init_db
    init_db()
    from modules.mutation_engine import get_variant, init_mutation_tables
    init_mutation_tables()

    v = get_variant(variant_id)
    if not v:
        console.print(f"[red]Variant {variant_id} not found.[/red]")
        return

    if output_json:
        console.print_json(json.dumps(v, indent=2, default=str))
        return

    _render_variant_card(v)

    # Full phase breakdown
    phases = v.get("phases", [])
    if phases:
        console.print("[bold cyan]Full Phase Breakdown:[/bold cyan]")
        for ph in phases:
            if not isinstance(ph, dict):
                continue
            changed = "[yellow]CHANGED[/yellow]" if ph.get("changed_from_seed") else "[dim]same[/dim]"
            console.print(Panel(
                f"[bold]{ph.get('technique_id', '')} — {ph.get('technique_name', '')}[/bold]  {changed}\n\n"
                f"{ph.get('description', '')}\n\n"
                f"[dim]Change Reason:[/dim] {ph.get('change_reason', 'N/A')}\n"
                f"[dim]Tools:[/dim] {', '.join(ph.get('tools', []))}\n"
                f"[dim]Detection Gaps:[/dim] {', '.join(ph.get('detection_gaps', []))}",
                title=f"[dim]{ph.get('phase', '').upper()}[/dim]",
                border_style="dim",
            ))

    # IOCs to watch
    iocs = v.get("iocs_to_watch", {})
    if isinstance(iocs, str):
        try: iocs = json.loads(iocs)
        except Exception: iocs = {}
    if iocs:
        console.print("[bold cyan]IOCs to Watch:[/bold cyan]")
        for category, items in iocs.items():
            if items:
                console.print(f"  [bold]{category}:[/bold]")
                for item in items:
                    console.print(f"    • {item}")

    # Reasoning
    if v.get("reasoning"):
        console.print(Panel(
            v["reasoning"],
            title="[bold dim]AI Reasoning[/bold dim]",
            border_style="dim",
        ))


# ── vhunt mutate tree ─────────────────────────────────────────────────────────
@mutate_group.command("tree")
@click.option("--id", "tree_id", required=True, help="Tree ID (TREE-XXXXXXXX)")
@click.option("--json", "output_json", is_flag=True, help="Output as JSON")
def mutate_tree(tree_id, output_json):
    """View all variants in a mutation tree."""
    from core.config import init_db
    init_db()
    from modules.mutation_engine import get_tree, init_mutation_tables
    init_mutation_tables()

    tree = get_tree(tree_id)
    if not tree:
        console.print(f"[red]Tree {tree_id} not found.[/red]")
        return

    if output_json:
        console.print_json(json.dumps(tree, indent=2, default=str))
        return

    variants = tree.get("variants", [])
    console.print(f"\n[bold cyan]Mutation Tree: {tree_id}[/bold cyan]")
    console.print(f"  [dim]Seed:[/dim]    {tree.get('seed_id', '')}")
    console.print(f"  [dim]Variants:[/dim] {len(variants)}")
    console.print(f"  [dim]Generated:[/dim] {str(tree.get('generated_at', ''))[:19]}\n")

    t = Table(box=box.ROUNDED)
    t.add_column("Rank", width=5, style="dim")
    t.add_column("Variant ID", width=14, style="cyan")
    t.add_column("Title", width=44)
    t.add_column("Strategy", width=22, style="dim")
    t.add_column("Level", width=10)
    t.add_column("Score", width=7, justify="right", style="bold")
    t.add_column("Novelty", width=8, justify="right")
    t.add_column("Danger", width=7, justify="right")

    for i, v in enumerate(variants, 1):
        level = v.get("threat_level", "MEDIUM")
        icon  = STRATEGY_ICONS.get(v.get("mutation_type", ""), "•")
        t.add_row(
            str(i),
            v.get("variant_id", ""),
            v.get("title", "")[:42],
            f"{icon} {v.get('mutation_type', '')}",
            f"[{LEVEL_STYLE.get(level,'white')}]{level}[/{LEVEL_STYLE.get(level,'white')}]",
            str(v.get("combined_score", 0)),
            str(v.get("novelty_score", 0)),
            str(v.get("danger_score", 0)),
        )
    console.print(t)
    console.print(f"\n[dim]View variant details: vhunt mutate show --id <VARIANT_ID>[/dim]\n")


# ── vhunt mutate list ─────────────────────────────────────────────────────────
@mutate_group.command("list")
@click.option("--top", default=20, help="Show top N variants by score")
def mutate_list(top):
    """List top-scoring variants across all mutation trees."""
    from core.config import init_db
    init_db()
    from modules.mutation_engine import get_top_variants, init_mutation_tables
    init_mutation_tables()

    variants = get_top_variants(top)
    if not variants:
        console.print("[yellow]No variants found. Run: vhunt mutate run -i <attack>[/yellow]")
        return

    t = Table(title=f"Top {len(variants)} Mutation Variants", box=box.ROUNDED)
    t.add_column("Score", width=7, justify="right", style="bold")
    t.add_column("Variant ID", width=14, style="cyan")
    t.add_column("Title", width=40)
    t.add_column("Seed", width=28, style="dim")
    t.add_column("Strategy", width=20, style="dim")
    t.add_column("Level", width=10)
    t.add_column("Novelty", width=8, justify="right")

    for v in variants:
        level = v.get("threat_level", "MEDIUM")
        icon  = STRATEGY_ICONS.get(v.get("mutation_type", ""), "•")
        t.add_row(
            str(v.get("combined_score", 0)),
            v.get("variant_id", ""),
            v.get("title", "")[:38],
            v.get("seed_name", "")[:26],
            f"{icon} {v.get('mutation_type', '')}",
            f"[{LEVEL_STYLE.get(level,'white')}]{level}[/{LEVEL_STYLE.get(level,'white')}]",
            str(v.get("novelty_score", 0)),
        )
    console.print(t)


# ── vhunt mutate seeds ────────────────────────────────────────────────────────
@mutate_group.command("seeds")
def mutate_seeds():
    """List all seed attacks that have been analyzed."""
    from core.config import init_db
    init_db()
    from modules.mutation_engine import get_all_seeds, get_all_trees_for_seed, init_mutation_tables
    init_mutation_tables()

    seeds = get_all_seeds()
    if not seeds:
        console.print("[yellow]No seeds yet. Run: vhunt mutate run -i <attack>[/yellow]")
        return

    t = Table(title="Mutation Seeds", box=box.ROUNDED)
    t.add_column("Seed ID", style="cyan", width=16)
    t.add_column("Name", width=40)
    t.add_column("Type", width=14, style="dim")
    t.add_column("Phases", width=7, justify="right")
    t.add_column("Trees", width=6, justify="right")
    t.add_column("Created", width=12, style="dim")

    for s in seeds:
        try:
            phase_count = len(json.loads(s.get("phases", "[]")))
        except Exception:
            phase_count = 0
        trees = get_all_trees_for_seed(s.get("seed_id", ""))
        t.add_row(
            s.get("seed_id", ""),
            s.get("name", "")[:38],
            s.get("seed_type", ""),
            str(phase_count),
            str(len(trees)),
            str(s.get("created_at", ""))[:10],
        )
    console.print(t)
    console.print(f"\n[dim]Run trees for a seed: vhunt mutate tree --id <TREE_ID>[/dim]\n")


# ── vhunt mutate deeper ───────────────────────────────────────────────────────
@mutate_group.command("deeper")
@click.option("--id", "variant_id", required=True, help="Variant ID to mutate further")
@click.option("--strategy", "-s", default="counter_forensics",
              type=click.Choice(list({"phase_swap","tool_upgrade","chain_extension",
                                      "living_off_the_land","fileless","supply_chain",
                                      "ai_augmented","sector_adapted","combined_threat",
                                      "zero_day_chain","counter_forensics","multi_vector"})),
              help="Mutation strategy for second-generation variants")
def mutate_deeper(variant_id, strategy):
    """
    Second-generation mutation: take an existing variant and mutate it further.
    Creates a depth-2 branch of the mutation tree.
    """
    from core.config import init_db
    init_db()
    from modules.mutation_engine import mutate_variant, init_mutation_tables
    init_mutation_tables()

    console.print(f"\n[cyan]Generating second-generation variants from {variant_id}...[/cyan]\n")

    with console.status("[cyan]Running depth-2 mutation...[/cyan]", spinner="dots"):
        result = mutate_variant(variant_id, strategy)

    if "error" in result:
        console.print(f"[red]Error: {result['error']}[/red]")
        return

    variants = [v for v in result.get("variants", []) if "error" not in v]
    console.print(f"[green]✓ Generated {len(variants)} second-generation variants[/green]\n")

    for v in variants:
        _render_variant_card(v)


# ── vhunt mutate stats ────────────────────────────────────────────────────────
@mutate_group.command("stats")
def mutate_stats():
    """Show mutation engine statistics."""
    from core.config import init_db
    init_db()
    from modules.mutation_engine import mutation_stats, init_mutation_tables
    init_mutation_tables()

    stats = mutation_stats()
    console.print(Panel(
        f"  [dim]Seeds analyzed:[/dim]       [bold cyan]{stats.get('seeds', 0)}[/bold cyan]\n"
        f"  [dim]Mutation trees:[/dim]       [bold cyan]{stats.get('trees', 0)}[/bold cyan]\n"
        f"  [dim]Total variants:[/dim]       [bold green]{stats.get('variants', 0)}[/bold green]\n"
        f"  [dim]High-novelty (≥80):[/dim]   [bold magenta]{stats.get('high_novelty', 0)}[/bold magenta]\n"
        f"  [dim]Average score:[/dim]        [bold]{stats.get('avg_score', 0)}[/bold] / 100\n"
        f"  [dim]Top score:[/dim]            [bold yellow]{stats.get('top_score', 0)}[/bold yellow] / 100",
        title="[bold]V Hunt — Mutation Engine Statistics[/bold]",
        border_style="cyan",
    ))


# ── vhunt mutate strategies ───────────────────────────────────────────────────
@mutate_group.command("strategies")
def mutate_strategies():
    """List all 12 mutation strategies with descriptions."""
    from modules.mutation_engine import MUTATION_STRATEGIES
    t = Table(title="V Hunt Mutation Strategies", box=box.ROUNDED)
    t.add_column("Icon", width=5)
    t.add_column("Key", style="cyan", width=22)
    t.add_column("Name", style="bold", width=28)
    t.add_column("Description", width=55)
    for key, s in MUTATION_STRATEGIES.items():
        t.add_row(
            STRATEGY_ICONS.get(key, "•"),
            key,
            s["name"],
            s["description"],
        )
    console.print(t)
    console.print(f"\n[dim]Use: vhunt mutate run -i <attack> -s <key> -s <key> ...[/dim]\n")
