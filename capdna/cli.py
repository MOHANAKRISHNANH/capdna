"""
CapDNA CLI — main entry point for all commands.

Commands:
  capdna analyze .          → generate capability profile (dna.json)
  capdna diff old new       → compare two profiles
  capdna policy validate    → validate a policy file
  capdna enforce            → apply policy to current profile
  capdna history            → show capability timeline via git
"""

import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from capdna.engines.capability_engine import analyze_repository
from capdna.engines.dna_generator import generate_dna, load_dna
from capdna.engines.drift_engine import compare_profiles
from capdna.engines.policy_engine import load_policy, validate_policy_file, enforce

console = Console()

# Risk level → terminal color mapping
RISK_COLORS = {"high": "red", "medium": "yellow", "low": "green", "none": "dim"}


@click.group()
@click.version_option(version="0.1.0", prog_name="capdna")
def main():
    """CapDNA — Capability DNA for software repositories."""
    pass


# ─────────────────────────────────────────────────────────────
# capdna analyze <path>
# ─────────────────────────────────────────────────────────────
@main.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--output", "-o", default="dna.json", help="Output file path")
@click.option("--json-only", is_flag=True, help="Print JSON output only (for piping)")
def analyze(path: str, output: str, json_only: bool):
    """Analyze a repository and generate its capability profile (dna.json)."""

    if not json_only:
        console.print(f"\n[bold]Analyzing[/bold] [cyan]{path}[/cyan]...\n")

    result = analyze_repository(path)
    dna = generate_dna(result, output_path=output)

    if json_only:
        click.echo(json.dumps(dna, indent=2))
        return

    # ── Summary panel ──────────────────────────────────────
    risk = dna["summary"]["risk_level"]
    risk_color = RISK_COLORS.get(risk, "white")

    console.print(Panel(
        f"[bold]Fingerprint:[/bold] {dna['fingerprint']}\n"
        f"[bold]Languages:[/bold]   {', '.join(dna['languages']) or 'none detected'}\n"
        f"[bold]Files scanned:[/bold] {dna['files_analyzed']}\n"
        f"[bold]Risk level:[/bold]  [{risk_color}]{risk.upper()}[/{risk_color}]",
        title="[bold green]Capability Profile[/bold green]",
        expand=False,
    ))

    # ── Capability table ────────────────────────────────────
    if dna["capabilities"]:
        table = Table(box=box.SIMPLE, show_header=True, header_style="bold")
        table.add_column("Capability", style="cyan")
        table.add_column("Evidence count", justify="right")
        table.add_column("First seen in", style="dim")

        for cap in dna["capabilities"]:
            entries = dna["capability_graph"].get(cap, [])
            first_file = entries[0]["file"] if entries else "—"
            table.add_row(cap, str(len(entries)), first_file)

        console.print(table)
    else:
        console.print("[dim]No capabilities detected.[/dim]\n")

    console.print(f"[green]✓[/green] Saved to [bold]{output}[/bold]\n")


# ─────────────────────────────────────────────────────────────
# capdna diff <old.json> <new.json>
# ─────────────────────────────────────────────────────────────
@main.command()
@click.argument("old_path", type=click.Path(exists=True))
@click.argument("new_path", type=click.Path(exists=True))
@click.option("--json-only", is_flag=True, help="Print JSON output only")
def diff(old_path: str, new_path: str, json_only: bool):
    """Compare two capability profiles and show what changed."""

    old_dna = load_dna(old_path)
    new_dna = load_dna(new_path)
    report = compare_profiles(old_dna, new_dna)

    if json_only:
        click.echo(json.dumps(report, indent=2))
        return

    # ── Verdict panel ───────────────────────────────────────
    verdict = report["verdict"]
    verdict_color = "red" if verdict == "DRIFT_DETECTED" else "green"

    console.print(Panel(
        f"[bold]Verdict:[/bold] [{verdict_color}]{verdict}[/{verdict_color}]\n"
        f"[bold]Summary:[/bold] {report['summary']}\n"
        f"[bold]Risk score:[/bold] {report['risk_score']} "
        f"([{RISK_COLORS.get(report['risk_level'], 'white')}]{report['risk_level'].upper()}[/{RISK_COLORS.get(report['risk_level'], 'white')}])",
        title="[bold]Capability Diff[/bold]",
        expand=False,
    ))

    # ── Added / removed lists ───────────────────────────────
    if report["added_capabilities"]:
        console.print("[bold red]+ Added capabilities:[/bold red]")
        for cap in report["added_capabilities"]:
            console.print(f"  [red]+ {cap}[/red]")

    if report["removed_capabilities"]:
        console.print("[bold green]- Removed capabilities:[/bold green]")
        for cap in report["removed_capabilities"]:
            console.print(f"  [green]- {cap}[/green]")

    if report["unchanged_capabilities"]:
        console.print("[dim]  Unchanged: " +
                      ", ".join(report["unchanged_capabilities"]) + "[/dim]")

    console.print()


# ─────────────────────────────────────────────────────────────
# capdna policy validate [policy-file]
# ─────────────────────────────────────────────────────────────
@main.command("policy")
@click.argument("subcommand", type=click.Choice(["validate"]))
@click.option("--file", "-f", "policy_file", default="capdna-policy.json",
              help="Path to policy file")
def policy(subcommand: str, policy_file: str):
    """Validate a policy file. Usage: capdna policy validate"""

    if subcommand == "validate":
        p = load_policy(policy_file)
        errors = validate_policy_file(p)

        if errors:
            console.print("[bold red]Policy validation FAILED:[/bold red]")
            for err in errors:
                console.print(f"  [red]✗ {err}[/red]")
            sys.exit(1)
        else:
            console.print(f"[green]✓ Policy file [bold]{policy_file}[/bold] is valid.[/green]")
            console.print(f"  Mode: [bold]{p.get('mode', 'warn')}[/bold]")
            denied = p.get("denied_capabilities", [])
            if denied:
                console.print(f"  Denied capabilities: {', '.join(denied)}")


# ─────────────────────────────────────────────────────────────
# capdna enforce
# ─────────────────────────────────────────────────────────────
@main.command()
@click.option("--dna", "dna_file", default="dna.json",
              help="Path to dna.json profile")
@click.option("--policy", "policy_file", default="capdna-policy.json",
              help="Path to policy file")
@click.option("--json-only", is_flag=True, help="Print JSON result only")
def enforce_cmd(dna_file: str, policy_file: str, json_only: bool):
    """Apply policy checks to a capability profile."""

    if not Path(dna_file).exists():
        console.print(f"[red]Error: {dna_file} not found. Run 'capdna analyze .' first.[/red]")
        sys.exit(1)

    dna = load_dna(dna_file)
    pol = load_policy(policy_file)
    result = enforce(dna, pol)

    if json_only:
        click.echo(json.dumps(result, indent=2))
        # Exit code 1 on failure
        sys.exit(0 if result["passed"] else 1)

    verdict = result["verdict"]
    verdict_color = "green" if result["passed"] else "red"

    console.print(Panel(
        f"[bold]Verdict:[/bold] [{verdict_color}]{verdict}[/{verdict_color}]\n"
        f"[bold]Mode:[/bold]    {result['mode']}\n"
        f"[bold]Risk:[/bold]    {result['risk_level'].upper()}",
        title="[bold]Policy Enforcement[/bold]",
        expand=False,
    ))

    for v in result["violations"]:
        console.print(f"  [red]✗ {v['message']}[/red]")

    for w in result["warnings"]:
        console.print(f"  [yellow]⚠ {w['message']}[/yellow]")

    if result["passed"] and not result["warnings"]:
        console.print("[green]✓ All policy checks passed.[/green]\n")

    sys.exit(0 if result["passed"] else 1)


# Alias for CLI mapping (setup.py entry point points to 'main')
enforce_cmd.name = "enforce"
main.add_command(enforce_cmd, "enforce")


# ─────────────────────────────────────────────────────────────
# capdna history
# ─────────────────────────────────────────────────────────────
@main.command()
@click.option("--limit", "-n", default=10, help="Number of commits to show")
def history(limit: int):
    """Show the capability timeline across Git commits."""

    try:
        import git
        repo = git.Repo(".", search_parent_directories=True)
    except Exception:
        console.print("[red]Not a git repository or git not available.[/red]")
        sys.exit(1)

    console.print(f"\n[bold]Capability timeline[/bold] (last {limit} commits)\n")

    table = Table(box=box.SIMPLE, show_header=True, header_style="bold")
    table.add_column("Commit", style="cyan", width=10)
    table.add_column("Author", width=20)
    table.add_column("Date", width=12)
    table.add_column("Message", width=40)

    commits = list(repo.iter_commits(max_count=limit))
    for commit in commits:
        short_sha = commit.hexsha[:7]
        author = commit.author.name[:20] if commit.author.name else "unknown"
        date = commit.committed_datetime.strftime("%Y-%m-%d")
        message = commit.message.strip().splitlines()[0][:40]
        table.add_row(short_sha, author, date, message)

    console.print(table)
    console.print(
        "[dim]Tip: Run 'capdna analyze' after each commit and store dna.json in git "
        "to track capability changes over time.[/dim]\n"
    )