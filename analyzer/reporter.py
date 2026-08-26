from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

def print_audit_report(file_path, issues, metrics, total_lines):
    console.print(f"\n[bold cyan][*] analyzing target: {file_path}[/bold cyan]")
    
    # print metrics summary panel
    metrics_text = (
        f"total lines: [bold green]{total_lines}[/bold green] | "
        f"functions: [bold green]{metrics['functions']}[/bold green] | "
        f"classes: [bold green]{metrics['classes']}[/bold green] | "
        f"imports: [bold green]{metrics['imports']}[/bold green]"
    )
    console.print(Panel(metrics_text, title="code metrics", border_style="cyan"))

    if not issues:
        console.print(Panel("[green]✨ clean code! no security issues found.[/green]", title="audit report", border_style="green"))
    else:
        table = Table(title="Security & Code Quality Audit Report", show_header=True, header_style="bold magenta")
        table.add_column("Line", style="cyan", justify="center", width=8)
        table.add_column("Severity", style="bold", width=15)
        table.add_column("Description / Issue", style="yellow")

        for issue in issues:
            table.add_row(str(issue['line']), issue['severity'], issue['message'])

        console.print(table)
        console.print(f"\n[bold red][!] audit complete. found {len(issues)} issue(s) to fix.[/bold red]")