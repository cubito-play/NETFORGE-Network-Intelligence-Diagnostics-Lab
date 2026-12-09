"""Shared Rich formatting helpers."""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


def success(message: str) -> None:
    console.print(f"[bold green]SUCCESS[/bold green]  {message}")


def warning(message: str) -> None:
    console.print(f"[bold yellow]WARNING[/bold yellow]  {message}")


def error(message: str) -> None:
    console.print(f"[bold red]ERROR[/bold red]  {message}")


def info(message: str) -> None:
    console.print(f"[bold cyan]INFO[/bold cyan]  {message}")


def machine_table(values: dict[str, object]) -> Table:
    table = Table(title="Machine Summary", show_header=True)
    table.add_column("Property", style="cyan")
    table.add_column("Value", style="white")
    labels = {
        "os_name": "Operating system",
        "os_release": "Release",
        "os_version": "Build",
        "architecture": "Architecture",
        "hostname": "Hostname",
        "python_version": "Python",
        "cpu_count": "Logical CPUs",
        "memory_gib": "Memory",
        "administrator": "Administrator",
    }
    for key, label in labels.items():
        value = values[key]
        if key == "memory_gib":
            value = f"{value} GiB"
        elif key == "administrator":
            value = "Yes" if value else "No"
        table.add_row(label, str(value))
    return table


def not_implemented_panel(module: str) -> Panel:
    return Panel(
        f"[yellow]{module}[/yellow] is part of a future development phase.",
        title="Phase Status",
        border_style="yellow",
    )
