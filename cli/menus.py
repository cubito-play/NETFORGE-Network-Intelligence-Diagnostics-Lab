"""Interactive menu support."""

from rich.prompt import Prompt

from cli.formatting import console


def choose_action() -> str:
    console.print("\n[bold]Available actions[/bold]")
    console.print("  1. System information")
    console.print("  2. Help")
    console.print("  0. Exit")
    return Prompt.ask("Select", choices=["1", "2", "0"], default="1")
