"""NETFORGE ASCII banner."""

from rich.text import Text

BANNER = r"""
 _   _ _____ _____ _____ ____  _____ _____
| \ | | ____|_   _|  ___/ ___||  ___|  ___|
|  \| |  _|   | | | |_ | |  _ | |_  | |_
| |\  | |___  | | |  _|| |_| ||  _| |  _|
|_| \_|_____| |_| |_|   \____||_|   |_|
"""


def make_banner(version: str) -> Text:
    text = Text(BANNER)
    text.stylize("bold cyan")
    text.append(f"\n  Network Intelligence & Diagnostics Lab  v{version}", style="bold white")
    return text
