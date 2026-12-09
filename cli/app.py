"""NETFORGE Typer application assembly."""

import typer

from cli.commands import (
    connections_app,
    diagnostics_app,
    dns_app,
    alerts_app,
    ip_app,
    monitor_app,
    network_app,
    report_app,
    register_commands,
    router_app,
    system_app,
    traffic_app,
)
from core.engine import NetforgeEngine


app = typer.Typer(
    name="netforge",
    help="NETFORGE — Network Intelligence & Diagnostics Lab",
    no_args_is_help=False,
    add_completion=False,
)
engine = NetforgeEngine()

app.add_typer(system_app, name="system")
app.add_typer(network_app, name="network")
app.add_typer(dns_app, name="dns")
app.add_typer(ip_app, name="ip")
app.add_typer(connections_app, name="connections")
app.add_typer(router_app, name="router")
app.add_typer(traffic_app, name="traffic")
app.add_typer(monitor_app, name="monitor")
app.add_typer(alerts_app, name="alerts")
app.add_typer(diagnostics_app, name="diagnostics")
app.add_typer(report_app, name="report")
register_commands(app, engine)
