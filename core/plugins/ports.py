# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Check that only expected TCP ports are reachable on the target."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Tuple

from ..http_client import tcp_open
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO

# Risk level by port family:
#   "danger"     — should almost never be exposed publicly
#   "attention"  — legitimate in some topologies but worth flagging
#   "normal"     — expected for a public web endpoint
COMMON_PORTS: Dict[int, Tuple[str, str]] = {
    21: ("FTP", "danger"),
    22: ("SSH", "attention"),
    23: ("Telnet", "danger"),
    25: ("SMTP", "attention"),
    53: ("DNS", "normal"),
    80: ("HTTP", "normal"),
    110: ("POP3", "attention"),
    143: ("IMAP", "attention"),
    443: ("HTTPS", "normal"),
    465: ("SMTPS", "normal"),
    587: ("Submission", "normal"),
    993: ("IMAPS", "normal"),
    995: ("POP3S", "normal"),
    2049: ("NFS", "danger"),
    3306: ("MySQL", "danger"),
    3389: ("RDP", "danger"),
    5432: ("PostgreSQL", "danger"),
    5900: ("VNC", "danger"),
    6379: ("Redis", "danger"),
    8080: ("HTTP-Alt", "attention"),
    8443: ("HTTPS-Alt", "attention"),
    9090: ("Admin", "danger"),
    9200: ("Elasticsearch", "danger"),
    11211: ("Memcached", "danger"),
    27017: ("MongoDB", "danger"),
}


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    parallelism = max(4, ctx.workers * 2)
    open_ports: list[int] = []

    with ThreadPoolExecutor(max_workers=parallelism) as pool:
        futures = {
            pool.submit(tcp_open, domain, port, 2.0): port for port in COMMON_PORTS
        }
        for future in as_completed(futures):
            if future.result():
                open_ports.append(futures[future])

    for port in sorted(open_ports):
        service_name, risk = COMMON_PORTS[port]
        check_name = f"Port {port} ({service_name})"
        if risk == "danger":
            io.fail(f"Port {port} ({service_name}) open")
            result.add("Ports", check_name, "fail", "Open - high risk", 0, 5)
        elif risk == "attention":
            io.warn(f"Port {port} ({service_name}) open")
            result.add("Ports", check_name, "warn", "Open", 3, 5)
        else:
            io.ok(f"Port {port} ({service_name}) open")
            result.add("Ports", check_name, "ok", "Open (expected)", 5, 5)


PLUGIN = Plugin(
    name="ports",
    title="Open ports",
    run=run,
    description="Check the exposure of common TCP ports.",
    requires_dns=True,
    weight=100,
    tags=("network",),
)
