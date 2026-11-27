import asyncio
import re

import nmap
from nicegui import ui

# Scan profiles: label shown in the dropdown -> Nmap arguments
SCAN_PROFILES = {
    "Default: service versions + default scripts (-sV -sC)": "-sV -sC",
    "Service versions only (-sV)": "-sV",
    "Fast: top 100 ports (-F)": "-F",
}

# Single hostname or IPv4 address only; can't start with "-" so it can't be
# mistaken for an Nmap option.
TARGET_RE = re.compile(r"^(?!-)[A-Za-z0-9.\-]+$")

COLUMNS = [
    {"name": "host", "label": "Host", "field": "host", "align": "left"},
    {"name": "protocol", "label": "Protocol", "field": "protocol", "align": "left"},
    {"name": "port", "label": "Port", "field": "port", "align": "left", "sortable": True},
    {"name": "state", "label": "State", "field": "state", "align": "left"},
    {"name": "service", "label": "Service", "field": "service", "align": "left"},
    {"name": "version", "label": "Version", "field": "version", "align": "left"},
]


def run_scan(target: str, arguments: str) -> dict:
    """Same loops as the video (host -> protocol -> port), but collected into rows."""
    nm = nmap.PortScanner()
    nm.scan(target, arguments=arguments)

    rows = []
    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            for port, info in sorted(nm[host][proto].items()):
                version = " ".join(
                    part for part in (info.get("product"), info.get("version")) if part
                )
                rows.append({
                    "host": host,
                    "protocol": proto,
                    "port": port,
                    "state": info.get("state", ""),
                    "service": info.get("name", ""),
                    "version": version,
                })

    return {
        "rows": rows,
        "hosts": len(nm.all_hosts()),
        "elapsed": nm.scanstats().get("elapsed", "?"),
    }


@ui.page("/")
def index():
    ui.query("body").classes("bg-slate-100")

    with ui.card().classes("w-full max-w-4xl mx-auto mt-10 p-0 overflow-hidden "
                           "rounded-2xl shadow-2xl"):
        # Gradient header
        with ui.column().classes("w-full p-6 gap-1 text-white").style(
                "background: linear-gradient(135deg, #0f172a, #1d4ed8, #06b6d4)"):
            ui.label("🛰️ Port Scanner").classes("text-2xl font-extrabold")
            ui.label("A NiceGUI front end for Nmap. Scan only systems you own "
                     "or have permission to scan.").classes("text-sm")

        with ui.column().classes("w-full p-6 gap-4"):
            with ui.row().classes("w-full items-start gap-4"):
                target_input = ui.input("Target (hostname or IPv4)",
                                        value="scanme.nmap.org") \
                    .props("outlined color=blue").classes("grow")
                profile = ui.select(list(SCAN_PROFILES), value=list(SCAN_PROFILES)[0],
                                    label="Scan type") \
                    .props("outlined color=blue").classes("grow")

            permission = ui.checkbox("I own this target or have permission to scan it")

            with ui.row().classes("items-center gap-3"):
                scan_btn = ui.button("Start scan", icon="radar").props("color=blue")
                spinner = ui.spinner(size="lg", color="blue")
                spinner.visible = False
                status = ui.label("Ready.").classes("text-gray-600")

            table = ui.table(columns=COLUMNS, rows=[], row_key="port") \
                .classes("w-full").props("flat bordered")
            table.add_slot("body-cell-state", """
                <q-td :props="props">
                    <q-badge :color="props.value === 'open' ? 'green' : 'grey'">
                        {{ props.value }}
                    </q-badge>
                </q-td>
            """)

        async def start_scan():
            target = (target_input.value or "").strip()

            if not permission.value:
                ui.notify("Tick the permission box first.", type="warning")
                return
            if not TARGET_RE.match(target):
                ui.notify("Enter a single hostname or IPv4 address (no spaces or "
                          "options).", type="negative")
                return

            arguments = SCAN_PROFILES[profile.value]
            scan_btn.disable()
            spinner.visible = True
            status.set_text(f"Scanning {target} ... this can take a minute or more.")
            table.rows = []
            table.update()

            try:
                result = await asyncio.to_thread(run_scan, target, arguments)
            except nmap.PortScannerError as e:
                status.set_text("Scan failed.")
                ui.notify(f"Nmap error: {e}", type="negative", multi_line=True)
            except Exception as e:  # network down, bad host, etc.
                status.set_text("Scan failed.")
                ui.notify(f"Error: {e}", type="negative", multi_line=True)
            else:
                table.rows = result["rows"]
                table.update()
                status.set_text(
                    f"Done: {len(result['rows'])} port(s) on {result['hosts']} host(s) "
                    f"in {result['elapsed']} s."
                )
            finally:
                spinner.visible = False
                scan_btn.enable()

        scan_btn.on_click(start_scan)


if __name__ in {"__main__", "__mp_main__"}:
    ui.run(title="Port Scanner")