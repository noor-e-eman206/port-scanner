import asyncio
import math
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

CSS = """
body {
    background-color: #03090f;
    background-image:
        radial-gradient(circle at 50% 0%, rgba(0, 255, 170, 0.14), transparent 55%),
        linear-gradient(rgba(0, 255, 170, 0.06) 1px, transparent 1px),
        linear-gradient(90deg, rgba(0, 255, 170, 0.06) 1px, transparent 1px);
    background-size: 100% 100%, 40px 40px, 40px 40px;
    background-attachment: fixed;
    color: #c8fff0;
    font-family: "JetBrains Mono", "Fira Code", Consolas, monospace;
}

.title {
    font-size: 2rem;
    font-weight: 700;
    letter-spacing: 0.35em;
    color: #00ffaa;
    text-shadow: 0 0 14px rgba(0, 255, 170, 0.6);
}
.subtitle { font-size: 0.8rem; color: #6fbfa8; text-align: center; }
.status { font-size: 0.85rem; letter-spacing: 0.2em; color: #00ffaa; }

/* Radar */
.radar {
    position: relative;
    width: 300px;
    height: 300px;
    border-radius: 50%;
    border: 2px solid #00ffaa;
    background: radial-gradient(circle, rgba(0, 255, 170, 0.10) 0%, rgba(2, 20, 16, 0.95) 70%);
    box-shadow: 0 0 35px rgba(0, 255, 170, 0.35), inset 0 0 45px rgba(0, 255, 170, 0.15);
    overflow: hidden;
}
.radar-ring {
    position: absolute;
    border: 1px solid rgba(0, 255, 170, 0.35);
    border-radius: 50%;
}
.r1 { inset: 16.5%; }
.r2 { inset: 33%; }
.r3 { inset: 49.5%; }
.radar-line-h, .radar-line-v { position: absolute; background: rgba(0, 255, 170, 0.3); }
.radar-line-h { left: 0; right: 0; top: 50%; height: 1px; }
.radar-line-v { top: 0; bottom: 0; left: 50%; width: 1px; }
.radar-sweep {
    position: absolute;
    inset: 0;
    border-radius: 50%;
    background: conic-gradient(from 0deg,
        rgba(0, 255, 170, 0) 0deg,
        rgba(0, 255, 170, 0) 280deg,
        rgba(0, 255, 170, 0.6) 360deg);
    animation: sweep 4s linear infinite;
}
@keyframes sweep { to { transform: rotate(360deg); } }

/* scanning: cyan and fast */
.radar.scanning {
    border-color: #19d3ff;
    box-shadow: 0 0 40px rgba(25, 211, 255, 0.45), inset 0 0 45px rgba(25, 211, 255, 0.15);
}
.radar.scanning .radar-sweep {
    animation-duration: 1.2s;
    background: conic-gradient(from 0deg,
        rgba(25, 211, 255, 0) 0deg,
        rgba(25, 211, 255, 0) 280deg,
        rgba(25, 211, 255, 0.65) 360deg);
}

/* done: one expanding flash, sweep stops and fades so the dots stand out */
.radar.done { animation: done-flash 1.2s ease-out 1; }
.radar.done .radar-sweep {
    animation-play-state: paused;
    opacity: 0.2;
    transition: opacity 1s;
}
@keyframes done-flash {
    0% { box-shadow: 0 0 0 0 rgba(0, 255, 170, 0.8), inset 0 0 45px rgba(0, 255, 170, 0.15); }
    100% { box-shadow: 0 0 0 45px rgba(0, 255, 170, 0), inset 0 0 45px rgba(0, 255, 170, 0.15); }
}

/* error: red and still */
.radar.error {
    border-color: #ff4d6d;
    box-shadow: 0 0 35px rgba(255, 77, 109, 0.45), inset 0 0 45px rgba(255, 77, 109, 0.15);
}
.radar.error .radar-sweep { animation-play-state: paused; opacity: 0.1; }

.radar-center {
    position: absolute;
    left: 50%;
    top: 50%;
    transform: translate(-50%, -50%);
    padding: 4px 10px;
    font-size: 0.7rem;
    letter-spacing: 0.15em;
    color: #00ffaa;
    background: rgba(2, 20, 16, 0.9);
    border: 1px solid rgba(0, 255, 170, 0.4);
    border-radius: 4px;
    pointer-events: none;
    white-space: nowrap;
}
.radar.scanning .radar-center { color: #19d3ff; border-color: rgba(25, 211, 255, 0.5); }
.radar.error .radar-center { color: #ff4d6d; border-color: rgba(255, 77, 109, 0.5); }

.blips { position: absolute; inset: 0; }
.blip {
    position: absolute;
    width: 10px;
    height: 10px;
    border-radius: 50%;
    transform: translate(-50%, -50%);
    opacity: 0;
    animation: blip-in 0.4s ease-out forwards;
    animation-delay: var(--d, 0s);
}
@keyframes blip-in {
    from { opacity: 0; transform: translate(-50%, -50%) scale(0); }
    to { opacity: 1; transform: translate(-50%, -50%) scale(1); }
}
.blip.open { background: #00ff88; box-shadow: 0 0 10px #00ff88; }
.blip.open::after {
    content: "";
    position: absolute;
    inset: -4px;
    border-radius: 50%;
    border: 1px solid #00ff88;
    animation: ripple 1.6s ease-out infinite;
    animation-delay: var(--d, 0s);
}
@keyframes ripple {
    from { transform: scale(0.6); opacity: 0.9; }
    to { transform: scale(2.6); opacity: 0; }
}
.blip.filtered { background: #ffb000; box-shadow: 0 0 8px #ffb000; }

/* Panels */
.panel {
    background: rgba(3, 15, 22, 0.85) !important;
    border: 1px solid rgba(0, 255, 170, 0.3) !important;
    box-shadow: 0 0 25px rgba(0, 255, 170, 0.12) !important;
    color: #c8fff0 !important;
}
.panel-table { background: transparent !important; color: #c8fff0 !important; }
.panel-table th { color: #00ffaa !important; }
"""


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


def blip_position(port: int) -> tuple[float, float]:
    """Spread ports around the radar so each one gets its own spot."""
    angle = math.radians((port * 137.5) % 360)
    radius = 26 + (port * 31) % 20  # 26-45 % from the centre
    return 50 + radius * math.cos(angle), 50 + radius * math.sin(angle)


@ui.page("/")
def index():
    ui.add_css(CSS)

    with ui.column().classes("w-full max-w-4xl mx-auto items-center gap-5 py-8"):
        ui.label("PORT SCANNER").classes("title")
        ui.label("Nmap front end. Scan only systems you own or have permission "
                 "to scan.").classes("subtitle")

        with ui.element("div").classes("radar") as radar:
            for ring in ("r1", "r2", "r3"):
                ui.element("div").classes(f"radar-ring {ring}")
            ui.element("div").classes("radar-line-h")
            ui.element("div").classes("radar-line-v")
            ui.element("div").classes("radar-sweep")
            blips = ui.element("div").classes("blips")
            center = ui.label("READY").classes("radar-center")

        status = ui.label("STANDBY").classes("status")

        def set_radar(state: str, text: str):
            radar.classes(remove="scanning done error")
            if state:
                radar.classes(add=state)
            center.set_text(text)

        with ui.card().classes("panel w-full gap-4 p-5").props("flat"):
            with ui.row().classes("w-full items-start gap-4"):
                target_input = ui.input("Target (hostname or IPv4)",
                                        value="scanme.nmap.org") \
                    .props("outlined dark color=green-13").classes("grow")
                profile = ui.select(
                    list(SCAN_PROFILES), value=list(SCAN_PROFILES)[0], label="Scan type") \
                    .props('outlined dark color=green-13 '
                           'popup-content-class="bg-slate-900 text-green-200"') \
                    .classes("grow")

            permission = ui.checkbox("I own this target or have permission to scan it") \
                .props("dark color=green-13")

            scan_btn = ui.button("START SCAN") \
                .props("color=green-13 text-color=black no-caps")

        table = ui.table(columns=COLUMNS, rows=[], row_key="port") \
            .classes("panel panel-table w-full").props("flat dense dark")
        table.add_slot("body-cell-state", """
            <q-td :props="props">
                <q-badge :color="props.value === 'open' ? 'green-13' : 'amber-8'"
                         text-color="black">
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
        set_radar("scanning", "SCANNING")
        blips.clear()
        status.set_text(f"SCANNING {target.upper()} ...")
        table.rows = []
        table.update()

        try:
            result = await asyncio.to_thread(run_scan, target, arguments)
        except nmap.PortScannerError as e:
            set_radar("error", "ERROR")
            status.set_text("SCAN FAILED")
            ui.notify(f"Nmap error: {e}", type="negative", multi_line=True)
        except Exception as e:  # network down, bad host, etc.
            set_radar("error", "ERROR")
            status.set_text("SCAN FAILED")
            ui.notify(f"Error: {e}", type="negative", multi_line=True)
        else:
            table.rows = result["rows"]
            table.update()

            with blips:
                for i, row in enumerate(result["rows"]):
                    x, y = blip_position(row["port"])
                    kind = "open" if row["state"] == "open" else "filtered"
                    ui.element("div").classes(f"blip {kind}") \
                        .style(f"left: {x:.1f}%; top: {y:.1f}%; --d: {i * 0.25:.2f}s") \
                        .tooltip(f"{row['port']}/{row['protocol']} {row['service']}")

            open_count = sum(1 for row in result["rows"] if row["state"] == "open")
            set_radar("done", f"{open_count} OPEN")

            status.set_text(
                f"DONE: {len(result['rows'])} PORT(S) ON {result['hosts']} HOST(S) "
                f"IN {result['elapsed']} S"
            )
        finally:
            scan_btn.enable()

    scan_btn.on_click(start_scan)


if __name__ in {"__main__", "__mp_main__"}:
    ui.run(title="Port Scanner", dark=True)