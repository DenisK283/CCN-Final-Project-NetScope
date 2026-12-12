"""NetScope: live adapter traffic, gateway ping and visible TCP/UDP sockets for monitoring.
"""

import csv
import ipaddress
import json
import os
import platform
import queue
import re
import shutil
import socket
import statistics
import subprocess
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, font, messagebox, ttk

# Import psutil in order to access network statistics from the OS
try:
    import psutil
except ImportError:
    raise SystemExit(
        "Install the required package using: python -m pip install psutil"
    )
# define colors for GUI
BG, WHITE, INK = "#F3F5F7", "#FFFFFF", "#182B3A"
GREEN, MUTED, RED = "#087F6B", "#667988", "#BD493A"
#Identify OS for network commands
SYSTEM = platform.system()

# 1. System commands and cancellation
class Cancelled(Exception):
    pass
# Signals user-requested stop

def run_command(args, cancel, timeout=10):
    """Run a command with cancellation and a timeout"""
    if cancel.is_set():
        raise Cancelled()

    # Request English command output so parse_ping can recognize the reply text.
    env = dict(os.environ, LC_ALL="C", LANG="C")
# Prevents any additional command windows from opening on Windows systems
    creation_flags = (
        getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if SYSTEM == "Windows"
        else 0
    )

    try:
        process = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            env=env,
            creationflags=creation_flags,
        )
    except OSError as exc:
        raise RuntimeError(
            f"Cannot start {args[0]}: {exc}"
        ) from exc
# Monotonic time prevents the clock in the system from affecting timing
    deadline = time.monotonic() + timeout

    try:
        while True:
            if cancel.is_set():
                raise Cancelled()

            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "The system command did not finish in time."
                )

            try:
                # Poll every 50 ms so Stop can interrupt a running command.
                out, err = process.communicate(timeout=0.05)
                return process.returncode, out.strip(), err.strip()
            except subprocess.TimeoutExpired:
                continue
    finally:
        # Terminate any remaining process after cancellation or timeout
        if process.poll() is None:
            process.kill()
        process.communicate()
# Collects windows network information using PowerShell
def powershell(script, cancel, timeout=10):
    exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    if not exe:
        raise RuntimeError(
            "PowerShell is required for the Windows connection check"
        )

    code, out, err = run_command(
        [
            exe, "-NoProfile", "-NonInteractive", "-Command",
            "$ErrorActionPreference='Stop'; " + script,
        ],
        cancel,
        timeout,
    )

    if code:
        raise RuntimeError(
            err or out or "Windows could not run the network check."
        )
    if not out:
        raise RuntimeError("No usable IPv4 default gateway was found.")

    try:
        # Read the named fields returned by the PowerShell script.
        return json.loads(out)
    except ValueError as exc:
        raise RuntimeError(
            "Windows returned an unexpected network response."
        ) from exc

# 2. Local gateway discovery
# Validates that detected address is a usable IPv4 Gateway
def valid_gateway(address):
    try:
        ip = ipaddress.IPv4Address(address)
        return not (
            ip.is_unspecified
            or ip.is_loopback
            or ip.is_multicast
            or str(ip) == "255.255.255.255"
        )
    except ipaddress.AddressValueError:
        return False


def detect_gateway(cancel):
    """Return (IPv4 gateway, interface); no public target or DNS lookup."""
    # Each candidate holds the route metric, gateway IP and adapter name.
    candidates = []
# Retrieve the default IPv4 route from the Windows Routing Table
# Combine the route metric and interface metric
# Select the connected default route with lowest total metric
    if SYSTEM == "Windows":
        result = powershell(
            r"""
$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
    Where-Object { $_.NextHop -ne '0.0.0.0' } | ForEach-Object {
        $route = $_
        $iface = Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $route.InterfaceIndex
        if ($iface.ConnectionState -eq 'Connected') {
            [PSCustomObject]@{
                gateway=$route.NextHop
                interface=$iface.InterfaceAlias
                metric=([int]$route.RouteMetric + [int]$iface.InterfaceMetric)
            }
        }
    })
$routes | Sort-Object metric | Select-Object -First 1 | ConvertTo-Json -Compress
""",
            cancel,
        )

        if isinstance(result, dict):
            candidates.append(
                (
                    0,
                    result.get("gateway", ""),
                    result.get("interface", "Unknown"),
                )
            )
# Retrieve the default gateway on macOS
    elif SYSTEM == "Darwin":
        route = shutil.which("route") or "/sbin/route"
        code, out, err = run_command(
            [route, "-n", "get", "default"], cancel
        )

        if code:
            raise RuntimeError(
                err or
                "No default route was found. Connect to Wi-Fi or Ethernet."
            )

        gateway = re.search(r"gateway:\s*(\S+)", out)
        interface = re.search(r"interface:\s*(\S+)", out)

        if gateway:
            candidates.append(
                (
                    0,
                    gateway[1],
                    interface[1] if interface else "Unknown",
                )
            )
# Retrieve the default IPv4 routing information on Linux systems
    elif SYSTEM == "Linux":
        ip_tool = shutil.which("ip")

        if ip_tool:
            code, out, _ = run_command(
                [ip_tool, "-j", "-4", "route", "show", "default"],
                cancel,
            )
            if code == 0:
                try:
                    for route in json.loads(out):
                        if "linkdown" not in route.get("flags", []):
                            candidates.append(
                                (
                                    int(route.get("metric", 0)),
                                    route.get("gateway", ""),
                                    route.get("dev", "Unknown"),
                                )
                            )
                except (ValueError, TypeError, AttributeError):
                    pass
# Read the linux routing table directly if IP command fails
        if not any(valid_gateway(item[1]) for item in candidates):
            try:
                for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                    fields = line.split()
                    # Match a zero destination with both UP and GATEWAY flags.
                    if (
                        fields[1] == "00000000"
                        and int(fields[3], 16) & 3 == 3
                    ):
# Converts hexadecimal gateway into IPv4 Address
                        address = str(
                            ipaddress.IPv4Address(
                                int(fields[2], 16).to_bytes(4, "little")
                            )
                        )
                        candidates.append(
                            (int(fields[6]), address, fields[0])
                        )
            except (OSError, ValueError, IndexError):
                pass

    else:
        raise RuntimeError(
            "This version supports Windows, macOS, and Linux."
        )
# Remove invalid gateways and sort the remaining routes based on metric
    candidates = sorted(
        item for item in candidates if valid_gateway(item[1])
    )
    if not candidates:
        raise RuntimeError(
            "No usable IPv4 default gateway. "
            "Connect to Wi-Fi or Ethernet and retry. "
            "IPv6-only and some VPN connections are not supported "
            "by gateway detection."
        )

    _, gateway, interface = candidates[0]
    return gateway, interface

# 3. ICMP ping and response analysis
# Extract the round trip time from Linux or macOS ping output
def parse_ping(code, output, error=""):
    """Parse English numeric output from Linux/macOS system ping."""
    match = re.search(
        r"\btime\s*([=<])\s*(\d+(?:\.\d+)?)\s*ms",
        output,
        re.I,
    )

    if match and code == 0:
        # A value such as <1 ms gives an upper bound, so the exact RTT is unknown.
        if match[1] == "<":
            raise RuntimeError(
                "The ping tool reported a time bound "
                "instead of a numeric RTT."
            )
        return float(match[2]), "Reply"
# Determine whether a probe received an echo reply
    summary = re.search(
        r"(\d+) packets transmitted,\s*(\d+) (?:packets )?received",
        output,
    )
    if summary and int(summary[1]) == 1 and int(summary[2]) == 0:
        return None, "No echo reply"

    if code == 0:
        raise RuntimeError(
            "Ping succeeded but its RTT could not be read."
        )
# Operating system errors should be recorded separately from missed replies
    raise RuntimeError((error or output or "Ping failed.")[-500:])


def ping_once(host, timeout_ms, cancel):
    # Measure the round trip between this computer and its local gateway.
    host = str(ipaddress.IPv4Address(host))
# Use the windows .net ping class to send an ICMP echo request
# RoundtripTime provides measured latency in milliseconds
    if SYSTEM == "Windows":
        result = powershell(
            "$p = New-Object System.Net.NetworkInformation.Ping; try { "
            f"$r = $p.Send('{host}', {timeout_ms}); "
            "[PSCustomObject]@{status=$r.Status.ToString(); "
            "rtt=$r.RoundtripTime} "
            "| ConvertTo-Json -Compress } finally { $p.Dispose() }",
            cancel,
            timeout_ms / 1000 + 10,
        )
#Windows reports whole milliseconds, so 0ms can be a valid result
        status = result["status"]
        if status == "Success":
            return float(result["rtt"]), "Reply"
        return None, status

    exe = shutil.which("ping")
    if not exe:
        raise RuntimeError(
            "The system ping utility is missing. "
            "On Ubuntu/Debian install iputils-ping."
        )
#macOS uses milliseconds for its timeout while Linux uses seconds
    wait = (
        str(timeout_ms)
        if SYSTEM == "Darwin"
        else str(max(1, (timeout_ms + 999) // 1000))
    )
    # Send one ICMP probe with 32 bytes of data and skip DNS lookups.
    args = [
        exe, "-n", "-c", "1", "-s", "32", "-W", wait, host
    ]
    code, out, err = run_command(
        args, cancel, timeout_ms / 1000 + 4
    )
    return parse_ping(code, out, err)

#Only include the successful RTT measurements in latency calculation
def calculate_stats(rows):
    values = [
        row["rtt_ms"]
        for row in rows
        if row["rtt_ms"] is not None
    ]
#Average RTT is the sum of received RTTs divided by successful replies
    average = statistics.mean(values) if values else None
#Ping jitter measures the average absolute change between received RTTs
#At least two successful replies are required to calculate the jitter
    jitter = (
        statistics.mean(
            abs(b - a)
            # Pair successive replies, skipping missed probes.
            for a, b in zip(values, values[1:])
        )
        if len(values) > 1 else None
    )
#Calculate the percentage of completed probes without an echo reply
#A gateway might ignore ICMP requests even when other traffic works.
    unanswered = (
        100 * (len(rows) - len(values)) / len(rows)
        if rows else None
    )
    return average, jitter, unanswered, len(values)

# 4. Adapter traffic analysis
#Network counters include traffic from every application on adapter
#Local network traffic and protocol overhead may also be included
class TrafficMeter:
    """Adapter-counter deltas divided by actual time, in decimal Mbps."""
# Store initial readings to establish measurement baselines
    def __init__(self, first, started):
        self.previous = first
        #Initialize cumulative data totals and peak throughput values
        self.started = started
        self.last = started
        self.sent = 0
        self.received = 0
        self.peak_down = 0.0
        self.peak_up = 0.0

    def update(self, current, now):
        # Use the actual interval because the operating system can delay a sample.
        dt = now - self.last
        # Subtract successive adapter readings to isolate bytes in this interval.
        sent = current.bytes_sent - self.previous.bytes_sent
        received = current.bytes_recv - self.previous.bytes_recv

        if dt <= 0:
            raise RuntimeError("The sample clock did not advance.")
        # A counter reset would make the calculated transfer rate negative.
        if sent < 0 or received < 0:
            raise RuntimeError(
                "Adapter counters reset. Start a new monitoring session."
            )

        # Add only the new bytes to the totals for this monitoring session.
        self.sent += sent
        self.received += received

        # Convert bytes to bits, then divide by seconds and one million for Mbps.
        down = received * 8 / dt / 1_000_000
        up = sent * 8 / dt / 1_000_000

        # Peaks track the fastest sampled intervals across the session.
        self.peak_down = max(self.peak_down, down)
        self.peak_up = max(self.peak_up, up)
        # The next interval starts at this reading and its timestamp.
        self.last = now
        self.previous = current
        elapsed = now - self.started

        return {
            "elapsed_s": elapsed,
            "download_mbps": down,
            "upload_mbps": up,
            # Total bits divided by total time gives shorter intervals less weight.
            "download_avg_mbps": self.received * 8 / elapsed / 1_000_000,
            "upload_avg_mbps": self.sent * 8 / elapsed / 1_000_000,
            "download_peak_mbps": self.peak_down,
            "upload_peak_mbps": self.peak_up,
            # The final traffic row holds the total bytes for the session.
            "bytes_received": self.received,
            "bytes_sent": self.sent,
        }


def adapters():
    """Up adapters with a non-loopback IP."""
    stats = psutil.net_if_stats()
    addresses = psutil.net_if_addrs()
    result = []

    # Check each active adapter for a usable IPv4 or IPv6 address.
    for name, state in stats.items():
        if not state.isup:
            continue

        for address in addresses.get(name, []):
            if address.family not in (
                socket.AF_INET,
                socket.AF_INET6,
            ):
                continue

            try:
                # Strip the zone suffix from IPv6 addresses before parsing.
                ip = ipaddress.ip_address(
                    address.address.split("%")[0]
                )
                if not (ip.is_loopback or ip.is_unspecified):
                    result.append(name)
                    # List each adapter once even if it has several addresses.
                    break
            except ValueError:
                pass

    return sorted(result)


def choose_adapter(choice, gateway_info):
    names = adapters()

    # Honor the manual selection if the adapter is still available.
    if choice != "Automatic (default route)":
        if choice not in names:
            raise RuntimeError(
                "The selected adapter is not up. "
                "Refresh adapters and retry."
            )
        return choice

    # In automatic mode, match the default route to an adapter by name.
    if gateway_info:
        for name in names:
            if name.casefold() == gateway_info[1].casefold():
                return name

    # A single eligible adapter can still supply traffic data without a gateway.
    if len(names) == 1:
        return names[0]

    raise RuntimeError(
        "Choose a local adapter from the list, then start. "
        "Automatic selection was unavailable."
    )


def read_counter(name):
    state = psutil.net_if_stats().get(name)

    # End the session if the monitored interface goes down between readings.
    if state is None or not state.isup:
        raise RuntimeError(
            "The monitored adapter disconnected. "
            "Reconnect and start a new session."
        )

    # Read raw counters for one adapter so TrafficMeter can detect resets.
    counter = psutil.net_io_counters(
        pernic=True, nowrap=False
    ).get(name)

    if counter is None:
        raise RuntimeError(
            "Traffic counters are unavailable for the selected adapter."
        )

    return counter


# 5. TCP and UDP socket snapshot
def socket_snapshot():
    """Visible OS sockets, all interfaces. Counts are not traffic rates."""

    def endpoint(address):
        # A listener or an unconnected UDP socket may have no remote address.
        if not address:
            return "—"
        ip, port = address[0], address[1]
        # Brackets separate the IPv6 address from its port number.
        if ":" in ip:
            return f"[{ip}]:{port}"
        return f"{ip}:{port}"

    rows = []

    # Permissions determine which IPv4 and IPv6 sockets the OS exposes.
    for connection in psutil.net_connections(kind="inet"):
        if connection.type not in (
            socket.SOCK_STREAM,
            socket.SOCK_DGRAM,
        ):
            continue

        # Both TCP and UDP can carry data in either direction.
        protocol = (
            "TCP" if connection.type == socket.SOCK_STREAM
            else "UDP"
        )
        # TCP reports a connection state. The app supplies the label for UDP.
        state = (
            connection.status
            if protocol == "TCP"
            else "Datagram socket"
        )

        rows.append(
            (
                protocol,
                # Local wildcards 0.0.0.0 and :: can cover multiple addresses.
                endpoint(connection.laddr),
                # The remote address identifies the peer and port, if known.
                endpoint(connection.raddr),
                state,
                # The PID identifies the process that owns the socket, when visible.
                connection.pid
                if connection.pid is not None else "—",
            )
        )

    rows.sort(
        key=lambda row: (
            row[0], row[1], row[2], str(row[4])
        )
    )

    # Count every visible socket before the table limits the displayed rows.
    tcp = sum(row[0] == "TCP" for row in rows)
    return rows, tcp, len(rows) - tcp


# 6. Recurring measurements and CSV export
CSV_FIELDS = [
    # Each row describes a traffic sample, a completed probe or a ping error.
    "record_type",
    # The timestamp gives local time with a UTC offset and millisecond precision.
    "timestamp",
    # Repeating the adapter and gateway keeps individual rows identifiable.
    "adapter",
    "gateway",
    # Both workers measure elapsed seconds from the same session start.
    "elapsed_s",
    "download_mbps",
    "upload_mbps",
    # Each average and peak covers the session up to this sample.
    "download_avg_mbps",
    "upload_avg_mbps",
    "download_peak_mbps",
    "upload_peak_mbps",
    # These byte counts accumulate across the session, so avoid summing rows.
    "bytes_received",
    "bytes_sent",
    # Probe numbers count completed ping attempts within this session.
    "probe",
    "rtt_ms",
    "result",
    "session_status",
]


def save_csv(path, rows, session_status):
    # The UTF-8 signature helps Excel recognize special characters.
    with open(
        path, "w", newline="", encoding="utf-8-sig"
    ) as handle:
        # DictWriter leaves absent fields and missing RTTs blank.
        writer = csv.DictWriter(
            handle,
            fieldnames=CSV_FIELDS,
            extrasaction="ignore",
        )
        writer.writeheader()

        # Merge traffic and ping records in elapsed-time order.
        for row in sorted(
            rows, key=lambda r: r.get("elapsed_s", 0)
        ):
            # Repeat the final session status on every exported row.
            values = {
                **row,
                "session_status": session_status,
            }
            # Prefix formula-like text with an apostrophe for spreadsheet readers.
            writer.writerow(
                {
                    k: (
                        "'" + v
                        if (
                            isinstance(v, str)
                            and v.startswith(("=", "+", "-", "@"))
                        )
                        else v
                    )
                    for k, v in values.items()
                }
            )


# 7. Tkinter interface and session state
class NetScopeApp(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("NetScope | Connection and traffic monitor")
        self.geometry("1200x860")
        self.minsize(1060, 760)
        self.configure(bg=BG)

        # Choose the first preferred font installed on this computer.
        families = {
            name.lower() for name in font.families(self)
        }
        self.face = next(
            (
                name
                for name in (
                    "Segoe UI", "DejaVu Sans", "Helvetica"
                )
                if name.lower() in families
            ),
            "Helvetica",
        )
        self.option_add("*Font", (self.face, 10))

        # Workers post results to this queue so only Tkinter updates the screen.
        self.events = queue.Queue()
        # The monitoring and ping threads share one stop signal.
        self.cancel = threading.Event()
        self.worker = None
        self.busy = False
        self.closing = False
        self.sockets_busy = False
        # A session ID lets the GUI discard delayed results from an earlier run.
        self.run_id = 0

        # Keep all export records together and a separate history for each chart.
        self.rows = []
        self.traffic = []
        self.pings = []
        self.gateway = ""
        self.adapter = ""
        self.ping_problem = ""
        self.session_status = "Ready"

        # Route the window's close button through the worker shutdown procedure.
        self.protocol("WM_DELETE_WINDOW", self.close)
        self._build()
        self.refresh_adapters()

        # Escape stops monitoring and Ctrl+Enter starts a new session.
        self.bind("<Escape>", lambda e: self.stop())
        self.bind("<Control-Return>", lambda e: self.start())
        # Schedule the first check for messages from the workers.
        self.after(100, self._poll)

    def label(
        self, parent, text, size=10, color=INK, bold=False
    ):
        # Match each label to the background of its parent frame.
        return tk.Label(
            parent,
            text=text,
            bg=parent.cget("bg"),
            fg=color,
            font=(
                self.face,
                size,
                "bold" if bold else "normal",
            ),
        )

    def _build(self):
        # Share styles across buttons, tables, tabs and the progress bar.
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TButton", padding=(10, 7))
        style.configure(
            "Start.TButton",
            background=GREEN,
            foreground=WHITE,
        )
        style.map(
            "Start.TButton",
            background=[
                ("disabled", "#B7CEC7"),
                ("active", "#076856"),
            ],
        )
        style.configure(
            "Treeview",
            rowheight=27,
            font=(self.face, 10),
        )
        style.configure(
            "TNotebook.Tab", padding=(16, 8)
        )
        style.configure(
            "Horizontal.TProgressbar",
            background=GREEN,
        )

        header = tk.Frame(
            self, bg=INK, padx=22, pady=12
        )
        header.pack(fill="x")

        self.label(
            header, "NetScope", 22, WHITE, True
        ).pack(side="left")

        self.label(
            header,
            "LIVE NETWORK ACTIVITY",
            10,
            "#80DDBD",
        ).pack(side="right")

        body = tk.Frame(
            self, bg=BG, padx=20, pady=12
        )
        body.pack(fill="both", expand=True)

        self.label(
            body,
            "See your traffic. Check your connection.",
            19,
            bold=True,
        ).pack(anchor="w")

        self.label(
            body,
            "Current adapter throughput and local gateway latency "
            "• No speed-test server required",
            color=MUTED,
        ).pack(anchor="w", pady=(3, 10))

        controls = tk.Frame(
            body, bg=WHITE, padx=12, pady=10
        )
        controls.pack(fill="x")

        # Link the selected adapter and duration to values that start() can read.
        self.adapter_var = tk.StringVar(
            value="Automatic (default route)"
        )
        self.duration_var = tk.StringVar(value="60")

        self.label(
            controls, "Adapter", 9, MUTED
        ).pack(side="left", padx=(0, 6))

        # Restrict the menu to adapters found by refresh_adapters().
        self.adapter_box = ttk.Combobox(
            controls,
            textvariable=self.adapter_var,
            state="readonly",
            width=25,
        )
        self.adapter_box.pack(side="left")

        self.refresh_button = ttk.Button(
            controls,
            text="Refresh",
            command=self.refresh_adapters,
        )
        self.refresh_button.pack(side="left", padx=6)

        self.label(
            controls, "Seconds", 9, MUTED
        ).pack(side="left", padx=6)

        # The arrows change the duration in ten-second steps. Users can also type.
        self.duration_box = ttk.Spinbox(
            controls,
            from_=10,
            to=600,
            increment=10,
            textvariable=self.duration_var,
            width=5,
        )
        self.duration_box.pack(side="left")

        # Enable export once a session ends with at least one recorded row.
        self.export_button = ttk.Button(
            controls,
            text="Export CSV",
            command=self.export,
            state="disabled",
        )
        self.export_button.pack(
            side="right", padx=(8, 0)
        )

        self.stop_button = ttk.Button(
            controls,
            text="Stop",
            command=self.stop,
            state="disabled",
        )
        self.stop_button.pack(side="right", padx=8)

        self.start_button = ttk.Button(
            controls,
            text="Start monitoring",
            style="Start.TButton",
            command=self.start,
        )
        self.start_button.pack(side="right")

        self.target = self.label(
            body,
            "Adapter and gateway will be identified when you start.",
            color=GREEN,
        )
        self.target.pack(anchor="w", pady=(10, 5))

        self.status = self.label(
            body,
            "Ready. Start monitoring, then browse, download "
            "or stream normally.",
            color=MUTED,
        )
        self.status.configure(
            anchor="w",
            justify="left",
            wraplength=1120,
        )
        self.status.pack(anchor="w")

        # Wrap longer status messages to fit the current window width.
        body.bind(
            "<Configure>",
            lambda e: self.status.configure(
                wraplength=max(300, e.width - 40)
            ),
        )

        # The bar represents the percentage of the requested time that has elapsed.
        self.progress = ttk.Progressbar(
            body, maximum=100
        )
        self.progress.pack(fill="x", pady=(6, 10))

        # Use separate tabs for live readings, individual probes and socket details.
        self.tabs = ttk.Notebook(body)
        self.tabs.pack(fill="both", expand=True)

        overview = tk.Frame(self.tabs, bg=BG)
        ping_tab = tk.Frame(self.tabs, bg=BG)
        sockets_tab = tk.Frame(self.tabs, bg=BG)

        for frame, title in [
            (overview, "Overview"),
            (ping_tab, "Gateway ping"),
            (sockets_tab, "TCP / UDP sockets"),
        ]:
            self.tabs.add(frame, text=title)

        self._overview(overview)

        self.ping_note = self.label(
            ping_tab,
            "Gateway ping runs independently of traffic sampling.",
            color=MUTED,
        )
        self.ping_note.configure(
            wraplength=980,
            justify="left",
        )
        self.ping_note.pack(
            anchor="w", padx=10, pady=12
        )

        # Each completed probe adds one row, including attempts without a reply.
        self.ping_log = self.table(
            ping_tab,
            [
                ("probe", "Probe", 70),
                ("time", "Time", 130),
                ("rtt", "RTT (ms)", 110),
                ("result", "Result", 500),
            ],
        )

        row = tk.Frame(sockets_tab, bg=BG)
        row.pack(fill="x", padx=10, pady=10)

        # The user requests a fresh socket snapshot independently of monitoring.
        self.socket_button = ttk.Button(
            row,
            text="Refresh sockets",
            command=self.refresh_sockets,
        )
        self.socket_button.pack(side="right")

        self.socket_note = self.label(
            row,
            "Visible sockets — all interfaces. "
            "Click Refresh sockets.",
            color=GREEN,
        )
        self.socket_note.configure(
            wraplength=830,
            justify="left",
        )
        self.socket_note.pack(side="left")

        self.label(
            sockets_tab,
            "Socket counts are not packet counts or bandwidth. "
            "Permissions may limit the snapshot.",
            9,
            MUTED,
        ).pack(anchor="w", padx=10, pady=(0, 10))

        self.socket_log = self.table(
            sockets_tab,
            [
                ("protocol", "Protocol", 75),
                ("local", "Local address", 250),
                ("remote", "Remote address", 270),
                ("state", "State", 180),
                ("pid", "PID", 80),
            ],
        )

    def table(self, parent, columns):
        frame = tk.Frame(parent, bg=WHITE)
        frame.pack(fill="both", expand=True)
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)

        # Both tables use the same column builder and scrolling controls.
        tree = ttk.Treeview(
            frame,
            columns=[col[0] for col in columns],
            show="headings",
            height=6,
        )

        for key, title, width in columns:
            tree.heading(key, text=title)
            tree.column(
                key, width=width, minwidth=70
            )

        tree.grid(row=0, column=0, sticky="nsew")

        vertical = ttk.Scrollbar(
            frame,
            orient="vertical",
            command=tree.yview,
        )
        vertical.grid(row=0, column=1, sticky="ns")

        horizontal = ttk.Scrollbar(
            frame,
            orient="horizontal",
            command=tree.xview,
        )
        horizontal.grid(row=1, column=0, sticky="ew")

        tree.configure(
            yscrollcommand=vertical.set,
            xscrollcommand=horizontal.set,
        )

        return tree

    def _overview(self, parent):
        cards = tk.Frame(parent, bg=BG)
        cards.pack(fill="x", pady=10)

        # Store the label widgets by key so new readings can update them in place.
        self.values = {}
        self.details = {}

        # Mbps measures the current rate. MB measures data transferred so far.
        card_specs = [
            ("down", "DOWNLOAD · Mbps", GREEN),
            ("up", "UPLOAD · Mbps", "#4777DA"),
            ("received", "RECEIVED · MB", INK),
            ("sent", "SENT · MB", INK),
        ]

        for index, (key, title, color) in enumerate(card_specs):
            cards.columnconfigure(
                index, weight=1, uniform="traffic"
            )

            card = tk.Frame(
                cards, bg=WHITE, padx=12, pady=10
            )
            card.grid(
                row=0,
                column=index,
                sticky="nsew",
                padx=(0, 8 if index < 3 else 0),
            )

            self.label(
                card, title, 9, color, True
            ).pack(anchor="w")

            self.values[key] = self.label(
                card, "—", 27, bold=True
            )
            self.values[key].pack(anchor="w")

            self.details[key] = self.label(
                card,
                (
                    "Since monitoring started"
                    if index > 1
                    else "Avg —  |  Sampled peak —"
                ),
                8,
                MUTED,
            )
            self.details[key].pack(anchor="w")

        quality = tk.Frame(parent, bg=BG)
        quality.pack(fill="x", pady=(0, 10))

        # These three cards summarize gateway probes across the current session.
        quality_specs = [
            ("rtt", "GATEWAY RTT · ms"),
            ("jitter", "PING JITTER · ms"),
            ("loss", "UNANSWERED PROBES · %"),
        ]

        for index, (key, title) in enumerate(quality_specs):
            quality.columnconfigure(
                index, weight=1, uniform="ping"
            )

            card = tk.Frame(
                quality, bg=WHITE, padx=12, pady=8
            )
            card.grid(
                row=0,
                column=index,
                sticky="ew",
                padx=(0, 8 if index < 2 else 0),
            )

            self.label(
                card, title, 9, MUTED, True
            ).pack(anchor="w")

            self.values[key] = self.label(
                card, "—", 21, bold=True
            )
            self.values[key].pack(anchor="w")

        footer = tk.Frame(parent, bg=BG)
        footer.pack(
            side="bottom",
            fill="x",
            pady=(8, 0),
        )

        for text in [
            "Rates show current adapter traffic from all apps, "
            "not maximum internet capacity. "
            "MB and Mbps use decimal units.",
            "RTT is the mean of replies; ping jitter is the mean "
            "absolute change between successive received RTTs.",
            "Gateway replies do not prove internet access. "
            "Ping failures do not stop traffic monitoring.",
        ]:
            self.label(
                footer, text, 9, MUTED
            ).pack(anchor="w")

        # Give the traffic and gateway charts equal space as the window grows.
        graphs = tk.Frame(parent, bg=BG)
        graphs.pack(fill="both", expand=True)
        graphs.columnconfigure(
            (0, 1), weight=1, uniform="graph"
        )
        graphs.rowconfigure(0, weight=1)

        self.rate_chart = tk.Canvas(
            graphs,
            bg=WHITE,
            highlightthickness=0,
            height=190,
        )
        self.ping_chart = tk.Canvas(
            graphs,
            bg=WHITE,
            highlightthickness=0,
            height=190,
        )

        self.rate_chart.grid(
            row=0, column=0, sticky="nsew", padx=(0, 5)
        )
        self.ping_chart.grid(
            row=0, column=1, sticky="nsew", padx=(5, 0)
        )

        # Redraw from existing measurements when either canvas changes size.
        for chart in (self.rate_chart, self.ping_chart):
            chart.bind(
                "<Configure>", lambda e: self.draw()
            )

    # 8. Starting a session and collecting recurring data
    def refresh_adapters(self):
        if self.busy or self.closing:
            return

        try:
            choices = [
                "Automatic (default route)"
            ] + adapters()

            self.adapter_box.configure(values=choices)
            # Fall back to automatic selection if the previous adapter disappeared.
            if self.adapter_var.get() not in choices:
                self.adapter_var.set(choices[0])

        except Exception as exc:
            self.status.configure(
                text=f"Could not list adapters: {exc}",
                fg=RED,
            )

    def start(self):
        # Wait for the previous worker to exit before starting another session.
        if (
            self.busy
            or self.closing
            or (self.worker and self.worker.is_alive())
        ):
            return

        # Check typed values as well as values chosen with the arrows.
        try:
            duration = int(self.duration_var.get())
            if not 10 <= duration <= 600:
                raise ValueError
        except ValueError:
            messagebox.showerror(
                "Duration",
                "Enter a whole number between 10 and 600 seconds.",
                parent=self,
            )
            return

        self.run_id += 1
        self.duration = duration
        self.busy = True
        # Starting a new session clears the previous in-memory records.
        self.rows = []
        self.traffic = []
        self.pings = []
        self.gateway = ""
        self.adapter = ""
        self.ping_problem = ""
        # Create a fresh stop signal so an earlier Stop cannot cancel this run.
        self.cancel = threading.Event()
        self.session_status = "Monitoring"

        # Clear the previous probes and show dashes until new readings arrive.
        self.ping_log.delete(
            *self.ping_log.get_children()
        )

        for label in self.values.values():
            label.configure(text="—")

        for key in ("down", "up"):
            self.details[key].configure(
                text="Avg —  |  Sampled peak —"
            )

        # Lock the settings while the workers collect measurements.
        for widget in [
            self.adapter_box,
            self.duration_box,
            self.refresh_button,
            self.start_button,
            self.export_button,
        ]:
            widget.configure(state="disabled")

        self.stop_button.configure(state="normal")
        self.progress["value"] = 0
        self.target.configure(
            text="Identifying adapter and gateway…"
        )
        self.ping_note.configure(
            text="Waiting for gateway detection…",
            fg=MUTED,
        )
        self.status.configure(
            text="Preparing monitoring…", fg=GREEN
        )
        self.tabs.select(0)
        self.draw()

        # Run network checks in the background so Tkinter can respond to input.
        self.worker = threading.Thread(
            target=self._monitor,
            args=(
                self.adapter_var.get(),
                duration,
                self.run_id,
                self.cancel,
            ),
            daemon=True,
        )
        self.worker.start()

    def _monitor(self, choice, duration, run_id, cancel):
        ping_thread = None
        outcome = "Complete"

        # Tag each message with its session ID and the type of result it carries.
        def emit(kind, data):
            self.events.put((run_id, kind, data))

        try:
            gateway_info = None
            reason = ""

            try:
                gateway_info = detect_gateway(cancel)
            except Cancelled:
                raise
            except Exception as exc:
                # Keep the gateway error while allowing adapter monitoring.
                reason = str(exc)

            name = choose_adapter(choice, gateway_info)

            # Only probe the default gateway if its interface matches the selection.
            gateway = (
                gateway_info[0]
                if (
                    gateway_info
                    and gateway_info[1].casefold()
                    == name.casefold()
                )
                else ""
            )

            if not gateway and not reason:
                reason = (
                    "The detected default gateway belongs "
                    "to a different adapter."
                )

            # Set the baseline after setup so discovery time stays out of the rates.
            first = read_counter(name)
            started = time.monotonic()
            meter = TrafficMeter(first, started)

            emit("ready", (name, gateway, reason))

            # Sample traffic independently of delays in gateway replies.
            if gateway:
                ping_thread = threading.Thread(
                    target=self._ping_worker,
                    args=(
                        name,
                        gateway,
                        started,
                        duration,
                        cancel,
                        emit,
                    ),
                    daemon=True,
                )
                ping_thread.start()

            # Read the adapter about once per second until the session ends.
            while True:
                remaining = duration - (
                    time.monotonic() - started
                )
                # Wake early on Stop or when less than one second remains.
                cancelled = cancel.wait(
                    max(0, min(1, remaining))
                )

                current = read_counter(name)
                now = time.monotonic()

                # Keep partial intervals longer than one millisecond.
                if now - meter.last > 0.001:
                    sample = meter.update(current, now)

                    # Tag each traffic sample with its time and network.
                    emit(
                        "traffic",
                        dict(
                            sample,
                            record_type="traffic",
                            timestamp=self.timestamp(),
                            adapter=name,
                            gateway=gateway,
                        ),
                    )

                # Stopping early preserves the samples collected so far.
                if cancelled:
                    outcome = "Stopped · partial results"
                    break

                if now - started >= duration:
                    break

        except Cancelled:
            outcome = "Stopped · partial results"
        except Exception as exc:
            outcome = "Error: " + str(exc)
        finally:
            cancel.set()

            # Wait for the ping worker before reporting the session outcome.
            if ping_thread:
                ping_thread.join()

            emit("done", outcome)

    @staticmethod
    def timestamp():
        # Use local time for readable timestamps and monotonic time for intervals.
        return (
            datetime.now()
            .astimezone()
            .isoformat(timespec="milliseconds")
        )

    def _ping_worker(
        self,
        name,
        gateway,
        started,
        duration,
        cancel,
        emit,
    ):
        probe = 0

        try:
            while (
                not cancel.is_set()
                and time.monotonic() - started < duration
            ):
                began = time.monotonic()

                # Allow up to 1,000 ms for the gateway to return an ICMP echo reply.
                rtt, result = ping_once(
                    gateway, 1000, cancel
                )

                # Exclude a canceled probe from the count of completed attempts.
                if cancel.is_set():
                    raise Cancelled()

                probe += 1

                # Record the completion time and the RTT reported by the ping tool.
                emit(
                    "ping",
                    {
                        "record_type": "ping",
                        "timestamp": self.timestamp(),
                        "adapter": name,
                        "gateway": gateway,
                        "elapsed_s": time.monotonic() - started,
                        "probe": probe,
                        "rtt_ms": rtt,
                        "result": result,
                    },
                )

                # Subtract time spent on the probe to aim for one start per second.
                if cancel.wait(
                    max(0, 1 - (time.monotonic() - began))
                ):
                    break

        except Cancelled:
            pass
        except Exception as exc:
            # Keep tool errors out of the unanswered probe calculation.
            emit(
                "ping_error",
                {
                    "record_type": "ping_error",
                    "timestamp": self.timestamp(),
                    "adapter": name,
                    "gateway": gateway,
                    "elapsed_s": time.monotonic() - started,
                    "result": str(exc),
                },
            )

    # 9. Processing results on the Tkinter thread
    def _poll(self):
        try:
            # Read all available messages without blocking the Tkinter event loop.
            while True:
                run_id, kind, data = self.events.get_nowait()

                # Socket refreshes work independently of the current session ID.
                if kind.startswith("sockets"):
                    self.sockets_busy = False
                    self.socket_button.configure(
                        state="normal"
                    )

                    if kind == "sockets_error":
                        self.socket_note.configure(
                            text=data, fg=RED
                        )
                    else:
                        rows, tcp, udp = data

                        self.socket_log.delete(
                            *self.socket_log.get_children()
                        )

                        # Limit the table to 1,000 rows but count all sockets.
                        for row in rows[:1000]:
                            self.socket_log.insert(
                                "", "end", values=row
                            )

                        text = (
                            f"Visible sockets: {tcp} TCP · "
                            f"{udp} UDP · All interfaces · "
                            f"{datetime.now():%H:%M:%S}"
                        )
                        if len(rows) > 1000:
                            text += " · First 1000 shown"

                        self.socket_note.configure(
                            text=text, fg=GREEN
                        )

                    continue

                # Ignore messages sent by an earlier monitoring session.
                if run_id != self.run_id:
                    continue

                if kind == "ready":
                    self.adapter, self.gateway, reason = data
                    self.ping_problem = (
                        reason if not self.gateway else ""
                    )

                    self.target.configure(
                        text=(
                            f"Adapter: {self.adapter}    "
                            f"Gateway: {self.gateway or 'unavailable'}"
                        )
                    )

                    self.status.configure(
                        text=(
                            "Monitoring real adapter traffic. "
                            "Use your other apps normally."
                        ),
                        fg=GREEN,
                    )

                    self.ping_note.configure(
                        text=(
                            "Probing gateway independently; "
                            "1000 ms reply timeout."
                            if self.gateway
                            else f"Gateway ping unavailable: {reason}"
                        ),
                        fg=MUTED,
                    )

                    # Log the missing gateway once at the session start.
                    if not self.gateway:
                        self.rows.append(
                            {
                                "record_type": "ping_error",
                                "timestamp": self.timestamp(),
                                "adapter": self.adapter,
                                "gateway": "",
                                "elapsed_s": 0,
                                "result": reason,
                            }
                        )

                    self.draw()

                elif kind == "traffic":
                    # Use the same sample for CSV export and the traffic chart.
                    self.rows.append(data)
                    self.traffic.append(data)

                    # Round only the displayed rates to two decimals.
                    for key, field in [
                        ("down", "download_mbps"),
                        ("up", "upload_mbps"),
                    ]:
                        self.values[key].configure(
                            text=f"{data[field]:.2f}"
                        )

                        prefix = (
                            "download" if key == "down"
                            else "upload"
                        )
                        # Show the running average and peak for each direction.
                        average = data[prefix + "_avg_mbps"]
                        peak = data[prefix + "_peak_mbps"]

                        self.details[key].configure(
                            text=(
                                f"Avg {average:.2f} | "
                                f"Sampled peak {peak:.2f}"
                            )
                        )

                    # Display decimal MB and keep the byte totals for export.
                    self.values["received"].configure(
                        text=(
                            f"{data['bytes_received'] / 1_000_000:.2f}"
                        )
                    )
                    self.values["sent"].configure(
                        text=f"{data['bytes_sent'] / 1_000_000:.2f}"
                    )

                    # Cap progress at 100% if the last sample arrives late.
                    self.progress["value"] = min(
                        100,
                        data["elapsed_s"] / self.duration * 100,
                    )

                    self.status.configure(
                        text=(
                            f"Monitoring {self.adapter} · "
                            f"{data['elapsed_s']:.1f} / "
                            f"{self.duration}s"
                        ),
                        fg=GREEN,
                    )
                    self.draw()

                elif kind == "ping":
                    self.rows.append(data)
                    self.pings.append(data)

                    # Show a dash for a missing RTT and preserve a measured zero.
                    rtt = (
                        "—"
                        if data["rtt_ms"] is None
                        else f"{data['rtt_ms']:.2f}"
                    )

                    # Keep the full timestamp in the CSV and show HH:MM:SS here.
                    item = self.ping_log.insert(
                        "",
                        "end",
                        values=(
                            data["probe"],
                            data["timestamp"][11:19],
                            rtt,
                            data["result"],
                        ),
                    )
                    self.ping_log.see(item)

                    # Recalculate the session statistics after each completed probe.
                    average, jitter, loss, replies = (
                        calculate_stats(self.pings)
                    )

                    # The loss key tracks the percentage of unanswered probes.
                    for key, value in [
                        ("rtt", average),
                        ("jitter", jitter),
                        ("loss", loss),
                    ]:
                        self.values[key].configure(
                            text=(
                                "—"
                                if value is None
                                else f"{value:.2f}"
                            )
                        )

                    self.ping_note.configure(
                        text=(
                            f"{replies} replies / "
                            f"{len(self.pings)} completed probes · "
                            "Missing replies may mean the "
                            "gateway ignores ICMP."
                        ),
                        fg=MUTED,
                    )
                    self.draw()

                elif kind == "ping_error":
                    # Export ping errors separately from completed probes.
                    self.rows.append(data)
                    self.ping_problem = data["result"]

                    self.ping_note.configure(
                        text=(
                            "Gateway ping unavailable: "
                            + data["result"]
                        ),
                        fg=RED,
                    )
                    self.draw()

                elif kind == "done":
                    # Store the final status and unlock the session controls.
                    self.busy = False
                    self.session_status = data
                    self.adapter_box.configure(
                        state="readonly"
                    )

                    for widget in [
                        self.duration_box,
                        self.refresh_button,
                        self.start_button,
                    ]:
                        widget.configure(state="normal")

                    self.stop_button.configure(
                        state="disabled"
                    )
                    self.export_button.configure(
                        state=(
                            "normal" if self.rows
                            else "disabled"
                        )
                    )

                    self.status.configure(
                        text=(
                            data
                            + " · Export before starting another session."
                        ),
                        fg=(
                            RED if data.startswith("Error")
                            else GREEN
                        ),
                    )

        except queue.Empty:
            pass

        # Wait for the monitoring worker to finish before destroying the window.
        if self.closing and (
            self.worker is None
            or not self.worker.is_alive()
        ):
            self.destroy()
            return

        # Check for new messages again in 100 ms, independently of sampling.
        self.after(100, self._poll)

    # 10. Smooth graph animation
    def draw(self):
        """Request a frame without creating duplicate animation loops."""
        self._cancel_graph_animation()
        self._animate_graphs()

    def _cancel_graph_animation(self):
        # Cancel the pending frame before starting another redraw.
        pending = getattr(self, "_graph_after", None)
        if pending is not None:
            self.after_cancel(pending)
        self._graph_after = None

    def _animate_graphs(self):
        """Animate the display while preserving the original measurements."""
        self._graph_after = None
        if self.closing:
            return

        now = time.monotonic()

        if not hasattr(self, "_graph_states"):
            self._graph_states = {}
            self.bind(
                "<Destroy>",
                lambda event: self._cancel_graph_animation()
                if event.widget is self else None,
                add="+",
            )

        # Reset both charts when a new monitoring session begins.
        if getattr(self, "_graph_run", None) != self.run_id:
            self._graph_run = self.run_id
            self._graph_states.clear()

        duration = getattr(self, "duration", 60)

        # Plot each gateway RTT individually. The overview card shows their mean.
        specs = [
            (
                self.rate_chart,
                "Traffic · Mbps   Green: download   Blue: upload",
                self.traffic,
                [
                    ("download_mbps", GREEN),
                    ("upload_mbps", "#4777DA"),
                ],
            ),
            (
                self.ping_chart,
                "Gateway RTT · ms   Red crosses: no echo reply",
                self.pings,
                [("rtt_ms", GREEN)],
            ),
        ]

        animating = False

        for canvas, title, rows, fields in specs:
            # Each chart tracks its own timeline and vertical scale.
            state = self._graph_states.setdefault(
                canvas,
                {
                    "count": 0,
                    "view": 0.0,
                    "from": 0.0,
                    "to": 0.0,
                    "began": now,
                    "span": 1.0,
                    "scale": 1.0,
                    "frame": now,
                },
            )

            # Limit the transition fraction to the range from zero to one.
            fraction = min(
                1.0,
                max(0.0, (now - state["began"]) / state["span"]),
            )

            # Move the endpoint toward the latest sample time.
            view = (
                state["from"]
                + (state["to"] - state["from"]) * fraction
            )

            first_sample = state["count"] == 0 and bool(rows)

            # Start a new transition from the current position as readings arrive.
            if len(rows) != state["count"] and rows:
                latest = rows[-1]["elapsed_s"]
                interval = latest - state["to"]

                if first_sample:
                    # Start at the first real sample.
                    view = rows[0]["elapsed_s"]

                state.update(
                    {
                        "count": len(rows),
                        "from": view,
                        "to": latest,
                        "began": now,
                        # Keep each transition between 0.25 and 1.5 seconds.
                        "span": max(
                            0.25,
                            min(1.5, interval * 1.05),
                        ),
                    }
                )

            state["view"] = view
            animating |= state["to"] - view > 0.000001

            # Reveal measured points and animate the newest segment.
            # Missing ping replies always break the line.
            series = []
            visible_peak = 0.0

            for field, color in fields:
                segments = []
                segment = []
                missing = []
                previous = None

                for row in rows:
                    sample_time = row["elapsed_s"]
                    value = row.get(field)

                    if sample_time > view:
                        if (
                            previous is not None
                            and previous[1] is not None
                            and value is not None
                            and segment
                        ):
                            # Find the fraction between the two sample times.
                            ratio = (
                                (view - previous[0])
                                / (sample_time - previous[0])
                            )
                            # Interpolate for this frame only. CSV rows stay intact.
                            point = (
                                previous[1]
                                + (value - previous[1]) * ratio
                            )
                            segment.append((view, point))
                        break

                    if value is None:
                        if segment:
                            segments.append(segment)
                            segment = []
                        # Save the time of the gap for the red cross.
                        missing.append(sample_time)
                    else:
                        segment.append((sample_time, value))

                    previous = (sample_time, value)

                if segment:
                    segments.append(segment)

                # Find the largest visible value across all lines on this chart.
                visible_peak = max(
                    visible_peak,
                    max(
                        (
                            value
                            for part in segments
                            for _, value in part
                        ),
                        default=0,
                    ),
                )

                series.append((color, segments, missing))

            # Ease the vertical scale so spikes do not make it jump.
            # Aim for 20% headroom above the highest recorded value.
            target_scale = max(
                1.0,
                max(
                    (
                        row.get(field) or 0
                        for row in rows
                        for field, _ in fields
                    ),
                    default=0,
                ) * 1.2,
            )

            dt = max(0.0, now - state["frame"])
            state["frame"] = now

            if first_sample:
                state["scale"] = max(
                    1.0, visible_peak * 1.2
                )

            # Before clamping, the gap to a fixed target halves every 0.1 seconds.
            blend = 1.0 - 0.5 ** (dt / 0.10)
            scale = (
                state["scale"]
                + (target_scale - state["scale"]) * blend
            )

            # Keep visible points inside the plotting area.
            scale = max(
                1.0,
                visible_peak * 1.05,
                scale,
            )

            # Snap to the target once the difference is too small to see.
            if abs(target_scale - scale) < max(
                0.001, target_scale * 0.001
            ):
                scale = target_scale
            else:
                animating = True

            state["scale"] = scale

            # Clear the drawing while keeping the original samples in memory.
            canvas.delete("all")

            if canvas is self.ping_chart and self.ping_problem:
                title = (
                    "Gateway ping unavailable · See Gateway ping tab"
                )

            w = canvas.winfo_width()
            h = canvas.winfo_height()

            if w < 100 or h < 75:
                continue

            left, top = 48, 35
            right, bottom = w - 18, h - 28

            canvas.create_text(
                12,
                14,
                text=title,
                anchor="w",
                fill=MUTED,
                font=(self.face, 9),
            )

            # Space four horizontal grid lines across the current vertical range.
            for i in range(4):
                y = bottom - (bottom - top) * i / 3

                canvas.create_line(
                    left, y, right, y,
                    fill="#E5EBEF",
                )
                canvas.create_text(
                    left - 6,
                    y,
                    text=f"{scale * i / 3:.1f}",
                    anchor="e",
                    fill=MUTED,
                )

            # Mark the start, midpoint and scheduled end of the session.
            for tick in (0, duration / 2, duration):
                canvas.create_text(
                    left + tick / duration * (right - left),
                    h - 12,
                    text=f"{tick:g}s",
                    fill=MUTED,
                )

            for color, segments, missing in series:
                for part in segments:
                    coords = []

                    # Map time to x. Canvas y increases downward from the top.
                    for sample_time, value in part:
                        coords.extend(
                            (
                                left
                                + min(1, sample_time / duration)
                                * (right - left),
                                bottom
                                - value / scale
                                * (bottom - top),
                            )
                        )

                    # A line needs two points, each with an x and y value.
                    if len(coords) >= 4:
                        canvas.create_line(
                            *coords,
                            fill=color,
                            width=2,
                            capstyle="round",
                            joinstyle="round",
                        )

                    # A moving dot highlights the current endpoint.
                    # Each finished segment keeps a dot at its last measured point.
                    x, y = coords[-2:]
                    canvas.create_oval(
                        x - 2.5,
                        y - 2.5,
                        x + 2.5,
                        y + 2.5,
                        fill=color,
                        outline=color,
                    )

                # Mark unanswered probes with red crosses at their recorded times.
                for sample_time in missing:
                    x = (
                        left
                        + min(1, sample_time / duration)
                        * (right - left)
                    )
                    canvas.create_line(
                        x - 3, bottom - 6,
                        x + 3, bottom,
                        fill=RED, width=2,
                    )
                    canvas.create_line(
                        x - 3, bottom,
                        x + 3, bottom - 6,
                        fill=RED, width=2,
                    )

            if not rows:
                empty = (
                    "No ping measurements"
                    if (
                        canvas is self.ping_chart
                        and self.ping_problem
                    )
                    else "Waiting for measurements"
                )
                canvas.create_text(
                    (left + right) / 2,
                    (top + bottom) / 2,
                    text=empty,
                    fill=MUTED,
                    font=(self.face, 10),
                )

        # Finish displaying the last sample after Stop or Complete.
        # Once settled, stop scheduling frames until new data arrives.
        if animating:
            # Request a frame every 33 ms for roughly 30 frames per second.
            self._graph_after = self.after(
                33, self._animate_graphs
            )
    # 11. Socket refresh, CSV export and shutdown
    def refresh_sockets(self):
        # Allow only one socket lookup at a time.
        if self.sockets_busy or self.closing:
            return

        self.sockets_busy = True
        self.socket_button.configure(state="disabled")
        self.socket_note.configure(
            text="Reading visible TCP/UDP sockets…",
            fg=MUTED,
        )
        self.socket_log.delete(
            *self.socket_log.get_children()
        )

        # Send the snapshot or an access error back through the GUI queue.
        def collect():
            try:
                self.events.put(
                    (0, "sockets", socket_snapshot())
                )
            except psutil.AccessDenied:
                self.events.put(
                    (
                        0,
                        "sockets_error",
                        "The OS denied socket visibility. "
                        "Traffic monitoring remains available.",
                    )
                )
            except Exception as exc:
                self.events.put(
                    (
                        0,
                        "sockets_error",
                        "Could not read sockets: " + str(exc),
                    )
                )

        # Read the system socket list in the background so the window stays usable.
        threading.Thread(
            target=collect,
            daemon=True,
        ).start()

    def stop(self):
        if self.busy:
            # Interrupt the workers and let the done message finalize the session.
            self.cancel.set()
            self.stop_button.configure(state="disabled")
            self.status.configure(text="Stopping…")

    def export(self):
        # Export only once the session has ended and records are available.
        if not self.rows or self.busy:
            return

        # Suggest a timestamped filename so separate sessions are easy to identify.
        path = filedialog.asksaveasfilename(
            parent=self,
            defaultextension=".csv",
            initialfile=(
                f"netscope_{datetime.now():%Y%m%d_%H%M%S}.csv"
            ),
            filetypes=[("CSV files", "*.csv")],
        )

        if path:
            try:
                # Export only traffic, probe and error records.
                save_csv(
                    path, self.rows, self.session_status
                )
                self.status.configure(
                    text=(
                        "Traffic and gateway measurements saved to CSV."
                    ),
                    fg=GREEN,
                )
            except OSError as exc:
                messagebox.showerror(
                    "Export failed", str(exc), parent=self
                )

    def close(self):
        # Signal the workers to stop. Let _poll close the window when ready.
        self.closing = True
        self.cancel.set()
        self.start_button.configure(state="disabled")
        self.status.configure(text="Closing…")


# Start the Tkinter event loop when this file runs as a script.
if __name__ == "__main__":
    NetScopeApp().mainloop()