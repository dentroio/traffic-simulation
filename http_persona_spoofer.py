#!/usr/bin/env python3
"""
Clarion Lab — Per-Persona HTTP Spoofer
========================================
Runs a lightweight HTTP daemon on port 80 that returns ISE-authentic device
responses: the exact Server: header, HTTP status, and body that real IoT/OT
devices return when ISE performs its active HTTP fingerprinting probe.

Without this, ISE's HTTP probe would override the DHCP-based profile and
re-classify the Pi as a generic Linux device.

Usage:
  # Start (background daemon):
  sudo python3 http_persona_spoofer.py --persona "Camera" --port 80 --daemonize

  # Stop running daemon:
  sudo python3 http_persona_spoofer.py --stop

  # Test mode (foreground, custom port, verbose):
  python3 http_persona_spoofer.py --persona "VoIP Phone" --port 8888 --test

  # List all available personas:
  python3 http_persona_spoofer.py --list-personas

PID file: /tmp/clarion_http_spoofer.pid
Log file: /tmp/clarion_http_spoofer.log  (when daemonized)

Requirements:
  No external dependencies — uses stdlib only.
  Port 80 requires root (use sudo) or CAP_NET_BIND_SERVICE.
"""

import argparse
import logging
import os
import signal
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from textwrap import dedent

# ── PID / log paths ────────────────────────────────────────────────────────
PID_FILE = "/tmp/clarion_http_spoofer.pid"
LOG_FILE = "/tmp/clarion_http_spoofer.log"

# ── Per-persona HTTP definitions ───────────────────────────────────────────
#
# Each entry defines:
#   server_header : Value for the HTTP "Server:" response header.
#                   ISE reads this as the primary HTTP fingerprint signal.
#   status        : HTTP status code to return (usually 200; some devices 401).
#   content_type  : HTTP Content-Type header.
#   body          : Response body (HTML or JSON).  Kept minimal but plausible.
#
# Sources: Wireshark captures + ISE built-in HTTP profiling conditions.
# ─────────────────────────────────────────────────────────────────────────
PERSONA_HTTP = {
    "Badge Reader": {
        "server_header": "Zebra-Technologies/1.0",
        "status":        200,
        "content_type":  "application/json",
        "body": dedent("""\
            {
              "device": "Zebra Badge Reader",
              "model": "ZD420",
              "status": "online",
              "firmware": "CPCL 20.16.8"
            }"""),
    },
    "Camera": {
        # Hikvision IP cameras (Real: App-webs or Boa)
        "server_header": "App-webs/",
        "status":        401,          # Hikvision returns 401 on '/'; ISE recognises this
        "content_type":  "text/html",
        "body": dedent("""\
            <!DOCTYPE html><html><head>
            <title>Network Camera</title>
            </head><body>
            <h2>Network Camera</h2>
            <p>Please authenticate.</p>
            </body></html>"""),
    },
    "Printer": {
        # HP JetDirect web server
        "server_header": "HP HTTP Server; HP LaserJet Pro MFP M227",
        "status":        200,
        "content_type":  "text/html",
        "body": dedent("""\
            <!DOCTYPE html><html><head>
            <title>HP LaserJet Pro</title>
            </head><body>
            <h1>HP LaserJet Pro MFP M227</h1>
            <p>Status: Ready</p>
            <p>Toner: 87%</p>
            </body></html>"""),
    },
    "Environmental Sensor": {
        "server_header": "Honeywell-Web/1.0",
        "status":        200,
        "content_type":  "application/json",
        "body": dedent("""\
            {
              "device": "Honeywell Environmental Sensor",
              "temperature_c": 22.4,
              "humidity_pct": 45.1,
              "status": "nominal"
            }"""),
    },
    "HVAC Controller": {
        "server_header": "Honeywell-Web/2.0",
        "status":        200,
        "content_type":  "text/html",
        "body": dedent("""\
            <!DOCTYPE html><html><head>
            <title>Honeywell HVAC Controller</title>
            </head><body>
            <h1>HVAC Zone Controller</h1>
            <p>Zone 1: 72F | Cooling</p>
            <p>Zone 2: 70F | Idle</p>
            </body></html>"""),
    },
    "Door Lock": {
        # HID EDGE Solo IP readers
        "server_header": "HID-EDGE-Solo/1.0",
        "status":        200,
        "content_type":  "application/json",
        "body": dedent("""\
            {
              "device": "HID EDGE Solo",
              "door": "Main Entrance",
              "state": "locked",
              "last_event": "credential_granted"
            }"""),
    },
    "Display": {
        # Samsung MagicInfo digital signage
        "server_header": "Samsung-MagicInfo/1.0",
        "status":        200,
        "content_type":  "application/json",
        "body": dedent("""\
            {
              "device": "Samsung MagicInfo Display",
              "model": "QM32C",
              "content": "Welcome",
              "status": "playing"
            }"""),
    },
    "VoIP Phone": {
        # Cisco Unified IP Phone 7941G
        "server_header": "Cisco-IOS-HTTP-Server",
        "status":        200,
        "content_type":  "text/html",
        "body": dedent("""\
            <!DOCTYPE html><html><head>
            <title>Cisco IP Phone</title>
            </head><body>
            <h1>Cisco Unified IP Phone 7941G</h1>
            <p>Extension: 4201</p>
            <p>Status: Registered</p>
            <p>Load: TERM41.9-4-2SR3-1S</p>
            </body></html>"""),
    },
    "Robot": {
        # Fanuc CNC / robot controller
        "server_header": "FanucCNC/7.0",
        "status":        200,
        "content_type":  "application/json",
        "body": dedent("""\
            {
              "device": "Fanuc Robot Controller",
              "model": "R-30iB Mate",
              "mode": "auto",
              "position": {"x": 0.0, "y": 0.0, "z": 0.0},
              "status": "idle"
            }"""),
    },
    "Medical Device": {
        # Philips patient monitor
        "server_header": "Philips-Medical/3.0",
        "status":        200,
        "content_type":  "application/json",
        "body": dedent("""\
            {
              "device": "Philips Patient Monitor",
              "model": "IntelliVue MX800",
              "patient_id": "SIMULATED",
              "hr_bpm": 72,
              "spo2_pct": 98,
              "status": "monitoring"
            }"""),
    },
    # OT personas (add_ot_devices.py) — so ISE HTTP probe doesn't reclassify as Linux
    "Field Device": {
        "server_header": "Emerson-Rosemount/1.0",
        "status":        200,
        "content_type":  "application/json",
        "body": dedent("""\
            {"device":"Rosemount 248","type":"Temperature","status":"ok","value":72.5,"unit":"C"}"""),
    },
    "SICK Scanner": {
        "server_header": "SICK-Sensor/1.0",
        "status":        200,
        "content_type":  "application/json",
        "body": dedent("""\
            {"device":"S3000","type":"SafetyScanner","status":"ok","protective_field":"active"}"""),
    },
    "PLC": {
        "server_header": "Siemens-S7-Web/1.0",
        "status":        200,
        "content_type":  "text/html",
        "body": dedent("""\
            <!DOCTYPE html><html><head><title>S7 PLC</title></head><body><h1>Siemens S7</h1><p>Run</p></body></html>"""),
    },
    "HMI": {
        "server_header": "Allen-Bradley-FactoryTalk/1.0",
        "status":        200,
        "content_type":  "text/html",
        "body": dedent("""\
            <!DOCTYPE html><html><head><title>HMI</title></head><body><h1>PanelView</h1></body></html>"""),
    },
    "Industrial Gateway": {
        "server_header": "Moxa-Industrial/1.0",
        "status":        200,
        "content_type":  "application/json",
        "body": '{"device":"ioLogik","status":"online"}',
    },
    "RTU": {
        "server_header": "Emerson-ROC/1.0",
        "status":        200,
        "content_type":  "application/json",
        "body": '{"device":"ROC800","status":"ok"}',
    },
    "DCS Controller": {
        "server_header": "Honeywell-Experion/1.0",
        "status":        200,
        "content_type":  "text/html",
        "body": dedent("""\
            <!DOCTYPE html><html><head><title>Experion</title></head><body><h1>DCS</h1></body></html>"""),
    },
    "Safety Controller": {
        "server_header": "HIMA-Safety/1.0",
        "status":        200,
        "content_type":  "application/json",
        "body": '{"device":"HIMax","safety":"ok"}',
    },
    "Historian": {
        "server_header": "OSIsoft-PI-Web/1.0",
        "status":        200,
        "content_type":  "application/json",
        "body": '{"server":"PI","version":"2022"}',
    },
    "SCADA Server": {
        "server_header": "Microsoft-IIS/10.0",
        "status":        200,
        "content_type":  "text/html",
        "body": dedent("""\
            <!DOCTYPE html><html><head><title>SCADA</title></head><body><h1>WinCC</h1></body></html>"""),
    },
    "Engineering Workstation": {
        "server_header": "Microsoft-IIS/10.0",
        "status":        200,
        "content_type":  "text/html",
        "body": dedent("""\
            <!DOCTYPE html><html><head><title>IIS</title></head><body><h1>Welcome</h1></body></html>"""),
    },
    "Windows": {
        # Microsoft IIS — appears when Windows has IIS running (common on workstations ISE probes)
        "server_header": "Microsoft-IIS/10.0",
        "status":        200,
        "content_type":  "text/html",
        "body": dedent("""\
            <!DOCTYPE html><html><head>
            <title>IIS Windows Server</title>
            </head><body>
            <h1>Welcome</h1>
            <p>Internet Information Services (IIS)</p>
            </body></html>"""),
    },
    "Mac": {
        # macOS Bonjour / mDNSResponder HTTP (seen on Macs with web sharing)
        "server_header": "AirTunes/220.4",
        "status":        200,
        "content_type":  "application/json",
        "body": '{"deviceid":"aa:bb:cc:dd:ee:ff","features":"0x5A7FFFF7,0xE","status":"OK"}',
    },
    "Linux": {
        # Nginx on Ubuntu/Debian — generic Linux workstation fallback
        "server_header": "nginx/1.18.0 (Ubuntu)",
        "status":        200,
        "content_type":  "text/html",
        "body": dedent("""\
            <!DOCTYPE html><html><head>
            <title>Welcome to nginx!</title>
            </head><body>
            <h1>Welcome to nginx!</h1>
            </body></html>"""),
    },
}

# Aliases to match PERSONA_PROFILES / add_ot_devices persona names
ALIASES = {
    "badge reader":           "Badge Reader",
    "camera":                 "Camera",
    "printer":                "Printer",
    "environmental sensor":   "Environmental Sensor",
    "env sensor":             "Environmental Sensor",
    "hvac controller":        "HVAC Controller",
    "hvac":                   "HVAC Controller",
    "door lock":              "Door Lock",
    "display":                "Display",
    "voip phone":             "VoIP Phone",
    "voip":                   "VoIP Phone",
    "robot":                  "Robot",
    "medical device":         "Medical Device",
    "medical":                "Medical Device",
    "field device":           "Field Device",
    "sick scanner":           "SICK Scanner",
    "sick":                   "SICK Scanner",
    "plc":                    "PLC",
    "hmi":                    "HMI",
    "industrial gateway":     "Industrial Gateway",
    "gateway":                "Industrial Gateway",
    "rtu":                    "RTU",
    "dcs controller":         "DCS Controller",
    "safety controller":      "Safety Controller",
    "historian":              "Historian",
    "scada server":           "SCADA Server",
    "scada":                  "SCADA Server",
    "engineering workstation": "Engineering Workstation",
    "eng workstation":        "Engineering Workstation",
    "windows":                "Windows",
    "mac":                    "Mac",
    "linux":                  "Linux",
}


def resolve_persona(name: str) -> dict | None:
    canon = ALIASES.get(name.lower().strip(), name.strip())
    return PERSONA_HTTP.get(canon)


# ── HTTP request handler ──────────────────────────────────────────────────
def make_handler(persona_cfg: dict, verbose: bool = False):
    """Return a handler class bound to the given persona config."""

    class PersonaHandler(BaseHTTPRequestHandler):
        _cfg = persona_cfg

        def do_GET(self):
            self._respond()

        def do_HEAD(self):
            self._respond(body=False)

        def do_POST(self):
            # Consume any body to avoid broken-pipe on the client side
            length = int(self.headers.get("Content-Length", 0))
            if length:
                self.rfile.read(length)
            self._respond()

        def _respond(self, body: bool = True):
            cfg = self._cfg
            encoded = cfg["body"].encode("utf-8")
            self.send_response(cfg["status"])
            self.send_header("Server", cfg["server_header"])
            self.send_header("Content-Type", cfg["content_type"])
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Connection", "close")
            self.end_headers()
            if body:
                self.wfile.write(encoded)

        def log_message(self, fmt, *args):
            if verbose:
                logging.getLogger("http_spoofer").info(
                    "%s - %s", self.client_address[0], fmt % args
                )
            # else suppress per-request logs for clean daemon output

    return PersonaHandler


# ── Daemon helpers ────────────────────────────────────────────────────────
def read_pid() -> int | None:
    try:
        with open(PID_FILE) as f:
            return int(f.read().strip())
    except Exception:
        return None


def write_pid(pid: int) -> None:
    with open(PID_FILE, "w") as f:
        f.write(str(pid))


def stop_daemon() -> None:
    pid = read_pid()
    if pid is None:
        logging.info("No running spoofer found (no PID file).")
        return
    try:
        os.kill(pid, signal.SIGTERM)
        # Wait up to 3s for it to die
        for _ in range(30):
            time.sleep(0.1)
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
        logging.info("Spoofer (PID %d) stopped.", pid)
    except ProcessLookupError:
        logging.info("Process %d already gone.", pid)
    except PermissionError:
        logging.error("Cannot kill PID %d — permission denied.", pid)
    finally:
        try:
            os.remove(PID_FILE)
        except FileNotFoundError:
            pass


def daemonize(log_path: str) -> None:
    """Double-fork to fully detach from the controlling terminal."""
    # First fork
    if os.fork() > 0:
        sys.exit(0)
    os.setsid()
    # Second fork
    if os.fork() > 0:
        sys.exit(0)

    # Redirect stdio to log file
    sys.stdout.flush()
    sys.stderr.flush()
    lf = open(log_path, "a")
    os.dup2(lf.fileno(), sys.stdout.fileno())
    os.dup2(lf.fileno(), sys.stderr.fileno())
    devnull = open(os.devnull)
    os.dup2(devnull.fileno(), sys.stdin.fileno())

    write_pid(os.getpid())


# ── Main ──────────────────────────────────────────────────────────────────
def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [HTTP-SPOOF] %(levelname)s %(message)s"
    )

    parser = argparse.ArgumentParser(
        description="HTTP persona spoofer — serves ISE-authentic responses for the active IoT/OT persona."
    )
    parser.add_argument("--persona", "-p",
                        help="Persona name (e.g. 'Camera', 'VoIP Phone', 'Badge Reader')")
    parser.add_argument("--port", type=int, default=80,
                        help="Port to listen on (default: 80; needs root)")
    parser.add_argument("--daemonize", "-d", action="store_true",
                        help="Run as background daemon (double-fork)")
    parser.add_argument("--stop", action="store_true",
                        help="Stop a running daemon and exit")
    parser.add_argument("--test", action="store_true",
                        help="Run in foreground with verbose request logging")
    parser.add_argument("--list-personas", action="store_true",
                        help="List all persona names and their Server: headers, then exit")
    args = parser.parse_args()

    if args.list_personas:
        print(f"{'Persona':<28} {'Server Header':<45} Status")
        print("-" * 80)
        for name, cfg in sorted(PERSONA_HTTP.items()):
            print(f"{name:<28} {cfg['server_header']:<45} {cfg['status']}")
        sys.exit(0)

    if args.stop:
        stop_daemon()
        sys.exit(0)

    # ── Validate persona ───────────────────────────────────────────────────
    if not args.persona:
        parser.error("--persona is required unless --stop or --list-personas is used.")

    cfg = resolve_persona(args.persona)
    if cfg is None:
        print(f"ERROR: Unknown persona '{args.persona}'. Run with --list-personas to see options.",
              file=sys.stderr)
        sys.exit(1)

    # ── Port binding check ─────────────────────────────────────────────────
    if args.port < 1024 and os.geteuid() != 0:
        print(f"ERROR: Port {args.port} requires root. Run with sudo or use --port 8080.",
              file=sys.stderr)
        sys.exit(1)

    # ── Stop any existing spoofer first ────────────────────────────────────
    if read_pid() is not None:
        stop_daemon()
        time.sleep(0.5)

    verbose = args.test
    handler = make_handler(cfg, verbose=verbose)

    try:
        server = HTTPServer(("0.0.0.0", args.port), handler)
    except OSError as exc:
        print(f"ERROR: Cannot bind to port {args.port}: {exc}", file=sys.stderr)
        sys.exit(1)

    persona_name = ALIASES.get(args.persona.lower().strip(), args.persona.strip())
    logging.info("Starting HTTP spoofer — persona='%s'  port=%d  server_header='%s'",
                 persona_name, args.port, cfg["server_header"])

    if args.daemonize and not args.test:
        logging.info("Daemonizing — logs → %s", LOG_FILE)
        daemonize(LOG_FILE)
        # Re-setup logging after fork (stdio was redirected)
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s [HTTP-SPOOF] %(levelname)s %(message)s",
            force=True
        )
        logging.info("Daemon started (PID %d) for persona='%s' on :%d",
                     os.getpid(), persona_name, args.port)
    else:
        # Foreground — write PID for --stop to work
        write_pid(os.getpid())
        if args.test:
            logging.info("Running in test/foreground mode. Ctrl-C to quit.")

    def _sigterm(_sig, _frame):
        logging.info("SIGTERM received — shutting down.")
        server.server_close()
        try:
            os.remove(PID_FILE)
        except FileNotFoundError:
            pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, _sigterm)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logging.info("Keyboard interrupt — shutting down.")
        server.server_close()
        try:
            os.remove(PID_FILE)
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    main()
