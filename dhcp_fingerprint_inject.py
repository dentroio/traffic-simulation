#!/usr/bin/env python3
"""
Clarion Lab — DHCP Fingerprint Injector
========================================
Performs a raw DHCP Discover→Offer→Request→Ack handshake using scapy,
injecting exact per-persona DHCP options (55/60/43) so that ISE's profiling
engine classifies the device correctly — matching the real IoT/OT vendor.

Why not just use NetworkManager?
  NM cannot set DHCP Option 55 (parameter_request_list) from nmcli.
  Scapy gives us full control over every DHCP option byte.

If the interface already has an IP (NM already got a lease), this script
sends the fingerprinted DISCOVER/REQUEST purely for ISE's benefit and does
NOT override the existing IP/routes (--apply-ip defaults to False when an
existing IP is detected).

Usage:
  sudo python3 dhcp_fingerprint_inject.py \\
      --interface wlan0 \\
      --mac 54:C4:15:aa:11:01 \\
      --persona "Camera" \\
      --hostname camera-01

  # Dry-run (print packet summary, don't send):
  sudo python3 dhcp_fingerprint_inject.py \\
      --dry-run --persona "Camera" --mac 54:C4:15:aa:11:01 --interface eth0

Requirements:
  pip3 install scapy
  Must run as root (CAP_NET_RAW required for raw socket send/receive).
"""

import argparse
import logging
import os
import random
import socket
import struct
import subprocess
import sys
import time

# ── Scapy import (suppress the IPv6 warning on Pi) ──────────────────────────
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
try:
    from scapy.all import (
        Ether, IP, UDP, BOOTP, DHCP,
        sendp, sniff, conf, RandShort, get_if_hwaddr, get_if_list
    )
    from scapy.layers.dhcp import DHCPTypes
except ImportError:
    print("ERROR: scapy is not installed.  Run: pip3 install scapy", file=sys.stderr)
    sys.exit(1)

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [DHCP-FP] %(levelname)s %(message)s"
)
log = logging.getLogger("dhcp_fingerprint_inject")

# ── Per-persona DHCP fingerprint database ────────────────────────────────────
#
# option_55  : Parameter Request List  (DHCP option 55)
#              Each byte is a DHCP option number the client "requests".
#              ISE/profiling engines use this as one of the primary OS signals.
#
# option_60  : Vendor Class Identifier (DHCP option 60)
#              Free-form ASCII string broadcast by the client.
#
# option_43  : Vendor-Specific Information (DHCP option 43)
#              Raw bytes.  Most IoT devices leave this empty; Cisco VoIP uses it.
#
# Sources: Wireshark captures of real devices + ISE built-in profiling policies.
# ─────────────────────────────────────────────────────────────────────────────
PERSONA_DHCP = {
    # ── IoT / OT devices ────────────────────────────────────────────────────
    "Badge Reader": {
        "option_55":  [1, 3, 6, 12, 15],
        "option_60":  "Zebra Technologies",
        "option_43":  b"",
    },
    "Camera": {
        # Hikvision IP cameras — minimal PRL, distinctive VCI
        "option_55":  [1, 3, 6, 12],
        "option_60":  "Hikvision_Camera",
        "option_43":  b"\x01\x04cam1",   # sub-option 1 = device-type
    },
    "Printer": {
        # HP JetDirect / LaserJet
        "option_55":  [1, 3, 6, 9, 15],
        "option_60":  "Hewlett-Packard.HP",
        "option_43":  b"",
    },
    "Environmental Sensor": {
        "option_55":  [1, 3, 6, 12],
        "option_60":  "Honeywell Sensor",
        "option_43":  b"",
    },
    "HVAC Controller": {
        "option_55":  [1, 3, 6, 12],
        "option_60":  "Honeywell HVAC",
        "option_43":  b"",
    },
    "Door Lock": {
        "option_55":  [1, 3, 6, 12],
        "option_60":  "HID Door Access",
        "option_43":  b"",
    },
    "Display": {
        "option_55":  [1, 3, 6, 12],
        "option_60":  "Samsung Display",
        "option_43":  b"",
    },
    "VoIP Phone": {
        # Cisco 7941G — requests NTP (42), has well-known TFTP sub-option in opt-43
        "option_55":  [1, 3, 6, 15, 42],
        "option_60":  "Cisco Systems, Inc. IP Phone 7941G",
        # opt-43 sub-option 150 = TFTP server IP (4 bytes, here 0.0.0.0 — placeholder)
        "option_43":  b"\x96\x04\x00\x00\x00\x00",
    },
    "Robot": {
        "option_55":  [1, 3, 6, 12],
        "option_60":  "Fanuc Robot Controller",
        "option_43":  b"",
    },
    "Medical Device": {
        "option_55":  [1, 3, 6, 12, 15],
        "option_60":  "Philips Medical Patient Monitor",
        "option_43":  b"",
    },

    # ── OT (Operational Technology) — add_ot_devices.py personas ─────────────
    "Field Device": {
        # Emerson Rosemount / Endress+Hauser style — smart field instruments
        "option_55":  [1, 3, 6, 12],
        "option_60":  "Emerson-Rosemount",
        "option_43":  b"",
    },
    "SICK Scanner": {
        # SICK AG safety laser scanners / sensors — so ISE can match and not show "unknown"
        "option_55":  [1, 3, 6, 12],
        "option_60":  "SICK-AG",
        "option_43":  b"",
    },
    "PLC": {
        "option_55":  [1, 3, 6, 12],
        "option_60":  "Siemens-S7",
        "option_43":  b"",
    },
    "HMI": {
        "option_55":  [1, 3, 6, 12, 15],
        "option_60":  "Allen-Bradley-HMI",
        "option_43":  b"",
    },
    "Industrial Gateway": {
        "option_55":  [1, 3, 6, 12],
        "option_60":  "Moxa-Industrial",
        "option_43":  b"",
    },
    "RTU": {
        "option_55":  [1, 3, 6, 12],
        "option_60":  "Emerson-ROC",
        "option_43":  b"",
    },
    "DCS Controller": {
        "option_55":  [1, 3, 6, 12],
        "option_60":  "Honeywell-Experion",
        "option_43":  b"",
    },
    "Safety Controller": {
        "option_55":  [1, 3, 6, 12],
        "option_60":  "HIMA-Safety",
        "option_43":  b"",
    },
    "Historian": {
        "option_55":  [1, 3, 6, 12, 15],
        "option_60":  "OSIsoft-PI",
        "option_43":  b"",
    },
    "SCADA Server": {
        # Distinct Option 60 so ISE can match "SCADA-Server" and override OUI-based Dell-Device
        "option_55":  [1, 3, 6, 12, 15],
        "option_60":  "SCADA-Server",
        "option_43":  b"",
    },
    "Engineering Workstation": {
        # Distinct so ISE can override Dell/HP OUI when used for OT workstations
        "option_55":  [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252],
        "option_60":  "Engineering-Workstation",
        "option_43":  b"",
    },

    # ── Workstation OS types ─────────────────────────────────────────────────
    "Windows": {
        # Windows 10/11 DHCP fingerprint — the longest PRL in the game
        "option_55":  [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252],
        "option_60":  "MSFT 5.0",
        "option_43":  b"",
    },
    "Mac": {
        # macOS 12+ / Apple
        "option_55":  [1, 3, 6, 15, 119, 95, 252, 44, 46, 47],
        "option_60":  "AAPLBSDPC",
        "option_43":  b"",
    },
    "Linux": {
        # dhcpcd on Raspberry Pi OS / Ubuntu
        "option_55":  [1, 28, 2, 3, 15, 6],
        "option_60":  "dhcpcd-9.4.1:Linux-6.1.21-v8+:aarch64:BCM2835",
        "option_43":  b"",
    },
}

# Aliases so callers can pass the same names used in PERSONA_PROFILES / add_ot_devices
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
    """Return DHCP fingerprint dict for a persona name (case-insensitive)."""
    canon = ALIASES.get(name.lower().strip(), name.strip())
    return PERSONA_DHCP.get(canon)


def mac_str_to_bytes(mac: str) -> bytes:
    """Convert 'aa:bb:cc:dd:ee:ff' → bytes."""
    return bytes(int(x, 16) for x in mac.strip().split(":"))


def interface_has_ip(interface: str) -> str | None:
    """Return the current IPv4 address on *interface*, or None if not assigned."""
    try:
        result = subprocess.run(
            ["ip", "-4", "addr", "show", interface],
            capture_output=True, text=True, check=False
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("inet "):
                return line.split()[1].split("/")[0]
    except Exception:
        pass
    return None


def apply_ip_to_interface(interface: str, ip: str, mask: str, gateway: str) -> None:
    """Apply leased IP / gateway to the interface (only when NM hasn't done so)."""
    try:
        # Flush existing addresses
        subprocess.run(["ip", "addr", "flush", "dev", interface], check=False)
        # Add the new address
        subprocess.run(["ip", "addr", "add", f"{ip}/{mask}", "dev", interface], check=False)
        subprocess.run(["ip", "link", "set", interface, "up"], check=False)
        # Add default route
        subprocess.run(["ip", "route", "add", "default", "via", gateway, "dev", interface],
                       check=False)
        log.info("Applied IP %s/mask=%s gw=%s to %s", ip, mask, gateway, interface)
    except Exception as exc:
        log.warning("Could not apply IP: %s", exc)


def save_lease(interface: str, ip: str, gateway: str, dns: list[str], lease_time: int) -> None:
    """Write a minimal lease file for other scripts to read."""
    path = f"/tmp/clarion_dhcp_{interface}.lease"
    try:
        with open(path, "w") as f:
            f.write(f"interface={interface}\n")
            f.write(f"ip={ip}\n")
            f.write(f"gateway={gateway}\n")
            f.write(f"dns={','.join(dns)}\n")
            f.write(f"lease_time={lease_time}\n")
            f.write(f"timestamp={int(time.time())}\n")
        log.info("Lease saved to %s", path)
    except Exception as exc:
        log.warning("Could not save lease file: %s", exc)


def build_discover(mac_bytes: bytes, mac_str: str, hostname: str,
                   fp: dict, xid: int) -> Ether:
    """Build a DHCPDISCOVER packet with the persona fingerprint."""
    dhcp_options = [
        ("message-type", "discover"),
        ("param_req_list", bytes(fp["option_55"])),
    ]
    if fp["option_60"]:
        dhcp_options.append(("vendor_class_id", fp["option_60"].encode()))
    if fp["option_43"]:
        dhcp_options.append((43, fp["option_43"]))
    if hostname:
        dhcp_options.append(("hostname", hostname.encode()))
    dhcp_options.append("end")

    pkt = (
        Ether(src=mac_str, dst="ff:ff:ff:ff:ff:ff") /
        IP(src="0.0.0.0", dst="255.255.255.255") /
        UDP(sport=68, dport=67) /
        BOOTP(chaddr=mac_bytes, xid=xid, flags=0x8000) /
        DHCP(options=dhcp_options)
    )
    return pkt


def build_request(mac_bytes: bytes, mac_str: str, hostname: str,
                  fp: dict, xid: int, offered_ip: str, server_ip: str) -> Ether:
    """Build a DHCPREQUEST packet (in SELECTING state — broadcast)."""
    dhcp_options = [
        ("message-type", "request"),
        ("server_id", server_ip),
        ("requested_addr", offered_ip),
        ("param_req_list", bytes(fp["option_55"])),
    ]
    if fp["option_60"]:
        dhcp_options.append(("vendor_class_id", fp["option_60"].encode()))
    if fp["option_43"]:
        dhcp_options.append((43, fp["option_43"]))
    if hostname:
        dhcp_options.append(("hostname", hostname.encode()))
    dhcp_options.append("end")

    pkt = (
        Ether(src=mac_str, dst="ff:ff:ff:ff:ff:ff") /
        IP(src="0.0.0.0", dst="255.255.255.255") /
        UDP(sport=68, dport=67) /
        BOOTP(chaddr=mac_bytes, xid=xid, flags=0x8000) /
        DHCP(options=dhcp_options)
    )
    return pkt


def parse_offer(pkt) -> dict | None:
    """Extract key fields from a DHCPOFFER or DHCPACK packet."""
    try:
        if not pkt.haslayer(DHCP):
            return None
        opts = {opt[0]: opt[1] for opt in pkt[DHCP].options if isinstance(opt, tuple)}
        msg_type = opts.get("message-type", 0)
        # 2 = OFFER, 5 = ACK
        if msg_type not in (2, 5):
            return None

        ip        = pkt[BOOTP].yiaddr
        server_id = opts.get("server_id", pkt[IP].src if pkt.haslayer(IP) else "0.0.0.0")
        subnet    = opts.get("subnet_mask", "255.255.255.0")
        gateway   = opts.get("router", "0.0.0.0")
        if isinstance(gateway, (bytes, bytearray)):
            gateway = socket.inet_ntoa(gateway[:4])
        dns_raw   = opts.get("name_server", [])
        if isinstance(dns_raw, str):
            dns = [dns_raw]
        elif isinstance(dns_raw, (bytes, bytearray)):
            dns = [socket.inet_ntoa(dns_raw[i:i+4]) for i in range(0, len(dns_raw), 4)]
        else:
            dns = list(dns_raw) if dns_raw else []
        lease_time = opts.get("lease_time", 3600)
        return {
            "type":       msg_type,
            "ip":         ip,
            "server_id":  server_id if isinstance(server_id, str) else socket.inet_ntoa(server_id),
            "subnet":     subnet    if isinstance(subnet, str)    else socket.inet_ntoa(subnet),
            "gateway":    gateway,
            "dns":        dns,
            "lease_time": lease_time,
        }
    except Exception as exc:
        log.debug("parse_offer error: %s", exc)
        return None


def run_dhcp_fingerprint(
    interface: str,
    mac_str: str,
    persona: str,
    hostname: str,
    force_apply: bool = False,
    timeout: int = 10,
    dry_run: bool = False,
) -> bool:
    """
    Main entry point.  Returns True on success (ACK received), False on failure.

    If the interface already has an IP and force_apply is False, the leased IP
    from the ACK is NOT applied — the handshake is done purely to trigger ISE
    profiling via the fingerprinted DISCOVER/REQUEST.
    """
    fp = resolve_persona(persona)
    if fp is None:
        log.error("Unknown persona '%s'. Available: %s", persona, sorted(PERSONA_DHCP))
        return False

    mac_str = mac_str.lower().strip()
    try:
        mac_bytes = mac_str_to_bytes(mac_str)
    except Exception:
        log.error("Invalid MAC address: %s", mac_str)
        return False

    xid = random.randint(1, 0xFFFFFFFF)
    log.info("Persona=%s  MAC=%s  hostname=%s  interface=%s  xid=0x%08X",
             persona, mac_str, hostname or "(none)", interface, xid)
    log.info("DHCP options → PRL=%s  VCI='%s'  opt43=%r",
             fp["option_55"], fp["option_60"], fp["option_43"])

    if dry_run:
        discover = build_discover(mac_bytes, mac_str, hostname, fp, xid)
        log.info("=== DRY RUN — DISCOVER packet (not sent) ===")
        discover.show()
        return True

    # Check if interface is up and exists
    if interface not in get_if_list():
        log.error("Interface '%s' not found. Available: %s", interface, get_if_list())
        return False

    # Determine if we should apply the IP after ACK
    existing_ip = interface_has_ip(interface)
    apply_ip = force_apply or (existing_ip is None)
    if existing_ip and not force_apply:
        log.info("Interface %s already has IP %s — will complete handshake for ISE profiling "
                 "but NOT override existing IP/routes.", interface, existing_ip)

    # ── Phase 1: Send DISCOVER ────────────────────────────────────────────────
    discover = build_discover(mac_bytes, mac_str, hostname, fp, xid)
    log.info("Sending DHCPDISCOVER on %s ...", interface)

    offer_result: dict | None = None

    def on_offer(pkt):
        nonlocal offer_result
        if pkt.haslayer(BOOTP) and pkt[BOOTP].xid == xid:
            parsed = parse_offer(pkt)
            if parsed:
                offer_result = parsed

    # Suppress scapy ARP noise
    conf.checkIPaddr = False

    sendp(discover, iface=interface, verbose=False)
    sniff(iface=interface, filter="udp and (port 67 or port 68)",
          prn=on_offer, timeout=timeout, stop_filter=lambda _: offer_result is not None)

    if offer_result is None:
        log.warning("No DHCPOFFER received within %ds on %s. DHCP server may be silent.", timeout, interface)
        return False

    offered_ip = offer_result["ip"]
    server_id  = offer_result["server_id"]
    log.info("DHCPOFFER: IP=%s  server=%s  gw=%s", offered_ip, server_id, offer_result["gateway"])

    # ── Phase 2: Send REQUEST ─────────────────────────────────────────────────
    request = build_request(mac_bytes, mac_str, hostname, fp, xid, offered_ip, server_id)
    log.info("Sending DHCPREQUEST for %s ...", offered_ip)

    ack_result: dict | None = None

    def on_ack(pkt):
        nonlocal ack_result
        if pkt.haslayer(BOOTP) and pkt[BOOTP].xid == xid:
            parsed = parse_offer(pkt)
            if parsed and parsed["type"] == 5:
                ack_result = parsed

    sendp(request, iface=interface, verbose=False)
    sniff(iface=interface, filter="udp and (port 67 or port 68)",
          prn=on_ack, timeout=timeout, stop_filter=lambda _: ack_result is not None)

    if ack_result is None:
        log.warning("No DHCPACK received within %ds. Handshake may still have triggered ISE probe.", timeout)
        return False

    log.info("DHCPACK received: IP=%s  lease=%ss  gw=%s  dns=%s",
             ack_result["ip"], ack_result["lease_time"],
             ack_result["gateway"], ack_result["dns"])

    # ── Phase 3: Apply IP (only if needed) ───────────────────────────────────
    if apply_ip:
        apply_ip_to_interface(interface, ack_result["ip"],
                              ack_result["subnet"], ack_result["gateway"])
    else:
        log.info("Skipping IP apply — interface already has %s (ISE fingerprint injected).", existing_ip)

    # Save lease regardless so other scripts can read it
    save_lease(interface, ack_result["ip"], ack_result["gateway"],
               ack_result["dns"], ack_result["lease_time"])

    log.info("DHCP fingerprint injection complete for persona='%s' on %s", persona, interface)
    return True


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Inject per-persona DHCP fingerprint (Opt 55/60/43) via raw scapy packets."
    )
    parser.add_argument("--interface", "-i", required=True,
                        help="Network interface to use (e.g. wlan0, eth0)")
    parser.add_argument("--mac", "-m", required=True,
                        help="Source MAC address to spoof (e.g. 54:C4:15:aa:11:01)")
    parser.add_argument("--persona", "-p", required=True,
                        help="Persona/device type (e.g. 'Camera', 'Badge Reader', 'Windows')")
    parser.add_argument("--hostname", default="",
                        help="DHCP hostname (option 12) to send (e.g. camera-01)")
    parser.add_argument("--timeout", type=int, default=10,
                        help="Seconds to wait for DHCP server reply (default: 10)")
    parser.add_argument("--force-apply", action="store_true",
                        help="Apply leased IP even if interface already has one (dangerous: may break NM)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Print packet summary without sending anything")
    parser.add_argument("--list-personas", action="store_true",
                        help="Print all supported persona names and exit")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Enable debug logging")
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if args.list_personas:
        print("Supported persona names:")
        for name in sorted(PERSONA_DHCP):
            fp = PERSONA_DHCP[name]
            print(f"  {name:<28} VCI='{fp['option_60']}'  PRL={fp['option_55']}")
        sys.exit(0)

    if not args.dry_run and os.geteuid() != 0:
        print("ERROR: Must run as root (sudo) for raw packet access.", file=sys.stderr)
        sys.exit(1)

    success = run_dhcp_fingerprint(
        interface=args.interface,
        mac_str=args.mac,
        persona=args.persona,
        hostname=args.hostname,
        force_apply=args.force_apply,
        timeout=args.timeout,
        dry_run=args.dry_run,
    )
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
