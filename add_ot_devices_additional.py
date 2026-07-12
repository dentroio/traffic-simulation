#!/usr/bin/env python3
"""
Add an additional batch of OT devices to the Clarion Lab orchestrator DB.

This script clones the 50 OT templates in add_ot_devices.py but generates:
- unique device names (suffix "-x2")
- unique MAC addresses (deterministic offset from each template MAC)
- the same persona and department as existing OT identities
- existing group memberships copied from matching current identities, when present

Usage:
  python3 add_ot_devices_additional.py --url http://192.168.20.95:5000 --count 50
  python3 add_ot_devices_additional.py --url http://192.168.20.95:5000 --dry-run
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from copy import deepcopy

from add_ot_devices import ORCHESTRATOR_URL, OT_DEVICES


def get_identities(base_url: str) -> list:
    req = urllib.request.Request(f"{base_url}/api/identities")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def set_identities(base_url: str, identities: list) -> dict:
    data = json.dumps(identities).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/api/identities",
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def mac_to_int(mac: str) -> int:
    return int(mac.replace(":", ""), 16)


def int_to_mac(value: int) -> str:
    hex12 = f"{value:012x}"
    return ":".join(hex12[i : i + 2] for i in range(0, 12, 2))


def generate_unique_mac(base_mac: str, existing_macs: set[str], seed: int) -> str:
    base = mac_to_int(base_mac)
    step = 0x000100
    candidate = base + (seed * step)
    while True:
        mac = int_to_mac(candidate).lower()
        if mac not in existing_macs:
            return mac
        candidate += step


def main() -> int:
    parser = argparse.ArgumentParser(description="Add additional OT devices")
    parser.add_argument("--url", default=ORCHESTRATOR_URL, help="Orchestrator base URL")
    parser.add_argument("--count", type=int, default=50, help="How many additional OT devices to add")
    parser.add_argument("--name-suffix", default="-x2", help="Suffix appended to each cloned device_name")
    parser.add_argument("--dry-run", action="store_true", help="Print planned changes without writing")
    args = parser.parse_args()

    if args.count < 1:
        print("ERROR: --count must be >= 1", file=sys.stderr)
        return 1

    try:
        current = get_identities(args.url)
    except Exception as exc:
        print(f"ERROR: Could not fetch current identities: {exc}", file=sys.stderr)
        return 1

    existing_names = {i.get("device_name", "").lower() for i in current}
    existing_macs = {i.get("mac", "").lower() for i in current}

    # Copy current groups from same-name identity when available.
    groups_by_name = {
        i.get("device_name"): i.get("groups", [])
        for i in current
        if i.get("device_name")
    }
    known_groups = {g for i in current for g in i.get("groups", [])}

    planned: list[dict] = []
    name_collisions: list[str] = []

    for idx, template in enumerate(OT_DEVICES):
        if len(planned) >= args.count:
            break

        dev = deepcopy(template)
        base_name = dev["device_name"]
        new_name = f"{base_name}{args.name_suffix}"
        if new_name.lower() in existing_names:
            name_collisions.append(new_name)
            continue
        dev["device_name"] = new_name

        # Keep same persona/department and copy existing groups if they exist.
        inherited_groups = groups_by_name.get(base_name, dev.get("groups", []))
        if inherited_groups:
            dev["groups"] = inherited_groups
        elif "OT" in known_groups:
            dev["groups"] = ["OT"]

        new_mac = generate_unique_mac(
            base_mac=template["mac"],
            existing_macs=existing_macs,
            seed=2 + idx,
        )
        dev["mac"] = new_mac

        existing_names.add(new_name.lower())
        existing_macs.add(new_mac)
        planned.append(dev)

    if name_collisions:
        print("WARNING: Some generated names already exist:")
        for name in name_collisions:
            print(f"  {name}")

    if len(planned) < args.count:
        print(
            f"ERROR: Could only prepare {len(planned)} devices (requested {args.count}).",
            file=sys.stderr,
        )
        return 1

    print(f"Orchestrator: {args.url}")
    print(f"Current identities: {len(current)}")
    print(f"Prepared additional OT devices: {len(planned)}")

    persona_counts: dict[str, int] = {}
    for dev in planned:
        persona = dev.get("persona", "UNKNOWN")
        persona_counts[persona] = persona_counts.get(persona, 0) + 1

    print("Planned personas:")
    for persona, count in sorted(persona_counts.items()):
        print(f"  {persona:<25} {count}")

    if args.dry_run:
        print("[dry-run] No changes written.")
        return 0

    merged = current + planned
    try:
        result = set_identities(args.url, merged)
    except Exception as exc:
        print(f"ERROR: Could not update identities: {exc}", file=sys.stderr)
        return 1

    print(f"Result: {result}")
    print(f"Total identities now: {len(merged)}")
    print(f"Added: {len(planned)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
