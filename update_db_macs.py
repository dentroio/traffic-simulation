#!/usr/bin/env python3
import json
import sqlite3
import os
import random

# Vendor OUI data
OS_OUIS = {
    "Windows": "F8:B1:56", # Dell
    "Mac": "00:1C:B3",     # Apple
    "Linux": "00:25:90"    # Supermicro
}

def generate_mac(oui):
    suffix = [random.randint(0, 255) for _ in range(3)]
    return f"{oui}:{suffix[0]:02x}:{suffix[1]:02x}:{suffix[2]:02x}"

def determine_os(department):
    dept = (department or "").lower()
    if dept == "engineering" or dept == "development":
        return "Linux"
    elif dept == "it" or dept == "operations":
        return "Mac"
    else:
        return "Windows"  # Sales, Finance, etc.

def update_identities(identities):
    updated = 0
    for ident in identities:
        # We only update user workstations (non-MAB)
        if (ident.get("auth") or "dot1x").lower() == "mab":
            continue
            
        os_type = determine_os(ident.get("department"))
        ident["os"] = os_type
        
        # Give them a newly spoofed MAC matching their OS
        oui = OS_OUIS.get(os_type, "F8:B1:56")
        ident["mac"] = generate_mac(oui)
        updated += 1
    return updated

def main():
    lab_dir = os.path.dirname(os.path.abspath(__file__))
    json_path = os.path.join(lab_dir, "identities1.json")
    db_path = os.path.join(lab_dir, "clarion_lab.db")
    
    # Update JSON
    if os.path.exists(json_path):
        with open(json_path, 'r') as f:
            idents = json.load(f)
        
        updated = update_identities(idents)
        if updated > 0:
            with open(json_path, 'w') as f:
                json.dump(idents, f, indent=2)
            print(f"Updated {updated} user identities in {json_path}")
    
    # Update DB
    if os.path.exists(db_path):
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        
        # Load identities from DB
        rows = conn.execute("SELECT id, data FROM identities").fetchall()
        db_idents = []
        for r in rows:
            db_ident = json.loads(r["data"])
            db_ident["_db_id"] = r["id"]
            db_idents.append(db_ident)
            
        updated = update_identities(db_idents)
        
        if updated > 0:
            for ident in db_idents:
                db_id = ident.pop("_db_id")
                conn.execute("UPDATE identities SET data = ? WHERE id = ?", (json.dumps(ident), db_id))
            conn.commit()
            print(f"Updated {updated} user identities in {db_path}")
        conn.close()

if __name__ == "__main__":
    main()
