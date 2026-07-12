#!/usr/bin/env python3
"""
Simple TCP listeners on realistic IoT/OT ports.

This is intentionally lightweight: runners only need successful TCP
connections so Clarion sees flows on realistic destination ports.
"""

import logging
import socket
import threading
import time


PORTS = {
    443: "Badge Reader",
    80: "Display",
    554: "Camera",
    1883: "Environmental Sensor",
    5060: "VoIP Phone",
    47808: "HVAC Controller",
    8883: "Door Lock",
    9100: "Printer",
    104: "Medical Device",
    502: "PLC",
    44818: "Industrial Gateway",
}


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - [RealPortIoT] - %(message)s",
    handlers=[logging.FileHandler("/tmp/real_port_iot_backend.log"), logging.StreamHandler()],
)
logger = logging.getLogger("RealPortIoT")


def serve(port: int, label: str) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(128)
    logger.info("Listening on tcp/%s for %s", port, label)
    while True:
        conn, addr = server.accept()
        try:
            logger.info("Accepted %s connection from %s:%s", label, addr[0], addr[1])
            try:
                conn.sendall(f"{label} tcp/{port} ready\n".encode("utf-8"))
            except OSError:
                pass
        finally:
            conn.close()


def main() -> None:
    threads = []
    for port, label in PORTS.items():
        thread = threading.Thread(target=serve, args=(port, label), daemon=True)
        thread.start()
        threads.append(thread)
    logger.info("All TCP listeners started")
    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
