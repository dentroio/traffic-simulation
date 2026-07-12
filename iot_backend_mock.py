#!/usr/bin/env python3
"""
IoT Backend Mock Server

Simple Flask application that hosts 10 IoT persona-specific endpoints
on ports 9001-9010. Each endpoint accepts GET/POST requests and logs
incoming traffic for lab validation.

Deploy to: 192.168.31.2 or Pi-Rebuild-1

Usage:
    python iot_backend_mock.py
    # Or run in background:
    nohup python iot_backend_mock.py > iot_backend.log 2>&1 &
"""

from flask import Flask, request, jsonify
import logging
import datetime
import threading
import os
import sys

# Configure logging
LOG_DIR = "/var/log/clarion_lab"
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(f"{LOG_DIR}/iot_backend.log"),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

# Persona endpoint definitions
ENDPOINTS = {
    9001: {"persona": "Badge Reader", "path": "/badge/events", "methods": ["POST"]},
    9002: {"persona": "Camera", "path": "/camera/stream", "methods": ["POST"]},
    9003: {"persona": "Printer", "path": "/print/jobs", "methods": ["GET", "POST"]},
    9004: {"persona": "Environmental Sensor", "path": "/telemetry", "methods": ["POST"]},
    9005: {"persona": "HVAC Controller", "path": "/hvac/status", "methods": ["POST"]},
    9006: {"persona": "Door Lock", "path": "/lock/events", "methods": ["POST"]},
    9007: {"persona": "Display", "path": "/display/feed", "methods": ["GET"]},
    9008: {"persona": "VoIP Phone", "path": "/voip/register", "methods": ["GET"]},
    9009: {"persona": "Robot", "path": "/robot/telemetry", "methods": ["POST"]},
    9010: {"persona": "Medical Device", "path": "/medical/vitals", "methods": ["POST"]},
    # OT (Operational Technology) endpoints
    9011: {"persona": "PLC",                     "path": "/ot/plc",         "methods": ["GET", "POST"]},
    9012: {"persona": "HMI",                     "path": "/ot/hmi",         "methods": ["GET", "POST"]},
    9013: {"persona": "SCADA Server",            "path": "/ot/scada",       "methods": ["GET", "POST"]},
    9014: {"persona": "Engineering Workstation", "path": "/ot/engineering", "methods": ["GET", "POST"]},
    9015: {"persona": "Historian",               "path": "/ot/historian",   "methods": ["POST"]},
    9016: {"persona": "DCS Controller",          "path": "/ot/dcs",         "methods": ["GET", "POST"]},
    9017: {"persona": "Safety Controller",       "path": "/ot/sis",         "methods": ["GET", "POST"]},
    9018: {"persona": "Field Device",            "path": "/ot/field",       "methods": ["POST"]},
    9019: {"persona": "Industrial Gateway",      "path": "/ot/gateway",     "methods": ["GET", "POST"]},
    9020: {"persona": "RTU",                     "path": "/ot/rtu",         "methods": ["POST"]},
}


def create_app_for_port(port):
    """Create a Flask app instance for a specific port/persona."""
    app = Flask(f"iot_backend_{port}")
    endpoint_info = ENDPOINTS[port]
    persona = endpoint_info["persona"]
    path = endpoint_info["path"]
    methods = endpoint_info["methods"]

    @app.route(path, methods=methods)
    def handle_request():
        timestamp = datetime.datetime.now().isoformat()
        source_ip = request.remote_addr
        method = request.method
        
        # Log request details
        log_entry = {
            "timestamp": timestamp,
            "source_ip": source_ip,
            "persona": persona,
            "port": port,
            "path": path,
            "method": method,
        }
        
        # Include request data if present
        if request.is_json:
            log_entry["data"] = request.get_json()
        elif request.data:
            log_entry["data"] = request.data.decode('utf-8', errors='ignore')[:200]  # Limit size
        
        logger.info(f"[{persona}] {method} {path} from {source_ip}")
        
        # Return persona-specific response
        response = {
            "status": "ok",
            "timestamp": timestamp,
            "persona": persona,
            "message": f"{persona} endpoint received {method} request"
        }
        
        # Add persona-specific response fields
        if persona == "Badge Reader":
            response["event_logged"] = True
        elif persona == "Camera":
            response["frame_id"] = f"frame_{timestamp}"
        elif persona == "Printer":
            response["queue_length"] = 0
        elif persona == "Environmental Sensor":
            response["status"] = "received"
        elif persona == "HVAC Controller":
            response["zone"] = "ok"
        elif persona == "Door Lock":
            response["lock_status"] = "logged"
        elif persona == "Display":
            response["content"] = "display_feed_data"
        elif persona == "VoIP Phone":
            response["registered"] = True
        elif persona == "Robot":
            response["telemetry_logged"] = True
        elif persona == "Medical Device":
            response["vitals_received"] = True
        elif persona == "PLC":
            response["plc_status"] = "running"
        elif persona == "HMI":
            response["screen"] = "active"
        elif persona == "SCADA Server":
            response["scada_status"] = "online"
        elif persona == "Engineering Workstation":
            response["project_loaded"] = True
        elif persona == "Historian":
            response["records_written"] = 1
        elif persona == "DCS Controller":
            response["dcs_status"] = "running"
        elif persona == "Safety Controller":
            response["sis_status"] = "normal"
        elif persona == "Field Device":
            response["reading_accepted"] = True
        elif persona == "Industrial Gateway":
            response["tunnel_status"] = "up"
        elif persona == "RTU":
            response["rtu_status"] = "reporting"

        return jsonify(response), 200

    @app.route("/health", methods=["GET"])
    def health():
        """Health check endpoint."""
        return jsonify({
            "status": "healthy",
            "persona": persona,
            "port": port,
            "timestamp": datetime.datetime.now().isoformat()
        }), 200

    @app.route("/", methods=["GET"])
    def root():
        """Root endpoint with info."""
        return jsonify({
            "service": "Clarion Lab IoT Backend Mock",
            "persona": persona,
            "port": port,
            "endpoints": [path, "/health"],
            "methods": methods,
            "timestamp": datetime.datetime.now().isoformat()
        }), 200

    return app


def run_app(port):
    """Run a Flask app on a specific port."""
    app = create_app_for_port(port)
    logger.info(f"Starting {ENDPOINTS[port]['persona']} endpoint on port {port}")
    try:
        app.run(host='0.0.0.0', port=port, debug=False, use_reloader=False)
    except Exception as e:
        logger.error(f"Error starting app on port {port}: {e}")


def main():
    """Start all 10 Flask apps on separate threads."""
    logger.info("=" * 80)
    logger.info("Starting Clarion Lab IoT Backend Mock Server")
    logger.info("=" * 80)
    
    threads = []
    for port in ENDPOINTS.keys():
        thread = threading.Thread(target=run_app, args=(port,), daemon=True)
        thread.start()
        threads.append(thread)
        logger.info(f"Started thread for port {port} ({ENDPOINTS[port]['persona']})")
    
    logger.info("=" * 80)
    logger.info("All IoT backend endpoints running:")
    for port, info in ENDPOINTS.items():
        logger.info(f"  http://0.0.0.0:{port}{info['path']} - {info['persona']}")
    logger.info("=" * 80)
    logger.info("Press Ctrl+C to stop")
    
    # Keep main thread alive
    try:
        for thread in threads:
            thread.join()
    except KeyboardInterrupt:
        logger.info("Shutting down IoT backend mock server...")
        sys.exit(0)


if __name__ == "__main__":
    main()
