from flask import Flask, render_template, request, jsonify
import argparse
import random
import time
import sys
import os

app = Flask(__name__)

# Defaults
SITE_NAME = "NetLab Server"
BG_COLOR = "#f4f4f4"

@app.route('/')
def home():
    # Log the access for visibility
    print(f"ACCESS: {request.remote_addr} -> {SITE_NAME} [/]")
    return render_template('index.html', site_name=SITE_NAME, bg_color=BG_COLOR)

@app.route('/api/status', methods=['GET', 'POST'])
def status():
    # Log the access
    print(f"API: {request.remote_addr} -> {SITE_NAME} [/api/status]")
    return jsonify({
        "status": "online", 
        "server": SITE_NAME, 
        "load": random.randint(1, 100),
        "timestamp": time.time()
    })

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Clarion Lab Web Server")
    parser.add_argument("--port", type=int, default=80, help="Port to listen on")
    parser.add_argument("--name", default="NetLab generic", help="Site Name (e.g. Sales)")
    parser.add_argument("--color", default="#3498db", help="Header Color (Hex)")
    
    args = parser.parse_args()
    
    SITE_NAME = args.name
    BG_COLOR = args.color
    
    print(f"Starting {SITE_NAME} on port {args.port}...")
    try:
        app.run(host='0.0.0.0', port=args.port)
    except PermissionError:
        print("Error: Permission denied. Try running with sudo for port 80, or use --port 8080")
