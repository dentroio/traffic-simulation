#!/bin/bash
#
# Clarion Lab Server Startup
# Usage: ./start_servers.sh [role]
# Roles: prod, dev

if [ "$1" == "prod" ]; then
    echo "Starting PRODUCTION Servers on NANO 2..."
    # Sales Site (Port 8090 - Avoids conflict with existing Nginx on Port 80)
    nohup python3 server.py --name "Sales Portal" --color "#27ae60" --port 8090 > sales.log 2>&1 &
    echo "Started Sales Portal on Port 8090"
    
elif [ "$1" == "dev" ]; then
    echo "Starting DEVELOPMENT Servers on NANO 3..."
    # Note: iotdev.netlab.net is hosted by Nginx on Port 80. We won't touch it.
    
    # Dev Site 2: Experimental API (Port 8080)
    nohup python3 server.py --name "Experimental API" --color "#9b59b6" --port 8080 > dev8080.log 2>&1 &
    echo "Started Experimental API on Port 8080"

    # Dev Site 3: Legacy Systems (Port 8081)
    nohup python3 server.py --name "Legacy Dev System" --color "#7f8c8d" --port 8081 > dev8081.log 2>&1 &
    echo "Started Legacy Dev System on Port 8081"
    
    # Dev Site 4: Future Tech (Port 8082)
    nohup python3 server.py --name "Future Tech Portal" --color "#16a085" --port 8082 > dev8082.log 2>&1 &
    echo "Started Future Tech Portal on Port 8082"
    
else
    echo "Usage: $0 [prod|dev]"
    echo "  prod: Run on NANO 2 (Sales Site)"
    echo "  dev:  Run on NANO 3 (Dev Sites)"
fi
