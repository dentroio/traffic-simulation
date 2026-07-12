#!/bin/bash
PASS='C!sco#123'
for site in code.netlab.net Engineering.netlab.net finance.netlab.net thehub.netlab.net mab.netlab.net cmdb.netlab.net; do
    echo "$PASS" | sudo -S rm -f "/etc/nginx/sites-enabled/$site"
done

for site in code.netlab.net Engineering.netlab.net finance.netlab.net thehub.netlab.net mab.netlab.net cmdb.netlab.net; do
    if [ -f "/etc/nginx/sites-available/$site" ]; then
        echo "Enabling $site"
        echo "$PASS" | sudo -S ln -sf "/etc/nginx/sites-available/$site" "/etc/nginx/sites-enabled/$site"
    fi
done

echo "$PASS" | sudo -S nginx -t && echo "$PASS" | sudo -S systemctl reload nginx
