#!/bin/bash
# Ultra-Robust Deployment script for Clarion Security Gateway
# Usage: ./deploy_gateway.sh

REMOTE_HOST="192.168.30.2"
REMOTE_USER="steve"
REMOTE_PASS='C!sco#123'
GATEWAY_DIR="/home/steve/clarion-gateway"

echo "=== Packaging Gateway ==="
tar -czf gateway.tar.gz app.py db.py requirements.txt templates/ certs/ nginx/

echo "=== Uploading Gateway to $REMOTE_HOST ==="
sshpass -p "$REMOTE_PASS" scp -o StrictHostKeyChecking=no gateway.tar.gz $REMOTE_USER@$REMOTE_HOST:/home/steve/

# Create a remote script to handle the sudo parts safely
cat << 'REMOTESCRIPT' > remote_deploy.sh
#!/bin/bash
PASS='C!sco#123'
GATEWAY_DIR="/home/steve/clarion-gateway"

echo "=== Authenticating Sudo ==="
echo "$PASS" | sudo -S -v

echo "=== Extracting Core ==="
mkdir -p $GATEWAY_DIR
tar -xzf gateway.tar.gz -C $GATEWAY_DIR

echo "=== Installing Python Dependencies ==="
/usr/bin/pip3 install --user -r $GATEWAY_DIR/requirements.txt

echo "=== Setting up Certificates ==="
sudo mkdir -p /etc/nginx/ssl
sudo cp $GATEWAY_DIR/certs/clarion.crt /etc/nginx/ssl/
sudo cp $GATEWAY_DIR/certs/clarion.key /etc/nginx/ssl/
sudo chmod 600 /etc/nginx/ssl/clarion.key

echo "=== Creating systemd service ==="
sudo tee /etc/systemd/system/clarion-gateway.service > /dev/null << SERVICE
[Unit]
Description=Clarion Security Gateway (The Hub)
After=network.target

[Service]
User=steve
WorkingDirectory=$GATEWAY_DIR
ExecStart=/usr/bin/python3 app.py
Restart=always

[Install]
WantedBy=multi-user.target
SERVICE

sudo systemctl daemon-reload
sudo systemctl enable clarion-gateway
sudo systemctl restart clarion-gateway

echo "=== Configuring Nginx from pre-generated files ==="
for config in $GATEWAY_DIR/nginx/sites-available/*.nginx; do
    site=$(basename $config .nginx)
    echo "Deploying config for $site"
    sudo cp $config /etc/nginx/sites-available/$site
    sudo ln -sf /etc/nginx/sites-available/$site /etc/nginx/sites-enabled/
done

echo "=== Reloading Nginx ==="
sudo nginx -t && sudo systemctl reload nginx
REMOTESCRIPT

echo "=== Sending Deployment Script ==="
sshpass -p "$REMOTE_PASS" scp -o StrictHostKeyChecking=no remote_deploy.sh $REMOTE_USER@$REMOTE_HOST:/home/steve/

echo "=== Executing Remote Deployment ==="
sshpass -p "$REMOTE_PASS" ssh -o StrictHostKeyChecking=no $REMOTE_USER@$REMOTE_HOST "bash remote_deploy.sh && rm remote_deploy.sh gateway.tar.gz"

echo "Done! Access the Hub at https://thehub.netlab.net"
rm gateway.tar.gz remote_deploy.sh
