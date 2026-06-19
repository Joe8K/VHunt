#!/bin/bash
echo "[V Hunt] Stopping any existing instance..."
sudo fuser -k 5000/tcp 2>/dev/null
sleep 3
echo "[V Hunt] Starting..."
cd /opt/vhunt
python3 web/app.py > /tmp/vhunt.log 2>&1 &
sleep 5
STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:5000/)
echo "[V Hunt] Status: $STATUS"
echo "[V Hunt] URL: http://localhost:5000"
echo "[V Hunt] Log: tail -f /tmp/vhunt.log"
