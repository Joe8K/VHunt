#!/bin/bash
# V Hunt — Production Start Script
cd /opt/vhunt

echo "[V Hunt] Starting with Gunicorn..."
export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"

# Kill any existing instance
fuser -k 5000/tcp 2>/dev/null
sleep 1

# Start with gunicorn
gunicorn -c gunicorn.conf.py wsgi:app &
echo "[V Hunt] Started. PID: $!"
echo "[V Hunt] URL: http://localhost:5000"
echo "[V Hunt] Logs: /tmp/vhunt_access.log"
