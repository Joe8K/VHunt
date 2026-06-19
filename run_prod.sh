#!/bin/bash
# V Hunt Production Runner (Gunicorn)
cd /opt/vhunt
source .env 2>/dev/null || true
exec gunicorn -c gunicorn.conf.py wsgi:app
