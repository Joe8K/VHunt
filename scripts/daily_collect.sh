#!/bin/bash
# V Hunt daily intelligence collection
# Runs at 3am every day
cd /opt/vhunt
export VHUNT_DEBUG=false
/usr/bin/python3 -c "
import sys
sys.path.insert(0, '/opt/vhunt')
from core.config import init_db
init_db()
from modules.collector import collect_all_iocs, collect_vulns, fetch_all_news
from modules.collector import store_iocs, store_vulns, store_news
print('[vhunt-cron] Starting daily collection...')
iocs = collect_all_iocs(days=1)
stored_i = store_iocs(iocs)
vulns = collect_vulns(days=2)
stored_v = store_vulns(vulns)
news = fetch_all_news(limit_per_source=10)
stored_n = store_news(news)
print(f'[vhunt-cron] Done: {stored_i} IOCs, {stored_v} CVEs, {stored_n} news')
" >> /var/log/vhunt-collect.log 2>&1
