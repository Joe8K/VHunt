"""V Hunt Scheduler"""
from services.feed_aggregator import start_scheduler as _start

async def start_scheduler():
    await _start()
