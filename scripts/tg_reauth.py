import asyncio, os
with open('/opt/vhunt/.env') as f:
    for line in f:
        if '=' in line and not line.startswith('#'):
            k,_,v = line.partition('=')
            os.environ[k.strip()] = v.strip().strip('"').strip("'")

from telethon import TelegramClient

async def reauth():
    c = TelegramClient('/opt/vhunt/data/tg_session',
                       int(os.environ['TELEGRAM_API_ID']),
                       os.environ['TELEGRAM_API_HASH'])
    await c.start()
    me = await c.get_me()
    print(f'OK: {me.first_name}')
    await c.disconnect()

asyncio.run(reauth())
