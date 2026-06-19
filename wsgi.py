"""V Hunt WSGI entry point"""
import os
from dotenv import load_dotenv
load_dotenv('/opt/vhunt/.env')

from web.app import app

if __name__ == '__main__':
    use_tls = os.getenv('VHUNT_TLS', 'false').lower() == 'true'
    port    = int(os.getenv('PORT', 5000))
    debug   = os.getenv('FLASK_DEBUG', 'false').lower() == 'true'

    if use_tls:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain('/opt/vhunt/certs/vhunt.crt',
                            '/opt/vhunt/certs/vhunt.key')
        app.run(host='0.0.0.0', port=port, debug=debug, ssl_context=ctx)
    else:
        app.run(host='0.0.0.0', port=port, debug=debug)
