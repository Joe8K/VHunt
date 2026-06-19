import sys
import os
sys.path.insert(0, '/opt/vhunt/web')
sys.path.insert(0, '/opt/vhunt')
from app import app

if __name__ == '__main__':
    app.run()
