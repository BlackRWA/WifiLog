import os
from getpass import getpass
password = getpass('Set administrator password (at least 8 characters): ')
if len(password) < 8:
    raise SystemExit('Password too short. Restart the launcher.')
os.environ['WIFILOG_PASSWORD'] = password
from app import app
print('Open http://127.0.0.1:5000 in your browser.')
app.run(host='127.0.0.1', port=5000)
