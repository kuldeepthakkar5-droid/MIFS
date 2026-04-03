import sys, os, logging
logging.basicConfig(level=logging.WARNING)
sys.path.append(os.path.join(os.getcwd(), 'rules', 'IOC'))
from ioc_manager import IOCManager

manager = IOCManager(os.path.join(os.getcwd(), 'rules', 'IOC'))
if manager.rules:
    payload = 'use std::process::Command;fn main(){Command::new("sh").arg("-c").arg("whoami").status().unwrap();}'
    hits = manager.scan_content(payload, 'rust_test')
    for h in hits:
        print('HIT:', h['rule_name'])
    if not hits:
        print('NO HITS')
else:
    print('COMPILE FAILED')
