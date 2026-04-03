import sys, os, logging
logging.basicConfig(level=logging.WARNING)
sys.path.append(os.path.join(os.getcwd(), 'rules', 'IOC'))
from ioc_manager import IOCManager

manager = IOCManager(os.path.join(os.getcwd(), 'rules', 'IOC'))
if manager.rules:
    # Simulate the combined metadata content the scanner would pass for YARA scanning
    payload = 'Stego: LSB-1bit; payload_len=53 bytes\nDetectorHint: Use RS analysis/chi-square or brute-force LSB extraction to detect.'
    hits = manager.scan_content(payload, 'stego_test')
    for h in hits:
        print('HIT:', h['rule_name'])
    if not hits:
        print('NO HITS')
else:
    print('COMPILE FAILED')
