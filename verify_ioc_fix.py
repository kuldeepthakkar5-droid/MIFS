#!/usr/bin/env python3
"""Quick test script to verify IOC extraction fix works on all encoding types."""
import os
import sys
sys.path.insert(0, 'c:/Users/raoth/OneDrive/Desktop/MIFS')

from single_image_scanner import SingleImageScanner

test_files = [
    'Script/base64.png',
    'Script/infected_rot13.jpg',
    'Script/Hax.png',
    'Script/xor-php.jpg'
]

scanner = SingleImageScanner()

print("=" * 70)
print("IOC EXTRACTION FIX - VERIFICATION TEST")
print("=" * 70)
print()

for file_path in test_files:
    if not os.path.exists(file_path):
        print(f"[SKIP] File not found: {file_path}")
        continue
    
    print(f"\n[TEST] Scanning: {file_path}")
    try:
        result = scanner.scan_image(file_path, generate_reports=False)
        ioc_count = len(result.get('ioc_detections', []))
        pattern_count = len(result.get('pattern_hits', []))
        
        print(f"  Pattern hits: {pattern_count}")
        print(f"  IOC detections: {ioc_count}")
        
        if ioc_count > 0:
            print(f"  [✓] SUCCESS - IOCs detected!")
            for ioc in result['ioc_detections'][:3]:
                rule_name = ioc.get('rule_name', 'Unknown')
                print(f"      - {rule_name}")
        else:
            print(f"  [✗] WARNING - No IOCs detected")
            
    except Exception as e:
        print(f"  [✗] ERROR: {e}")

print("\n" + "=" * 70)
print("TEST COMPLETE")
print("=" * 70)
