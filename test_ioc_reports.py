import sys
import os
from report_generator import create_txt_report, create_single_image_pdf_report

# Mock Data
scan_results = {
    'file_hash': 'TEST_SHA256_HASH_12345',
    'md5': 'TEST_MD5_HASH_67890',
    'ioc_detections': [
        {
            'rule_name': 'Test Rule',
            'description': 'Test Description',
            'severity': 'high',
            'matched_strings': ['match1', 'match2']
        }
    ]
}

vt_result = {'hash': 'VT_SHA256', 'md5': 'VT_MD5'}

# Test TXT
print("Testing TXT Report...")
create_txt_report(
    "test_image.jpg", 
    scan_results, 
    vt_result=vt_result,
    ioc_result=scan_results['ioc_detections'],
    output_txt_path="test_report.txt"
)

with open("test_report.txt", "r", encoding="utf-8") as f:
    content = f.read()
    if "TEST_SHA256_HASH_12345" in content and "IOC DETECTION RESULTS" in content:
        print("[OK] TXT Report includes Hash and IOC Header")
    elif "IOC DETECTION ALERT" in content: # Old header
         print("[WARNING] TXT Report has OLD IOC Header")
    else:
        print("[ERROR] TXT Report missing IOC section or Hash")
    print(content) # Print content to debug

# Test PDF (Optional, just check if it runs)
print("\nTesting PDF Report...")
try:
    create_single_image_pdf_report(
         "test_image.jpg", 
        scan_results, 
        vt_result=vt_result,
        ioc_result=scan_results['ioc_detections'],
        output_pdf_path="test_report.pdf"
    )
    print("[OK] PDF Report generated")
except Exception as e:
    print(f"[ERROR] PDF Report generation failed: {e}")
