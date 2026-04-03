import sys
import os
import logging

# Configure basic logging to capture IOCManager output
logging.basicConfig(level=logging.INFO)

try:
    from rules.IOC.ioc_manager import IOCManager
    from report_generator import create_txt_report
except ImportError as e:
    print(f"Import Error: {e}")
    sys.exit(1)

# 1. Test Rule Compilation
print("\n--- Testing YARA Rule Compilation ---")
try:
    rules_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "rules", "IOC"))
    print(f"Loading rules from: {rules_dir}")
    manager = IOCManager(rules_dir=rules_dir)
    if manager.rules:
         print("[OK] IOCManager initialized successfully (Rules compiled).")
    else:
         print("[ERROR] IOCManager failed to compile rules (rules is None).")
except Exception as e:
    print(f"[ERROR] IOCManager failed to init: {e}")


# 2. Test Report Generation (MD5 Removal)
print("\n--- Testing Report Generation (MD5 Removal) ---")

scan_results = {
    'file_hash': 'SHA256_TEST_VALUE',
    'md5': 'MD5_TEST_VALUE', # Should NOT appear
    'ioc_detections': [] # Empty to test clean status
}

vt_result = {'hash': 'SHA256_VT', 'md5': 'MD5_VT'}

create_txt_report(
    "test_image.jpg", 
    scan_results, 
    vt_result=vt_result,
    ioc_result=scan_results['ioc_detections'],
    output_txt_path="test_verify.txt",
    file_hash_sha256="SHA256_APP_ARG"
)

with open("test_verify.txt", "r", encoding="utf-8") as f:
    content = f.read()
    
    # Check for SHA256 presence
    if "SHA256: SHA256_APP_ARG" in content:
        print("[OK] SHA256 present.")
    else:
        print("[ERROR] SHA256 missing.")

    # Check for MD5 ABSENCE
    if "MD5" in content and "MD5   :" in content: 
         # Note: My code removed the line `f.write(f"MD5   : {current_md5}\n\n")`
         # But check if "MD5" appears elsewhere? It shouldn't in the IOC section header.
         print("[ERROR] MD5 is still present in IOC section.")
    else:
         print("[OK] MD5 successfully removed from IOC section.")

    # Check for Clean Status
    if "[OK] No IOCs Detected" in content:
        print("[OK] Clean IOC status message present.")
    else:
        print("[ERROR] Clean IOC status message missing.")
