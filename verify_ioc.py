import sys
import os
import logging

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("IOCVerifier")

# Add rules/IOC directory to path so we can import ioc_manager
sys.path.append(os.path.join(os.getcwd(), 'rules', 'IOC'))

try:
    from ioc_manager import IOCManager
except ImportError:
    # Try importing from current directory if script is run from project root
    sys.path.append(os.path.join(os.getcwd()))
    try:
        from rules.IOC.ioc_manager import IOCManager
        logger.info("Imported IOCManager from rules.IOC.ioc_manager")
    except ImportError as e:
        logger.error(f"Failed to import IOCManager: {e}")
        sys.exit(1)

def verify_discord_rule():
    logger.info("Initializing IOC Manager...")
    try:
        # Point to the rules directory correctly
        rules_dir = os.path.join(os.getcwd(), 'rules', 'IOC')
        manager = IOCManager(rules_dir)
    except Exception as e:
        logger.error(f"Failed to initialize Manager: {e}")
        return

    if manager.rules:
        logger.info("YARA rules compiled successfully.")
    else:
        logger.error("YARA rules failed to compile.")
        return

    # Test Discord Token detection
    test_content = "Here is a fake discord token: NTI1ODc2OTc0NTAxOTAyODY2.GyJ550._ExampleTokenContentForTesting123"
    webhook_content = "https://discordapp.com/api/webhooks/123456789/abcdef"
    
    logger.info(f"Scanning test content: {test_content}")
    detections = manager.scan_content(test_content, "test_token")
    
    found = False
    for d in detections:
        logger.info(f"Detection: {d['rule_name']}")
        if d['rule_name'] == 'Discord_Token_Exposure':
            found = True
            logger.info("SUCCESS: Discord_Token_Exposure rule triggered!")
            
    if not found:
        logger.warning("Discord rule did NOT trigger on token.")

    logger.info(f"Scanning test webhook: {webhook_content}")
    detections = manager.scan_content(webhook_content, "test_webhook")
    for d in detections:
        logger.info(f"Detection: {d['rule_name']}")
        if d['rule_name'] == 'Discord_Token_Exposure':
            logger.info("SUCCESS: Discord_Token_Exposure rule triggered on webhook!")

if __name__ == "__main__":
    verify_discord_rule()
