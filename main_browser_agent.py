import os
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import google.generativeai as genai
import re
import json
from PIL import Image
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle, Preformatted
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_JUSTIFY
from reportlab.lib import colors
from reportlab.lib.units import inch
import base64
import textwrap
import time
import asyncio
import hashlib
from playwright.async_api import async_playwright
from datetime import datetime
import report_generator
from Strings import StringExtractor
import io
from contextlib import redirect_stdout
import Scanner
import concurrent.futures
import threading

# Import IOC Manager
try:
    from rules.IOC.ioc_manager import IOCManager
    IOC_MANAGER_AVAILABLE = True
except ImportError as e:
    print(f"[WARNING] IOC Manager not available: {e}")
    IOC_MANAGER_AVAILABLE = False

# Cache for scan results to avoid repeated API calls
_scan_cache = {}
_cache_lock = threading.Lock()

def provide_remediation_guidance(threats):
    """Provide comprehensive remediation guidance for detected threats"""
    if not threats:
        return
    
    print("\n" + "="*80)
    print("COMPREHENSIVE MALWARE REMEDIATION GUIDANCE")
    print("="*80)
    
    # Analyze threat types
    threat_types = set()
    has_office_macro = False
    has_powershell = False
    has_dde = False
    has_base64 = False
    
    for name, details, matched_text in threats:
        threat_types.add(name)
        content_lower = matched_text.lower() if matched_text else ''
        
        if 'office_macro' in name.lower() or 'dde' in content_lower or 'autoopen' in content_lower:
            has_office_macro = True
        if 'powershell' in content_lower or 'cmd.exe' in content_lower:
            has_powershell = True
        if 'ddeauto' in content_lower or 'dde:' in content_lower:
            has_dde = True
        if any(b64_indicator in content_lower for b64_indicator in ['base64', 'encoded', '-e ']):
            has_base64 = True
    
    print("\n[ALERT] IMMEDIATE ACTIONS REQUIRED:")
    print("-" * 40)
    
    if has_office_macro or has_dde:
        print("1. OFFICE MACRO/DDE THREAT DETECTED:")
        print("   * Immediately quarantine this file - DO NOT OPEN in Microsoft Office")
        print("   * Disable macros in Office applications (File > Options > Trust Center)")
        print("   * Enable 'Disable all macros with notification' setting")
        print("   * Consider using Office in Protected View mode")
        print("   * Scan all systems that may have accessed this file")
        print()
    
    if has_powershell:
        print("2. POWERSHELL EXECUTION THREAT:")
        print("   * Check PowerShell execution policy: Get-ExecutionPolicy")
        print("   * Set restrictive policy: Set-ExecutionPolicy Restricted")
        print("   * Monitor PowerShell logs in Event Viewer")
        print("   * Review recent PowerShell command history")
        print("   * Check for suspicious scheduled tasks or services")
        print()
    
    if has_base64:
        print("3. ENCODED PAYLOAD DETECTED:")
        print("   * The malicious code uses encoding to evade detection")
        print("   * Review the decoded payload shown above for specific threats")
        print("   * Check for similar encoded content in other files")
        print("   * Update antivirus signatures to detect this encoding pattern")
        print()
    
    print("\n[PROTECTION] COMPREHENSIVE REMEDIATION STEPS:")
    print("-" * 40)
    
    print("STEP 1: IMMEDIATE CONTAINMENT")
    print("   * Disconnect affected systems from network if possible")
    print("   * Quarantine the malicious file immediately")
    print("   * Do not execute or open the file under any circumstances")
    print("   * Create forensic copies if needed for analysis")
    print()
    
    print("STEP 2: SYSTEM ANALYSIS")
    print("   * Run full system antivirus scan with updated definitions")
    print("   * Check running processes for suspicious activity")
    print("   * Review system logs for signs of compromise")
    print("   * Scan for additional malware or persistence mechanisms")
    print()
    
    print("STEP 3: SECURITY HARDENING")
    print("   * Update all software and operating systems")
    print("   * Enable Windows Defender or equivalent real-time protection")
    print("   * Configure Windows Defender Application Control (WDAC)")
    print("   * Enable PowerShell logging and monitoring")
    print("   * Implement application whitelisting where possible")
    print()
    
    print("STEP 4: PREVENTION MEASURES")
    print("   * Train users on phishing and social engineering awareness")
    print("   * Implement email security filtering")
    print("   * Use sandboxing for suspicious files")
    print("   * Regular security awareness training")
    print("   * Backup critical data regularly")
    print()
    
    print("\n[WARNING] SPECIFIC THREAT MITIGATION:")
    print("-" * 40)
    
    # Track displayed threat types to avoid duplicates
    displayed_threat_types = set()
    
    for name, details, matched_text in threats:
        # Skip if this threat type has already been displayed
        if name in displayed_threat_types:
            continue
            
        # Add this threat type to the displayed set
        displayed_threat_types.add(name)
        
        if 'office_macro' in name.lower():
            print(f"* {name}: Disable Office macros, use Protected View")
        elif 'powershell' in name.lower():
            print(f"* {name}: Restrict PowerShell execution, enable logging")
        elif 'crypto' in name.lower() and 'miner' in name.lower():
            print(f"* {name}: Check for unauthorized mining software, monitor CPU usage")
        elif 'discord' in name.lower() and 'token' in name.lower():
            print(f"* {name}: Change Discord passwords, revoke tokens, enable 2FA")
        elif 'php' in name.lower():
            print(f"* {name}: Remove web shell, update web application, check access logs")
        else:
            print(f"* {name}: Follow general malware removal procedures")
    
    print("\n[CONTACT] INCIDENT RESPONSE:")
    print("-" * 40)
    print("   * Document all findings and actions taken")
    print("   * Report to IT security team or management")
    print("   * Consider engaging cybersecurity professionals")
    print("   * Review and update incident response procedures")
    print("   * Conduct post-incident analysis and lessons learned")
    
    print("\n" + "="*80)
    print("[WARNING]  WARNING: This file contains active malware. Handle with extreme caution!")
    print("="*80)

def load_api_keys():
    """Load API keys from configuration file with Gemini support"""
    try:
        with open("api_keys.json", "r") as f:
            config = json.load(f)
        return {
            'vt_key': config.get("virustotal_api_key"),
            'vt_enabled': bool(config.get("virustotal_api_key")),
            'ha_key': config.get("hybrid_analysis_api_key"),
            'ha_enabled': bool(config.get("hybrid_analysis_api_key")),
            'gemini_key': config.get("google_gemini_api_key"),
            'gemini_enabled': bool(config.get("google_gemini_api_key")),
            'otx_key': config.get("otx_api_key"),
            'otx_enabled': bool(config.get("otx_api_key")),
            'metadefender_key': config.get("metadefender_api_key"),
            'metadefender_enabled': bool(config.get("metadefender_api_key")),
            'timeout': config.get("timeout", 30)
        }
    except FileNotFoundError:
        print("[ERROR] api_keys.json not found. Please create it with your API keys.")
        return {
            'vt_key': None, 'vt_enabled': False,
            'ha_key': None, 'ha_enabled': False,
            'gemini_key': None, 'gemini_enabled': False,
            'otx_key': None, 'otx_enabled': False,
            'timeout': 30
        }
    except Exception as e:
        print(f"[ERROR] Error loading API keys: {e}")
        return {
            'vt_key': None, 'vt_enabled': False,
            'ha_key': None, 'ha_enabled': False,
            'gemini_key': None, 'gemini_enabled': False,
            'otx_key': None, 'otx_enabled': False,
            'metadefender_key': None, 'metadefender_enabled': False,
            'timeout': 30
        }

def initialize_ai(api_config):
    """Initialize AI with secure API key from config"""
    global model, ai_available
    
    if api_config.get('gemini_enabled') and api_config.get('gemini_key'):
        try:
            genai.configure(api_key=api_config['gemini_key'])
            model = genai.GenerativeModel("gemini-2.5-flash")
            
            # Test API connection
            test_response = model.generate_content("Test connection")
            print("[OK] Google Gemini API initialized successfully!")
            ai_available = True
            return True
        except Exception as e:
            print(f"[ERROR] AI initialization failed: {e}")
            print("[INFO] AI analysis will be disabled for this scan.")
            model = None
            ai_available = False
            return False
    else:
        print("[WARNING] Google Gemini API key not available - AI analysis disabled")
        model = None
        ai_available = False
        return False

def create_api_keys_template():
    """Create api_keys.json template file if it doesn't exist"""
    if not os.path.exists("api_keys.json"):
        template = {
            "virustotal_api_key": "PUT_YOUR_VT_API_KEY_HERE",
            "hybrid_analysis_api_key": "PUT_YOUR_HA_API_KEY_HERE_WHEN_AVAILABLE", 
            "otx_api_key": "PUT_YOUR_OTX_API_KEY_HERE",
            "google_gemini_api_key": "PUT_YOUR_GEMINI_API_KEY_HERE",
            "timeout": 30
        }
        try:
            with open("api_keys.json", "w") as f:
                json.dump(template, f, indent=4)
            print("[OK] Created api_keys.json template. Please add your API keys.")
        except Exception as e:
            print(f"[ERROR] Failed to create api_keys.json template: {e}")

# Initialize API configuration
print("[KEY] Loading API configuration...")
api_config = load_api_keys()

if not api_config['gemini_enabled']:
    create_api_keys_template()

# Initialize AI with loaded configuration
model = None
ai_available = False
initialize_ai(api_config)

# Initialize IOC Manager
ioc_manager = None
if IOC_MANAGER_AVAILABLE:
    try:
        # Assuming rules are in rules/IOC relative to this script or configured path
        # Since main_browser_agent.py is in the root, rules/IOC is correct
        rules_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules", "IOC")
        ioc_manager = IOCManager(rules_dir=rules_path)
        print("[OK] IOC Manager initialized for website scanning")
    except Exception as e:
        print(f"[ERROR] Failed to initialize IOC Manager: {e}")

def load_patterns(json_path="Patterns.json"):
    try:
        with open(json_path, "r") as f:
            return json.load(f)
    except:
        return {}

def shannon_entropy(data):
    from collections import Counter
    import math
    if not data:
        return 0
    counts = Counter(data)
    length = len(data)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return entropy

def check_exif(path, patterns):
    try:
        image = Image.open(path)
        exif_data = image._getexif()
        hits = []
        if exif_data:
            for tag_id, value in exif_data.items():
                for name, details in patterns.items():
                    pattern_str = details.get("pattern", "")
                    # Fix HTML entities - remove extra escaping
                    pattern_str = pattern_str.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
                    try:
                        pattern = re.compile(pattern_str, re.DOTALL | re.IGNORECASE)
                        if re.search(pattern, str(value)):
                            hits.append((name, details, str(value)))
                    except re.error:
                        continue
        return hits
    except Exception as e:
        return [("Error", {"severity": "Error", "category": "EXIF"}, f"EXIF failed: {e}")]

WHITELIST_URLS = [
    "http://ns.adobe.com/xap/1.0/",
    "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
    "http://ns.microsoft.com/photo/1.0",
    "http://www.iec.ch"
]

def check_binary(path, patterns):
    try:
        with open(path, 'rb') as f:
            content = f.read()
        found = []
        for script, meta in patterns.items():
            try:
                pattern_str = meta.get("pattern", "")
                # Fix HTML entities - remove extra escaping
                pattern_str = pattern_str.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
                matches = re.finditer(pattern_str.encode(), content, re.DOTALL)
                for m in matches:
                    match_text = m.group(0).decode(errors='ignore').strip()
                    if len(match_text) < 8 or shannon_entropy(match_text) < 3:
                        continue

                    found.append((script, meta, match_text))
            except Exception as inner_e:
                found.append(("Error", {
                    "severity": "ERROR",
                    "category": "Regex",
                    "techniques": [],
                    "notes": "Invalid regex or decoding failure"
                }, f"Pattern failed for {script}: {inner_e}"))
        return found
    except Exception as e:
        return [("Error", {
            "severity": "ERROR", 
            "category": "Binary",
            "techniques": [],
            "notes": "Binary read failure"
        }, f"Binary failed: {e}")]

def scan_image(path):
    """Use Scanner.py's comprehensive scan_image function for consistent threat detection"""
    return Scanner.scan_image(path)

def scan_image_enhanced(path):
    """Enhanced image scanning with VT, HA, EXIF, string analysis, and remediation guidance - OPTIMIZED"""
    try:
        # Calculate file hash first for caching
        file_hash = None
        try:
            with open(path, 'rb') as f:
                file_hash = hashlib.sha256(f.read()).hexdigest()
        except Exception as e:
            print(f"Error calculating hash: {e}")
        
        # Check cache first
        if file_hash:
            with _cache_lock:
                if file_hash in _scan_cache:
                    print(f"[CACHE] Using cached results for {os.path.basename(path)}")
                    return _scan_cache[file_hash]
        
        # Load API configuration
        api_config = load_api_keys()
        
        # Use comprehensive pattern-based scanning from Scanner.py
        has_threats, pattern_hits = Scanner.scan_image(path)
        
        # Initialize result containers
        otx_result = None
        metadefender_result = None
        exif_metadata = None
        string_analysis = None
        ioc_detections = None # Initialize IOC detections
        remediation_guidance = None
        
        # Create thread pool for concurrent API calls
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            futures = {}
            
            # Submit VirusTotal scan (if API key available)
            if api_config.get('vt_enabled') and file_hash:
                def vt_scan():
                    try:
                        from Scanner import check_virustotal_with_library
                        return check_virustotal_with_library(path, api_config['vt_key'])
                    except Exception as e:
                        print(f"VT scan error: {e}")
                        return None
                futures['vt'] = executor.submit(vt_scan)
            
            # Submit Hybrid Analysis scan (if API key available)
            if api_config.get('ha_enabled') and file_hash:
                def ha_scan():
                    try:
                        from Scanner import check_hybrid_analysis_direct
                        return check_hybrid_analysis_direct(path, api_config['ha_key'])
                    except Exception as e:
                        print(f"HA scan error: {e}")
                        return None
                futures['ha'] = executor.submit(ha_scan)
            
            # Submit AlienVault OTX scan (if API key available)
            if api_config.get('otx_enabled') and file_hash:
                def otx_scan():
                    try:
                        from Scanner import check_otx_intelligence_api
                        return check_otx_intelligence_api(path, api_config['otx_key'])
                    except Exception as e:
                        print(f"OTX scan error: {e}")
                        return None
                futures['otx'] = executor.submit(otx_scan)
            
            # Submit EXIF metadata extraction
            def exif_scan():
                try:
                    from Scanner import extract_metadata_with_exiftool
                    exif_data = extract_metadata_with_exiftool(path)
                    if 'Error' in str(exif_data):
                        # Fallback to basic PIL EXIF
                        with Image.open(path) as img:
                            return img._getexif() or {}
                    return exif_data
                except Exception as e:
                    print(f"EXIF extraction error: {e}")
                    return {}
            futures['exif'] = executor.submit(exif_scan)

            # Submit Metadefender scan (if API key available)
            if api_config.get('metadefender_enabled'):
                def md_scan():
                    try:
                        from Scanner import scan_file_metadefender
                        return scan_file_metadefender(path, api_config['metadefender_key'])
                    except Exception as e:
                        print(f"Metadefender scan error: {e}")
                        return None
                futures['metadefender'] = executor.submit(md_scan)
            
            # Submit String analysis
            def string_scan():
                try:
                    extractor = StringExtractor()
                    string_data = extractor.process_file(path)
                    return extractor.format_strings_for_report(string_data)
                except Exception as e:
                    print(f"String analysis error: {e}")
                    return None
            futures['strings'] = executor.submit(string_scan)

            # Submit IOC Scan (YARA)
            if ioc_manager:
                def ioc_scan():
                    try:
                        return ioc_manager.scan_image_for_iocs(path)
                    except Exception as e:
                        print(f"IOC scan error: {e}")
                        return []
                futures['ioc'] = executor.submit(ioc_scan)
            
            # Collect results as they complete
            for future_name, future in futures.items():
                try:
                    result = future.result(timeout=30)  # 30 second timeout per operation
                    if future_name == 'vt':
                        vt_result = result
                    elif future_name == 'ha':
                        ha_result = result
                    elif future_name == 'otx':
                        otx_result = result
                    elif future_name == 'metadefender':
                        metadefender_result = result
                    elif future_name == 'exif':
                        exif_metadata = result
                    elif future_name == 'strings':
                        string_analysis = result
                    elif future_name == 'ioc':
                        ioc_detections = result
                except concurrent.futures.TimeoutError:
                    print(f"[TIMEOUT] {future_name.upper()} scan timed out")
                except Exception as e:
                    print(f"[ERROR] {future_name.upper()} scan failed: {e}")
        
        # ========== ENCODED PAYLOAD IOC SCANNING ==========
        # This is the key part for detecting Base64/XOR/ROT13/Hex encoded payloads
        # We need to scan the decoded content for IOCs, not just the raw file
        print(f"[IOC ENHANCED] Starting enhanced IOC scan for encoded payloads...")
        
        # Initialize ioc_detections if None
        if ioc_detections is None:
            ioc_detections = []
        
        # PHASE 1: Scan pattern hits with decoding pipeline
        if pattern_hits and ioc_manager:
            print(f"[IOC PHASE 1] Scanning {len(pattern_hits)} pattern hits with decoding pipeline...")
            for hit in pattern_hits:
                try:
                    # Pattern hits are tuples: (name, details, matched_text)
                    hit_name = hit[0] if len(hit) > 0 else ''
                    details = hit[1] if len(hit) > 1 else {}
                    matched_text = hit[2] if len(hit) > 2 else ''
                    
                    if matched_text and len(matched_text) > 20:
                        # Use scan_content_with_decoding to decode and scan
                        if hasattr(ioc_manager, 'scan_content_with_decoding'):
                            decode_result = ioc_manager.scan_content_with_decoding(matched_text, f"pattern_hit_{hit_name}")
                            decoded_iocs = decode_result.get('all_detections', [])
                            
                            if decoded_iocs:
                                print(f"[IOC FOUND] {len(decoded_iocs)} IOCs in decoded pattern hit '{hit_name}'")
                                for ioc in decoded_iocs:
                                    ioc['field'] = 'pattern_hit'
                                    ioc['source'] = hit_name
                                    ioc_detections.append(ioc)
                            
                            # Log if encoding was detected
                            if decode_result.get('encoding_detections'):
                                for enc_det in decode_result.get('encoding_detections', []):
                                    enc_type = enc_det.get('encoding_type', 'unknown')
                                    decoded_preview = enc_det.get('decoded_content_preview', '')[:100]
                                    print(f"[IOC DECODED] {enc_type}: {decoded_preview}...")
                except Exception as e:
                    print(f"[IOC ERROR] Error scanning pattern hit: {e}")
        
        # PHASE 2: Scan string_analysis high entropy strings with decoding pipeline
        # This catches Base64/XOR/ROT13/Hex encoded payloads in string analysis
        if string_analysis and isinstance(string_analysis, dict) and ioc_manager:
            high_entropy_strings = string_analysis.get('high_entropy_strings', [])
            print(f"[IOC PHASE 2] Found {len(high_entropy_strings)} high entropy strings to scan")
            
            for hes in high_entropy_strings:
                if isinstance(hes, dict):
                    hes_string = hes.get('string', '')
                    hes_entropy = hes.get('entropy', 0)
                    
                    if hes_string and len(hes_string) > 20:
                        print(f"[IOC PHASE 2] Scanning high entropy string (entropy={hes_entropy:.2f}, len={len(hes_string)}): {hes_string[:60]}...")
                        
                        # Use decoding pipeline to scan and decode
                        if hasattr(ioc_manager, 'scan_content_with_decoding'):
                            try:
                                decode_result = ioc_manager.scan_content_with_decoding(hes_string, f"high_entropy_{hes_entropy:.1f}")
                                decoded_iocs = decode_result.get('all_detections', [])
                                
                                if decoded_iocs:
                                    print(f"[IOC FOUND] {len(decoded_iocs)} IOCs in high entropy string!")
                                    for ioc in decoded_iocs:
                                        ioc['field'] = 'high_entropy_string'
                                        ioc['source'] = 'string_analysis_decoded'
                                        ioc['entropy'] = hes_entropy
                                        ioc_detections.append(ioc)
                                    break  # Found IOCs, stop scanning
                                
                                # Log if encoding was detected but no IOCs
                                if decode_result.get('encoding_detections'):
                                    for enc_det in decode_result.get('encoding_detections', []):
                                        enc_type = enc_det.get('encoding_type', 'unknown')
                                        decoded_preview = enc_det.get('decoded_content_preview', '')[:100]
                                        print(f"[IOC DECODED] {enc_type}: {decoded_preview}...")
                            except Exception as e:
                                print(f"[IOC ERROR] Error scanning high entropy string: {e}")
            
            # PHASE 3: Scan printable strings if still no IOCs
            if not ioc_detections:
                printable_strings = string_analysis.get('printable_strings', [])
                if printable_strings:
                    print(f"[IOC PHASE 3] Scanning {len(printable_strings)} printable strings...")
                    # Combine printable strings and scan
                    combined_strings = '\n'.join(str(s) for s in printable_strings[:50] if len(str(s)) > 10)
                    if combined_strings and len(combined_strings) > 50:
                        if hasattr(ioc_manager, 'scan_content_with_decoding'):
                            try:
                                string_result = ioc_manager.scan_content_with_decoding(combined_strings, "printable_strings")
                                string_iocs = string_result.get('all_detections', [])
                                
                                if string_iocs:
                                    print(f"[IOC FOUND] {len(string_iocs)} IOCs in printable strings")
                                    for ioc in string_iocs:
                                        ioc['field'] = 'printable_strings'
                                        ioc['source'] = 'string_analysis'
                                        ioc_detections.append(ioc)
                            except Exception as e:
                                print(f"[IOC ERROR] Error scanning printable strings: {e}")
        
        print(f"[IOC TOTAL] {len(ioc_detections)} total IOC detections for {os.path.basename(path)}")
        # ========== END ENCODED PAYLOAD IOC SCANNING ==========
        
        # Generate remediation guidance if threats detected (quick operation, no need to parallelize)
        if pattern_hits:
            try:
                f = io.StringIO()
                with redirect_stdout(f):
                    provide_remediation_guidance(pattern_hits)
                remediation_guidance = f.getvalue()
            except Exception as e:
                print(f"Remediation guidance error: {e}")
                remediation_guidance = None
        
        # Combine all results
        is_threat = len(pattern_hits) > 0
        if vt_result and vt_result.get('threat_detected'):
            is_threat = True
        if ha_result and ha_result.get('threat_detected'):
            is_threat = True
        if otx_result and otx_result.get('threat_detected'):
            is_threat = True
        if metadefender_result and metadefender_result.get('threat_detected'):
            is_threat = True
        if ioc_detections and len(ioc_detections) > 0:
            is_threat = True
            print(f"[IOC] Threat detected via IOC rules: {len(ioc_detections)} detections")
        
        # Prepare final result
        result = (is_threat, {
            'pattern_hits': pattern_hits,
            'vt_result': vt_result,
            'ha_result': ha_result,
            'otx_result': otx_result,
            'metadefender_result': metadefender_result,
            'exif_metadata': exif_metadata,
            'file_hash': file_hash,
            'string_analysis': string_analysis,
            'ioc_detections': ioc_detections,
            'remediation_guidance': remediation_guidance
        })
        
        # Cache the result
        if file_hash:
            with _cache_lock:
                _scan_cache[file_hash] = result
                # Limit cache size to prevent memory issues
                if len(_scan_cache) > 100:
                    # Remove oldest entries (simple FIFO)
                    oldest_key = next(iter(_scan_cache))
                    del _scan_cache[oldest_key]
        
        return result
        
    except Exception as e:
        return None, f"Error scanning image: {e}"

def get_filename_from_url(url, index):
    try:
        parsed_url = urlparse(url)
        filename = os.path.basename(parsed_url.path)
        if filename and '.' in filename:
            return filename
        else:
            return f"image_{index}.png"
    except:
        return f"image_{index}.png"

def format_virustotal_section(vt_result):
    """Format VirusTotal results for report"""
    if not vt_result or 'error' in vt_result:
        return "VirusTotal: Not available or error occurred\n"
    
    lines = [
        "VIRUSTOTAL ANALYSIS:",
        "-" * 30,
        f"File Hash: {vt_result.get('hash', 'N/A')}",
        f"Detection Ratio: {vt_result.get('detection_ratio', 'N/A')}",
        f"Malicious Detections: {vt_result.get('malicious_detections', 0)}",
        f"Suspicious Detections: {vt_result.get('suspicious_detections', 0)}",
        f"Total Engines: {vt_result.get('total_engines', 'N/A')}",
        f"Threat Status: {'DETECTED' if vt_result.get('threat_detected') else 'CLEAN'}",
        f"Scan Date: {vt_result.get('scan_date', 'N/A')}",
        f"VT Link: https://www.virustotal.com/gui/file/{vt_result.get('hash', '')}",
        ""
    ]
    return "\n".join(lines)

def format_hybrid_analysis_section(ha_result):
    """Format Hybrid Analysis results for report"""
    if not ha_result or 'error' in ha_result:
        return "Hybrid Analysis: Not available or error occurred\n"
    
    lines = [
        "HYBRID ANALYSIS RESULTS:",
        "-" * 30,
        f"File Hash: {ha_result.get('hash', 'N/A')}",
        f"Verdict: {ha_result.get('verdict', 'N/A')}",
        f"Threat Score: {ha_result.get('threat_score', 'N/A')}",
        f"Risk Level: {ha_result.get('risk_level', 'N/A')}",
        f"Environment: {ha_result.get('environment_description', 'N/A')}",
        f"Analysis State: {ha_result.get('state', 'N/A')}",
        f"Report Link: {ha_result.get('detailed_report_link', 'N/A')}",
        ""
    ]
    return "\n".join(lines)

def format_exif_section(exif_metadata):
    """Format EXIF metadata for report"""
    if not exif_metadata:
        return "EXIF Metadata: No metadata found\n"
    
    lines = [
        "EXIF METADATA:",
        "-" * 30
    ]
    
    # Show key EXIF fields
    important_fields = [
        'FileName', 'FileSize', 'FileType', 'ImageWidth', 'ImageHeight',
        'Camera', 'Software', 'DateTime', 'GPS'
    ]
    
    for key, value in exif_metadata.items():
        if any(field in str(key) for field in important_fields):
            lines.append(f"{key}: {value}")
    
    lines.append("")
    return "\n".join(lines)

def check_playwright_installation():
    """Check if Playwright Firefox is properly installed"""
    try:
        import subprocess
        result = subprocess.run(['playwright', 'install', '--help'], 
                               capture_output=True, text=True, timeout=5)
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError, Exception):
        return False

async def get_page_content_playwright_firefox(url, display_time=10):
    """Get page content using visual Firefox browser with Playwright"""
    print(f"[BROWSER] Opening Firefox browser to load: {url}")
    async with async_playwright() as p:
        browser = await p.firefox.launch(headless=False)
        page = await browser.new_page()
        print("[FIREFOX] Firefox browser window opened! Loading webpage...")
        
        try:
            await page.goto(url, wait_until='networkidle')
            print(f"[PAGE] Page loaded. Browser will remain open for {display_time} seconds...")
            print("[SEARCH] Extracting content and performing analysis...")
            
            for remaining in range(display_time, 0, -1):
                print(f"[TIMER] Auto-closing browser in {remaining} seconds...", end='\r')
                await asyncio.sleep(1)
            
            print("\n[OK] Browser display time completed.")
            html_content = await page.content()
            await browser.close()
            print("[CLOSED] Firefox browser closed automatically.")
            return html_content
            
        except Exception as e:
            print(f"[ERROR] Error loading page: {e}")
            await browser.close()
            return None

def get_page_content_firefox_wrapper(url, display_time=10):
    """Wrapper to run async Playwright function"""
    try:
        return asyncio.run(get_page_content_playwright_firefox(url, display_time))
    except Exception as e:
        error_msg = str(e).lower()
        if "executable doesn't exist" in error_msg or "playwright" in error_msg:
            print(f"[ERROR] Firefox browser not properly installed for Playwright")
            print(f"[INSTALL] To fix this, run the following command in your terminal:")
            print(f"   playwright install")
            print(f"[FALLBACK] Falling back to simple HTTP request for now...")
        else:
            print(f"[ERROR] Error with Playwright Firefox: {e}")
            print("[FALLBACK] Falling back to simple HTTP request...")
        return get_page_content_simple(url)

def get_page_content_simple(url):
    """Fallback function for simple HTTP requests"""
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
    }
    try:
        response = requests.get(url, headers=headers, timeout=30)
        response.raise_for_status()
        return response.text
    except Exception as e:
        print(f"[ERROR] Error loading page: {e}")
        return None

def safe_pdf_text(text):
    """Safely prepare text for PDF generation with manual escaping"""
    if not text:
        return ""
    
    text = str(text) if text is not None else ""
    text = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F]', '', text)
    
    replacements = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    }
    
    for char, replacement in replacements.items():
        text = text.replace(char, replacement)
    
    return text

def clean_text_for_pdf(text):
    """Clean text to prevent PDF parsing errors but keep code readable"""
    return safe_pdf_text(text)

def format_malicious_code(code, script_type=None):
    """Format malicious code for PDF display with manual escaping"""
    if not code:
        return ""
        
    code = str(code).strip()
    
    if script_type == "Base64_Obfuscation" and len(code) > 50:
        padded_code = code + '=' * (-len(code) % 4)
        try:
            decoded = base64.b64decode(padded_code).decode('utf-8', errors='ignore')
            if decoded and len(decoded) > 10:
                wrapped_base64 = '\n'.join(textwrap.wrap(code, width=80))
                decoded_escaped = safe_pdf_text(decoded)
                formatted_code = f"Encoded (Base64):\n{wrapped_base64}\n\nDecoded Content:\n{decoded_escaped}"
                return formatted_code
        except:
            pass
    
    code = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F]', '', code)
    return safe_pdf_text(code)

def generate_overall_conclusion(scan_data):
    threat_count = scan_data['threats_detected']
    clean_count = scan_data['clean_images']
    total_images = scan_data['total_images']
    
    if threat_count == 0:
        conclusion = f"""SECURITY ASSESSMENT: LOW RISK

All {total_images} images analyzed from the target website were found to be clean and free of malicious content. This indicates that the website's image content does not pose an immediate security threat through embedded malware or malicious scripts.

RECOMMENDATIONS:
Continue regular security monitoring and scanning. Implement content security policies for image uploads. Regular vulnerability assessments of the web application. Keep all web server software and applications updated. Monitor for new image uploads and scan them automatically.

CONCLUSION:
The target website appears to maintain good security hygiene regarding image content. No immediate action is required, but continued vigilance is recommended."""
    else:
        if threat_count == total_images:
            risk_level = "CRITICAL"
        elif threat_count > total_images / 2:
            risk_level = "HIGH"
        else:
            risk_level = "MEDIUM"
        
        conclusion = f"""SECURITY ASSESSMENT: {risk_level} RISK

CRITICAL FINDINGS:
{threat_count} out of {total_images} images contain malicious content. This represents a {(threat_count/total_images)*100:.1f}% infection rate, indicating a serious security breach.

IMMEDIATE ACTIONS REQUIRED:
QUARANTINE: Immediately remove or quarantine all infected images from the web server to prevent further exploitation.
INCIDENT RESPONSE: Activate your organization's incident response procedures and notify relevant stakeholders.
SYSTEM SCAN: Perform comprehensive malware scan of entire web server and connected systems.

CONCLUSION:
The website has been compromised and requires immediate remediation. Professional cybersecurity assistance is strongly recommended."""
    
    return conclusion

def create_pdf_report(scan_data, output_filename, target_url):
    doc = SimpleDocTemplate(output_filename, pagesize=A4, topMargin=1*inch, bottomMargin=1*inch)
    styles = getSampleStyleSheet()
    
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=20,
        spaceAfter=30,
        alignment=TA_CENTER,
        textColor=colors.darkblue,
        fontName='Helvetica-Bold'
    )
    
    heading_style = ParagraphStyle(
        'CustomHeading',
        parent=styles['Heading2'],
        fontSize=16,
        spaceAfter=15,
        textColor=colors.darkred,
        fontName='Helvetica-Bold'
    )
    
    subheading_style = ParagraphStyle(
        'SubHeading',
        parent=styles['Heading3'],
        fontSize=12,
        spaceAfter=10,
        textColor=colors.black,
        fontName='Helvetica-Bold'
    )
    
    body_style = ParagraphStyle(
        'BodyText',
        parent=styles['Normal'],
        fontSize=10,
        spaceAfter=8,
        alignment=TA_JUSTIFY,
        fontName='Helvetica'
    )
    
    story = []
    story.append(Paragraph("[REPORT] Malware Scan Report", title_style))
    story.append(Spacer(1, 20))
    
    # Summary Table
    summary_data = [
        ['Target URL', clean_text_for_pdf(target_url)],
        ['Total Images Found', str(scan_data['total_images'])],
        ['Images Successfully Processed', str(scan_data['processed_images'])],
        ['Threats Detected', str(scan_data['threats_detected'])],
        ['Clean Images', str(scan_data['clean_images'])],
        ['Overall Risk Level', 'HIGH' if scan_data['threats_detected'] > 0 else 'LOW']
    ]
    
    summary_table = Table(summary_data, colWidths=[2.5*inch, 3.5*inch])
    story.append(summary_table)
    story.append(Spacer(1, 30))
    
    # Detailed results with VT, HA, and EXIF data
    for i, result in enumerate(scan_data['results'], 1):
        story.append(Paragraph(f"IMAGE #{i}: {clean_text_for_pdf(os.path.basename(result['filename']))}", subheading_style))
        
        if result['is_threat']:
            enhanced_data = result.get('enhanced_results', {})
            
            # Pattern-based threats
            threats_data = result.get('threats', [])
            if not threats_data and enhanced_data.get('pattern_hits'):
                threats_data = enhanced_data['pattern_hits']
            
            for hit in threats_data:
                name, info, code = hit
                story.append(Paragraph(f"Threat: {name}", body_style))
                story.append(Paragraph(f"Severity: {info.get('severity', 'Unknown')}", body_style))
            
            # VirusTotal results
            if enhanced_data.get('vt_result'):
                vt_result = enhanced_data['vt_result']
                story.append(Paragraph("[VT] VirusTotal Analysis", subheading_style))
                story.append(Paragraph(f"Detection Status: {'DETECTED' if vt_result.get('threat_detected') else 'CLEAN'}", body_style))
            
            # Hybrid Analysis results
            if enhanced_data.get('ha_result'):
                ha_result = enhanced_data['ha_result']
                story.append(Paragraph("[HA] Hybrid Analysis", subheading_style))
                story.append(Paragraph(f"Verdict: {ha_result.get('verdict', 'N/A')}", body_style))
            
            # AlienVault OTX results
            if enhanced_data.get('otx_result'):
                otx_result = enhanced_data['otx_result']
                story.append(Paragraph("[OTX] AlienVault OTX", subheading_style))
                otx_status = 'DETECTED' if otx_result.get('threat_detected') else 'CLEAN'
                pulse_count = otx_result.get('pulse_count', 0)
                story.append(Paragraph(f"Status: {otx_status} (Pulses: {pulse_count})", body_style))

            # IOC Detections (YARA)
            if enhanced_data.get('ioc_detections'):
                story.append(Paragraph("[IOC] IOC Detections (YARA)", subheading_style))
                for detection in enhanced_data['ioc_detections']:
                    rule_name = detection.get('rule_name', 'Unknown')
                    severity = detection.get('severity', 'Unknown')
                    story.append(Paragraph(f"Rule: {rule_name} ({severity})", body_style))
                    # Optional: Add description or matched strings if space permits
                    # story.append(Paragraph(f"Desc: {detection.get('description')}", body_style))
            
            # AI Analysis
            if result.get('ai_analysis'):
                story.append(Paragraph("[AI] AI Security Analysis", subheading_style))
                ai_text = safe_pdf_text(result['ai_analysis'])
                story.append(Paragraph(ai_text[:500] + "...", body_style))
        
        # EXIF metadata for all images
        enhanced_data = result.get('enhanced_results', {})
        if enhanced_data.get('exif_metadata'):
            story.append(Paragraph("[EXIF] EXIF Metadata", subheading_style))
            exif_data = enhanced_data['exif_metadata']
            for key, value in list(exif_data.items())[:5]:  # Show first 5 entries
                story.append(Paragraph(f"{key}: {value}", body_style))
        
        if i < len(scan_data['results']):
            story.append(PageBreak())
    
    # Overall Conclusion
    story.append(PageBreak())
    story.append(Paragraph("[CONCLUSION] Overall Analysis Conclusion", heading_style))
    conclusion_text = generate_overall_conclusion(scan_data)
    story.append(Paragraph(clean_text_for_pdf(conclusion_text), body_style))
    
    try:
        doc.build(story)
        return True
    except Exception as e:
        print(f"[ERROR] PDF generation error: {e}")
        return False

def scan_website_images(target_url, browser_method='2', output_name=None, display_time=10, callback=None, report_format='3'):
    """Unified scanning function for both terminal and web UI"""
    try:
        if callback:
            callback("Initializing scan...")
        
        # Load webpage content
        if browser_method == "1":
            if callback:
                callback("Loading webpage with Firefox browser...")
            html = get_page_content_firefox_wrapper(target_url, display_time)
        else:
            if callback:
                callback("Loading webpage with HTTP request...")
            html = get_page_content_simple(target_url)
            
        if not html:
            return {'success': False, 'error': 'Failed to load webpage', 'scan_data': None, 'output_files': []}
        
        # Extract images
        if callback:
            callback("Extracting images from webpage...")
            
        soup = BeautifulSoup(html, "html.parser")
        img_tags = soup.find_all("img")
        image_urls = [urljoin(target_url, img['src']) for img in img_tags if 'src' in img.attrs]
        
        if not image_urls:
            return {'success': False, 'error': 'No images found on webpage', 'scan_data': None, 'output_files': []}
        
        # Scan images
        if callback:
            callback(f"Found {len(image_urls)} images. Starting malware scan...")
            
        os.makedirs("downloaded_images", exist_ok=True)
        scan_results = []
        threat_count = 0
        clean_count = 0
        processed_count = 0
        
        for i, img_url in enumerate(image_urls, 1):
            try:
                if callback:
                    callback(f"Scanning image {i}/{len(image_urls)}: {os.path.basename(img_url)}")
                
                # Download image
                headers = {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                    'Referer': target_url
                }
                
                response = requests.get(img_url, timeout=15, headers=headers)
                response.raise_for_status()
                img_data = response.content
                
                img_name = get_filename_from_url(img_url, i)
                local_path = f"downloaded_images/{img_name}"
                
                with open(local_path, "wb") as f:
                    f.write(img_data)
                
                # Scan for malware using enhanced scanning
                is_threat, enhanced_results = scan_image_enhanced(local_path)
                
                result = {
                    'url': img_url,
                    'filename': local_path,
                    'file_size': len(img_data),
                    'is_threat': is_threat,
                    'enhanced_results': enhanced_results,
                    'threats': enhanced_results.get('pattern_hits', []) if enhanced_results else [],
                    'ai_analysis': None
                }
                
                # AI analysis for threats
                if is_threat and ai_available:
                    threat_count += 1
                    try:
                        threat_summary = ""
                        if enhanced_results and enhanced_results.get('pattern_hits'):
                            for name, info, code in enhanced_results['pattern_hits']:
                                threat_summary += f"Script Type: {name}, Severity: {info['severity']}, Code: {code[:100]}...\n"
                        
                        ai_prompt = f"""
                        Analyze this malware detection and provide a structured security analysis:
                        
                        Image Source: {img_url}
                        Threats Found: {threat_summary}
                        
                        Provide analysis in exactly 6 numbered sections:
                        1. Threat Classification and Severity Assessment  
                        2. Technical Explanation of Malicious Code
                        3. Potential Attack Vectors and Exploitation Methods
                        4. Impact on Target Systems
                        5. Recommended Mitigation Steps
                        6. False Positive Likelihood Assessment
                        
                        Write each section clearly with proper paragraphs. Use plain text without any special formatting or symbols.
                        """
                        
                        response = model.generate_content(ai_prompt)
                        result['ai_analysis'] = response.text.strip()
                        
                    except Exception as ai_error:
                        if "429" in str(ai_error) or "quota" in str(ai_error).lower():
                            result['ai_analysis'] = "AI analysis quota exceeded. Upgrade to paid tier for unlimited analysis."
                        else:
                            result['ai_analysis'] = f"AI analysis failed: {ai_error}"
                elif is_threat:
                    threat_count += 1
                    result['ai_analysis'] = "AI analysis not available. Add Gemini API key to enable."
                else:
                    clean_count += 1
                
                scan_results.append(result)
                processed_count += 1
                
            except Exception as e:
                if callback:
                    callback(f"Error processing image {i}: {str(e)}")
                continue
        
        # Generate comprehensive reports using Scanner.py's report generation system
        if callback:
            callback("Generating comprehensive reports...")
            
        if not output_name:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_name = f"malware_scan_report_{timestamp}"
        
        output_files = []
        
        # Create Reports directory if it doesn't exist
        reports_dir = "Reports"
        os.makedirs(reports_dir, exist_ok=True)
        
        # Generate individual reports for each image using Scanner.py's system
        for i, result in enumerate(scan_results, 1):
            if callback:
                callback(f"Generating report for image {i}/{len(scan_results)}...")
            
            try:
                # Prepare data for Scanner.py report generation
                image_path = result['filename']
                enhanced_data = result.get('enhanced_results', {})
                
                # Convert browser agent scan results to Scanner.py format
                local_threats = []
                if result['is_threat'] and enhanced_data.get('pattern_hits'):
                    for name, info, code in enhanced_data['pattern_hits']:
                        local_threats.append((name, info, code))
                
                # Generate comprehensive reports using report_generator
                base_name = os.path.splitext(os.path.basename(image_path))[0]
                individual_pdf = os.path.join(reports_dir, f"{base_name}_{output_name}.pdf")
                individual_txt = os.path.join(reports_dir, f"{base_name}_{output_name}.txt")
                
                # Generate PDF report with full Scanner.py features
                if report_format in ('2', '3'):
                    pdf_success = report_generator.create_single_image_pdf_report(
                        image_path=image_path,
                        scan_results=local_threats,
                        ai_analysis=result.get('ai_analysis'),
                        vt_result=enhanced_data.get('vt_result'),
                        ha_result=enhanced_data.get('ha_result'),

                        otx_result=enhanced_data.get('otx_result'),
                        metadefender_result=enhanced_data.get('metadefender_result'),
                        exiftool_data=enhanced_data.get('exif_metadata'),
                        string_analysis=enhanced_data.get('string_analysis'),
                        ioc_result=enhanced_data.get('ioc_detections'),  # Pass IOC results
                        remediation_guidance=enhanced_data.get('remediation_guidance'),
                        output_pdf_path=individual_pdf
                    )
                    
                    if pdf_success:
                        output_files.append(individual_pdf)
                
                # Generate TXT report with full Scanner.py features
                if report_format in ('1', '3'):
                    txt_success = report_generator.create_txt_report(
                        image_path=image_path,
                        scan_results=local_threats,
                        ai_analysis=result.get('ai_analysis'),
                        vt_result=enhanced_data.get('vt_result'),
                        ha_result=enhanced_data.get('ha_result'),

                        otx_result=enhanced_data.get('otx_result'),
                        metadefender_result=enhanced_data.get('metadefender_result'),
                        exiftool_data=enhanced_data.get('exif_metadata'),
                        string_analysis=enhanced_data.get('string_analysis'), 
                        ioc_result=enhanced_data.get('ioc_detections'),  # Pass IOC results
                        remediation_guidance=enhanced_data.get('remediation_guidance'),
                        output_txt_path=individual_txt,
                        file_hash_sha256=enhanced_data.get('file_hash'),
                        file_hash_md5=enhanced_data.get('md5')
                    )
                    
                    if txt_success:
                        output_files.append(individual_txt)
                    
            except Exception as e:
                if callback:
                    callback(f"Error generating report for image {i}: {str(e)}")
                continue
        
        # Generate consolidated summary report (skip if PDF-only is selected)
        if report_format in ('1', '3'):
            try:
                summary_txt = os.path.join(reports_dir, f"{output_name}_summary.txt")
                with open(summary_txt, "w", encoding='utf-8') as f:
                    f.write("BROWSER AGENT SCAN SUMMARY\n")
                    f.write("=" * 80 + "\n\n")
                    f.write(f"Target URL: {target_url}\n")
                    f.write(f"Total Images Found: {len(image_urls)}\n")
                    f.write(f"Images Successfully Processed: {processed_count}\n")
                    f.write(f"Threats Detected: {threat_count}\n")
                    f.write(f"Clean Images: {clean_count}\n\n")
                    
                    f.write("INDIVIDUAL REPORTS GENERATED:\n")
                    f.write("-" * 40 + "\n")
                    for file in output_files:
                        f.write(f"* {file}\n")
                    
                    f.write(f"\nOverall Risk Level: {'HIGH - THREATS DETECTED' if threat_count > 0 else 'LOW - CLEAN'}\n")
                    f.write(f"Recommendation: {'IMMEDIATE ACTION REQUIRED' if threat_count > 0 else 'All images appear clean'}\n")
                
                output_files.append(summary_txt)
            except Exception as e:
                if callback:
                    callback(f"Summary generation failed: {e}")

        
        if callback:
            callback("Comprehensive scan completed successfully!")
        
        # Create scan_data dictionary with summary information
        scan_data = {
            'total_images': len(image_urls),
            'processed_images': processed_count,
            'threats_detected': threat_count,
            'clean_images': clean_count,
            'results': scan_results,
            'target_url': target_url
        }
        
        return {
            'success': True,
            'scan_data': scan_data,
            'output_files': output_files,
            'error': None
        }
        
    except Exception as e:
        return {
            'success': False,
            'error': str(e),
            'scan_data': None,
            'output_files': []
        }

if __name__ == "__main__":
    print("[BROWSER AGENT] MALWARE IMAGE SCANNER - Browser Agent")
    print("=" * 60)
    
    import argparse
    parser = argparse.ArgumentParser(description='Malware Image Scanner - Browser Agent')
    parser.add_argument('--url', help='Target website URL')
    parser.add_argument('--method', choices=['1', '2'], default='2', help='Browsing method')
    parser.add_argument('--output', help='Output filename (without extension)')
    args = parser.parse_args()
    
    if args.url:
        target_url = args.url
        browser_choice = args.method
        output_name = args.output
    else:
        target_url = input("[URL] Enter the target website URL (with images): ").strip()
        print("[CONFIG] Choose browsing method:")
        print("1. Visual Firefox browser (opens real Firefox window)")
        print("2. Background HTTP request (faster, no GUI)")
        browser_choice = input("Enter your choice (1/2): ").strip()
        output_name = None
    
    def progress_callback(message):
        print(f"[STATUS] {message}")
    
    result = scan_website_images(
        target_url=target_url,
        browser_method=browser_choice,
        output_name=output_name,
        callback=progress_callback
    )
    
    if result['success']:
        scan_data = result['scan_data']
        print(f"\n[OK] Scan completed!")
        print(f"[STATS] Summary: {scan_data['threats_detected']} threats detected, {scan_data['clean_images']} clean images")
        
        for output_file in result['output_files']:
            print(f"[REPORT] Report saved: {output_file}")
    else:
        print(f"[ERROR] Scan failed: {result['error']}")
