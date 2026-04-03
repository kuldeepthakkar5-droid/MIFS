"""
Enhanced Single Image Scanner Module
====================================

This module provides comprehensive single image malware scanning capabilities that integrate:
- Scanner.py's pattern-based malware detection
- VirusTotal and Hybrid Analysis API integration  
- EXIF metadata extraction (pyexiv2 + PIL fallback)
- AI-powered threat analysis using Google Gemini
- Comprehensive report generation (PDF + TXT)
- Structured logging and error handling

Usage:
    scanner = SingleImageScanner()
    result = scanner.scan_image(image_path, generate_reports=True)
"""

import os
import sys
import json
import time
import hashlib
import logging
import threading
import traceback
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Any
from concurrent.futures import ThreadPoolExecutor, TimeoutError, as_completed
from contextlib import redirect_stdout
import io

# Core scanning imports
import Scanner
from Strings import StringExtractor
import report_generator
import main_browser_agent

# Image processing imports  
from PIL import Image
from PIL.ExifTags import TAGS

# AI imports
try:
    import google.generativeai as genai
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False
    print("[WARNING] Google GenerativeAI not available - AI analysis will be disabled")

# Import IOC Manager
try:
    from rules.IOC.ioc_manager import IOCManager
    IOC_MANAGER_AVAILABLE = True
except ImportError as e:
    print(f"[WARNING] IOC Manager not available: {e}")
    IOC_MANAGER_AVAILABLE = False

# EXIF extraction imports
try:
    import pyexiv2
    PYEXIV2_AVAILABLE = True
except ImportError:
    PYEXIV2_AVAILABLE = False

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('single_image_scanner.log'),
        logging.StreamHandler()
    ]
)

class SingleImageScanner:
    """
    Comprehensive single image malware scanner that integrates all scanning capabilities.
    """
    
    def __init__(self, api_keys_file: str = "api_keys.json"):
        """
        Initialize the scanner with API configuration.
        
        Args:
            api_keys_file: Path to the API keys configuration file
        """
        self.logger = logging.getLogger(__name__)
        self.api_keys_file = api_keys_file
        self.api_config = self._load_api_keys()
        self.ai_model = None
        self.ai_available = False
        
        # Thread safety
        self._lock = threading.Lock()
        
        # Performance tracking
        self.scan_stats = {
            'total_scans': 0,
            'successful_scans': 0,
            'failed_scans': 0,
            'avg_scan_time': 0.0
        }
        
        self.logger.info("[SCANNER] Single Image Scanner initialized")
        self.logger.info(f"[KEY FILE] API Keys File: {self.api_keys_file}")
        
        # Initialize AI if available
        self._initialize_ai()
        
        # Initialize IOC Manager
        self.ioc_manager = None
        if IOC_MANAGER_AVAILABLE:
            try:
                # Assuming rules are in rules/IOC relative to this script or configured path
                rules_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules", "IOC")
                self.ioc_manager = IOCManager(rules_dir=rules_path)
            except Exception as e:
                self.logger.error(f"Failed to initialize IOC Manager: {e}")
    
    def _create_ioc_signature(self, ioc: Dict[str, Any]) -> str:
        """
        Create a unique signature for an IOC to identify duplicates.
        
        Args:
            ioc: IOC dictionary
            
        Returns:
            Unique signature string
        """
        # Use rule_name, first 200 chars of matched_strings (joined), and severity for signature
        rule_name = ioc.get('rule_name', '')
        matched_strings = ioc.get('matched_strings', [])
        severity = ioc.get('severity', '')
        
        # Create a normalized string from all matched strings (joined and truncated)
        # This provides better uniqueness than just the first string
        all_matches = '|'.join(matched_strings)[:200] if matched_strings else ''
        
        # Create signature components
        signature_parts = [
            rule_name.lower().strip(),
            severity.lower().strip(),
            all_matches.lower().strip()
        ]
        
        # Join with pipe delimiter
        signature = '|'.join(signature_parts)
        
        # Create hash for consistent length
        return hashlib.md5(signature.encode()).hexdigest()
    
    def _deduplicate_iocs(self, iocs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Deduplicate IOC list while preserving all context.
        
        Args:
            iocs: List of IOC dictionaries
            
        Returns:
            Deduplicated IOC list
        """
        if not iocs:
            return []
        
        seen_signatures = {}
        deduplicated = []
        
        for ioc in iocs:
            signature = self._create_ioc_signature(ioc)
            
            if signature not in seen_signatures:
                # First occurrence - keep as-is
                seen_signatures[signature] = ioc
                deduplicated.append(ioc)
                self.logger.debug(f"[IOC DEDUP] New IOC: {ioc.get('rule_name')} - {signature[:16]}...")
            else:
                # Duplicate found - merge context if needed
                existing_ioc = seen_signatures[signature]
                
                # Merge additional context from duplicate
                for key, value in ioc.items():
                    if key not in existing_ioc and key not in ['rule_name', 'description', 'severity', 'matched_strings']:
                        existing_ioc[key] = value
                
                # Merge sources if different
                existing_source = existing_ioc.get('source', '')
                duplicate_source = ioc.get('source', '')
                if duplicate_source and duplicate_source != existing_source:
                    if existing_source:
                        existing_ioc['source'] = f"{existing_source}, {duplicate_source}"
                    else:
                        existing_ioc['source'] = duplicate_source
                
                self.logger.debug(f"[IOC DEDUP] Duplicate merged: {ioc.get('rule_name')} - {signature[:16]}...")
        
        self.logger.info(f"[IOC DEDUP] Deduplicated {len(iocs)} IOCs to {len(deduplicated)} unique IOCs")
        return deduplicated
        
    def _load_api_keys(self) -> Dict[str, Any]:
        """Load API keys from configuration file."""
        try:
            with open(self.api_keys_file, "r") as f:
                config = json.load(f)
            
            api_config = {
                'vt_key': config.get("virustotal_api_key"),
                'vt_enabled': bool(config.get("virustotal_api_key", "").strip()),
                'ha_key': config.get("hybrid_analysis_api_key"), 
                'ha_enabled': bool(config.get("hybrid_analysis_api_key", "").strip()),
                'gemini_key': config.get("google_gemini_api_key"),
                'gemini_enabled': bool(config.get("google_gemini_api_key", "").strip()),
                'otx_key': config.get("otx_api_key"),
                'otx_enabled': bool(config.get("otx_api_key", "").strip()),
                'metadefender_key': config.get("metadefender_api_key"),
                'metadefender_enabled': bool(config.get("metadefender_api_key", "").strip()),
                'timeout': config.get("timeout", 30)
            }
            
            self.logger.info(f"[KEYS] API Keys loaded - VT: {api_config['vt_enabled']}, HA: {api_config['ha_enabled']}, OTX: {api_config['otx_enabled']}, MD: {api_config['metadefender_enabled']}, AI: {api_config['gemini_enabled']}")
            return api_config
            
        except FileNotFoundError:
            self.logger.warning(f"[FILE] {self.api_keys_file} not found - creating template")
            self._create_api_keys_template()
            return self._get_default_api_config()
        except Exception as e:
            self.logger.error(f"[ERROR] Error loading API keys: {e}")
            return self._get_default_api_config()
    
    def _get_default_api_config(self) -> Dict[str, Any]:
        """Get default API configuration when keys are not available."""
        return {
            'vt_key': None, 'vt_enabled': False,
            'ha_key': None, 'ha_enabled': False, 
            'gemini_key': None, 'gemini_enabled': False,
            'otx_key': None, 'otx_enabled': False,
            'metadefender_key': None, 'metadefender_enabled': False,
            'timeout': 30
        }
    
    def _create_api_keys_template(self) -> None:
        """Create API keys template file."""
        template = {
            "virustotal_api_key": "PUT_YOUR_VT_API_KEY_HERE",
            "hybrid_analysis_api_key": "PUT_YOUR_HA_API_KEY_HERE",
            "otx_api_key": "PUT_YOUR_OTX_API_KEY_HERE",
            "metadefender_api_key": "PUT_YOUR_METADEFENDER_KEY_HERE",
            "google_gemini_api_key": "PUT_YOUR_GEMINI_API_KEY_HERE",
            "timeout": 30
        }
        
        try:
            with open(self.api_keys_file, "w") as f:
                json.dump(template, f, indent=4)
            self.logger.info(f"[OK] Created {self.api_keys_file} template")
        except Exception as e:
            self.logger.error(f"[ERROR] Failed to create API keys template: {e}")
    
    def _initialize_ai(self) -> None:
        """Initialize AI model if API key is available."""
        if not GENAI_AVAILABLE:
            self.logger.warning("[WARNING] Google GenerativeAI library not available")
            return
            
        if not self.api_config.get('gemini_enabled'):
            self.logger.info("[INFO] Google Gemini API key not configured - AI analysis disabled")
            return
            
        try:
            genai.configure(api_key=self.api_config['gemini_key'])
            self.ai_model = genai.GenerativeModel("gemini-2.5-flash")
            
            # Test API connection
            test_response = self.ai_model.generate_content("Connection test")
            self.ai_available = True
            self.logger.info("[OK] Google Gemini AI initialized successfully")
            
        except Exception as e:
            self.logger.error(f"[ERROR] AI initialization failed: {e}")
            self.ai_model = None
            self.ai_available = False
    
    def _calculate_file_hash(self, file_path: str) -> Optional[str]:
        """Calculate SHA256 hash of the file."""
        try:
            with open(file_path, 'rb') as f:
                return hashlib.sha256(f.read()).hexdigest()
        except Exception as e:
            self.logger.error(f"[ERROR] Error calculating file hash: {e}")
            return None
    
    def _perform_pattern_scan(self, file_path: str) -> Tuple[bool, List[Tuple]]:
        """Perform pattern-based malware detection using Scanner.py."""
        try:
            self.logger.info(f"[SCAN] Starting pattern-based scan: {os.path.basename(file_path)}")
            start_time = time.time()
            
            # Use Scanner.py's comprehensive scan_image function
            has_threats, pattern_hits = Scanner.scan_image(file_path, ioc_manager=self.ioc_manager)
            
            scan_time = time.time() - start_time
            self.logger.info(f"[STATS] Pattern scan completed in {scan_time:.2f}s - Threats: {has_threats}")
            
            if has_threats:
                self.logger.warning(f"[WARNING] Pattern-based threats detected: {len(pattern_hits)} hits")
                for i, (name, info, code) in enumerate(pattern_hits[:3], 1):
                    self.logger.warning(f"   {i}. {name} (Severity: {info.get('severity', 'Unknown')})")
            
            return has_threats, pattern_hits
            
        except Exception as e:
            self.logger.error(f"[ERROR] Pattern scan failed: {e}")
            return False, []
    
    def _perform_virustotal_scan(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Perform VirusTotal API scan."""
        if not self.api_config.get('vt_enabled'):
            self.logger.info("[INFO] VirusTotal API disabled")
            return None
            
        try:
            self.logger.info("[VT] Starting VirusTotal scan...")
            start_time = time.time()
            
            # Use Scanner.py's VirusTotal implementation
            vt_result = Scanner.check_virustotal_with_library(
                file_path, 
                self.api_config['vt_key'], 
                self.api_config.get('timeout', 30)
            )
            
            scan_time = time.time() - start_time
            self.logger.info(f"[STATS] VirusTotal scan completed in {scan_time:.2f}s")
            
            if vt_result and vt_result.get('threat_detected'):
                self.logger.warning(f"[WARNING] VirusTotal threat detected: {vt_result.get('detection_ratio', 'N/A')}")
            
            return vt_result
            
        except Exception as e:
            self.logger.error(f"[ERROR] VirusTotal scan failed: {e}")
            return {'status': 'error', 'error': str(e)}
    
    def _perform_hybrid_analysis_scan(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Perform Hybrid Analysis API scan."""
        if not self.api_config.get('ha_enabled'):
            self.logger.info("[INFO] Hybrid Analysis API disabled")
            return None
            
        try:
            self.logger.info("[HA] Starting Hybrid Analysis scan...")
            start_time = time.time()
            
            # Use Scanner.py's Hybrid Analysis implementation
            ha_result = Scanner.check_hybrid_analysis_direct(
                file_path,
                self.api_config['ha_key']
            )
            
            scan_time = time.time() - start_time
            self.logger.info(f"[STATS] Hybrid Analysis scan completed in {scan_time:.2f}s")
            
            if ha_result and ha_result.get('threat_detected'):
                self.logger.warning(f"[WARNING] Hybrid Analysis threat detected: {ha_result.get('verdict', 'N/A')}")
            
            return ha_result
            
        except Exception as e:
            self.logger.error(f"[ERROR] Hybrid Analysis scan failed: {e}")
            return {'status': 'error', 'error': str(e)}
            return {'status': 'error', 'error': str(e)}

    def _perform_otx_scan(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Perform AlienVault OTX API scan."""
        if not self.api_config.get('otx_enabled'):
            self.logger.info("[INFO] AlienVault OTX API disabled")
            return None
            
        try:
            self.logger.info("[OTX] Starting OTX scan...")
            start_time = time.time()
            
            # Use Scanner.py's OTX implementation
            otx_result = Scanner.check_otx_intelligence_api(
                file_path,
                self.api_config['otx_key']
            )
            
            scan_time = time.time() - start_time
            self.logger.info(f"[STATS] OTX scan completed in {scan_time:.2f}s")
            
            if otx_result and otx_result.get('threat_detected'):
                self.logger.warning(f"[WARNING] OTX threat detected: {otx_result.get('pulse_count')} pulses")
            
            return otx_result
            
        except Exception as e:
            self.logger.error(f"[ERROR] OTX scan failed: {e}")
            return {'status': 'error', 'error': str(e)}
    
    
    def _perform_metadefender_scan(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Perform Metadefender Cloud API scan."""
        if not self.api_config.get('metadefender_enabled'):
            self.logger.info("[INFO] Metadefender Cloud API disabled")
            return None
            
        try:
            self.logger.info("[METADEFENDER] Starting Metadefender scan...")
            start_time = time.time()
            
            # Use Scanner.py's Metadefender implementation with 60s timeout for web scans
            md_result = Scanner.scan_file_metadefender(
                file_path,
                self.api_config['metadefender_key'],
                max_poll_time=60  # Reduced from 120s default to prevent web timeout
            )
            
            scan_time = time.time() - start_time
            self.logger.info(f"[STATS] Metadefender scan completed in {scan_time:.2f}s")
            
            if md_result and md_result.get('threat_detected'):
                verdict = md_result.get('scan_all_result_a', 'Infected')
                self.logger.warning(f"[WARNING] Metadefender threat detected: {verdict}")
            elif md_result and md_result.get('status') == 'timeout':
                self.logger.warning(f"[METADEFENDER] Scan timed out but link available: {md_result.get('link', 'N/A')}")
            
            return md_result
            
        except Exception as e:
            self.logger.error(f"[ERROR] Metadefender scan failed: {e}")
            return {'status': 'error', 'error': str(e)}

    def _extract_exif_metadata(self, file_path: str) -> Dict[str, Any]:
        """Extract EXIF metadata using pyexiv2 or PIL fallback."""
        try:
            self.logger.info("[EXIF] Extracting EXIF metadata...")
            
            # Try pyexiv2 first for comprehensive metadata
            if PYEXIV2_AVAILABLE:
                try:
                    # Use Scanner.py's extract_metadata_with_exiftool for consistency
                    exif_data = Scanner.extract_metadata_with_exiftool(file_path)
                    if exif_data and 'Error' not in str(exif_data):
                        self.logger.info(f"[OK] EXIF metadata extracted via pyexiv2: {len(exif_data)} fields")
                        return exif_data
                except Exception as e:
                    self.logger.warning(f"[WARNING] pyexiv2 extraction failed: {e}")
            
            # Fallback to PIL EXIF extraction
            try:
                with Image.open(file_path) as img:
                    exif_data = img._getexif()
                    if exif_data:
                        # Convert numeric tags to readable names
                        readable_exif = {}
                        for tag_id, value in exif_data.items():
                            tag_name = TAGS.get(tag_id, tag_id)
                            readable_exif[tag_name] = value
                        
                        self.logger.info(f"[OK] EXIF metadata extracted via PIL: {len(readable_exif)} fields")
                        return readable_exif
                    else:
                        self.logger.info("[INFO] No EXIF metadata found")
                        return {}
            except Exception as e:
                self.logger.warning(f"[WARNING] PIL EXIF extraction failed: {e}")
                return {}
                
        except Exception as e:
            self.logger.error(f"[ERROR] EXIF metadata extraction failed: {e}")
            return {}
    
    def _extract_strings(self, file_path: str) -> Optional[str]:
        """Extract and analyze strings from the image file."""
        try:
            self.logger.info("[STRINGS] Extracting strings...")
            
            extractor = StringExtractor()
            string_data = extractor.process_file(file_path)
            formatted_strings = extractor.format_strings_for_report(string_data)
            
            self.logger.info("[OK] String extraction completed")
            return formatted_strings
            
        except Exception as e:
            self.logger.error(f"[ERROR] String extraction failed: {e}")
            return None
    
    def _generate_ai_analysis(self, file_path: str, is_threat: bool, pattern_hits: List[Tuple], 
                            vt_result: Optional[Dict], ha_result: Optional[Dict], otx_result: Optional[Dict], metadefender_result: Optional[Dict]) -> Optional[str]:
        """Generate AI-powered threat analysis."""
        if not self.ai_available:
            self.logger.info("[INFO] AI analysis not available")
            return "AI analysis not available. Configure Google Gemini API key to enable."
        
        try:
            self.logger.info("[AI] Starting AI security analysis...")
            start_time = time.time()
            
            filename = os.path.basename(file_path)
            file_size = os.path.getsize(file_path)
            
            if is_threat:
                # Analysis for malicious files
                threat_summary = ""
                if pattern_hits:
                    for name, info, code in pattern_hits:
                        severity = info.get('severity', 'Unknown')
                        category = info.get('category', 'Unknown')
                        threat_summary += f"Script Type: {name}, Severity: {severity}, Category: {category}, Code: {code[:150]}...\\n"
                
                vt_status = "Not Available"
                if vt_result:
                    if vt_result.get('threat_detected'):
                        vt_status = f"DETECTED - {vt_result.get('detection_ratio', 'N/A')}"
                    else:
                        vt_status = "CLEAN"
                
                ha_status = "Not Available"  
                if ha_result:
                    ha_status = ha_result.get('verdict', 'Unknown')
                
                otx_status = "Not Available"
                if otx_result:
                    if otx_result.get('threat_detected'):
                        otx_status = f"DETECTED - {otx_result.get('pulse_count')} pulses"
                    else:
                        otx_status = "CLEAN"
                
                md_status = "Not Available"
                if metadefender_result:
                    if metadefender_result.get('threat_detected'):
                        md_status = f"DETECTED - {metadefender_result.get('scan_all_result_a', 'Infected')}"
                    else:
                        md_status = "CLEAN"
                
                ai_prompt = f"""
                Analyze this malware detection in a single image file and provide a structured security analysis:
                
                File Name: {filename}
                File Size: {file_size:,} bytes
                VirusTotal Status: {vt_status}
                Hybrid Analysis: {ha_status}
                AlienVault OTX: {otx_status}
                Metadefender Cloud: {md_status}
                Pattern-based Threats Found:
                {threat_summary}
                
                Provide analysis in exactly 6 numbered sections:
                1. Threat Classification and Severity Assessment
                2. Technical Explanation of Malicious Code
                3. Potential Attack Vectors and Exploitation Methods  
                4. Impact on Target Systems
                5. Recommended Mitigation Steps
                6. False Positive Likelihood Assessment
                
                Write each section clearly with detailed explanations. Use plain text without markdown formatting.
                """
            else:
                # Analysis for clean files
                vt_clean = vt_result and not vt_result.get('threat_detected', False)
                ha_clean = ha_result and ha_result.get('verdict', '').lower() in ['clean', 'no verdict']
                otx_clean = otx_result and not otx_result.get('threat_detected', True)
                md_clean = metadefender_result and not metadefender_result.get('threat_detected', True)
                
                ai_prompt = f"""
                Analyze this clean image file and provide a comprehensive security assessment:
                
                File Name: {filename}
                File Size: {file_size:,} bytes
                Status: No threats detected by pattern analysis
                VirusTotal: {'CLEAN' if vt_clean else 'Not Available'}
                Hybrid Analysis: {'CLEAN' if ha_clean else 'Not Available'}
                AlienVault OTX: {'CLEAN' if otx_clean else 'Not Available'}
                Metadefender Cloud: {'CLEAN' if md_clean else 'Not Available'}
                
                Provide analysis in exactly 6 numbered sections:
                1. File Security Assessment and Clean Status Verification
                2. Technical Analysis of File Structure and Metadata
                3. Potential Security Considerations and Best Practices
                4. File Integrity and Format Analysis  
                5. Recommended Security Measures for Similar Files
                6. Overall Security Confidence Level
                
                Write each section clearly with detailed explanations. Use plain text without markdown formatting.
                """
            
            response = self.ai_model.generate_content(ai_prompt)
            ai_analysis = response.text.strip()
            
            analysis_time = time.time() - start_time
            self.logger.info(f"[OK] AI analysis completed in {analysis_time:.2f}s - {len(ai_analysis)} characters generated")
            
            return ai_analysis
            
        except Exception as e:
            error_msg = str(e)
            if "429" in error_msg or "quota" in error_msg.lower():
                self.logger.warning("[WARNING] AI API quota exceeded")
                return "AI analysis quota exceeded. Upgrade to paid tier for unlimited analysis."
            else:
                self.logger.error(f"[ERROR] AI analysis failed: {e}")
                return f"AI analysis failed: {error_msg}"
    
    def _generate_remediation_guidance(self, pattern_hits: List[Tuple]) -> Optional[str]:
        """Generate remediation guidance for detected threats."""
        if not pattern_hits:
            return None
            
        try:
            self.logger.info("[GUIDANCE] Generating remediation guidance...")
            
            # Capture remediation guidance from main_browser_agent
            f = io.StringIO()
            with redirect_stdout(f):
                main_browser_agent.provide_remediation_guidance(pattern_hits)
            guidance = f.getvalue()
            
            self.logger.info("[OK] Remediation guidance generated")
            return guidance
            
        except Exception as e:
            self.logger.error(f"[ERROR] Remediation guidance generation failed: {e}")
            return None
    
    def scan_image(self, file_path: str, generate_reports: bool = True, 
                   report_name: Optional[str] = None, report_format: str = '3') -> Dict[str, Any]:
        """
        Perform comprehensive single image malware scan.
        
        Args:
            file_path: Path to the image file to scan
            generate_reports: Whether to generate PDF/TXT reports
            report_name: Custom report name (optional)
            report_format: Which format to generate (1=TXT, 2=PDF, 3=Both)
            
        Returns:
            Dictionary containing scan results and metadata
        """
        scan_start_time = time.time()
        
        with self._lock:
            self.scan_stats['total_scans'] += 1
        
        self.logger.info(f"[SCANNER] Starting comprehensive scan: {os.path.basename(file_path)}")
        
        # Validate input file
        if not os.path.exists(file_path):
            error_msg = f"File not found: {file_path}"
            self.logger.error(f"[ERROR] {error_msg}")
            with self._lock:
                self.scan_stats['failed_scans'] += 1
            return {'success': False, 'error': error_msg}
        
        # Calculate file hash for caching and reporting
        file_hash = self._calculate_file_hash(file_path)
        file_size = os.path.getsize(file_path)
        
        self.logger.info(f"[FILE] File: {os.path.basename(file_path)} ({file_size:,} bytes)")
        if file_hash:
            self.logger.info(f"[HASH] SHA256: {file_hash}")
        
        # Initialize result containers
        scan_results = {
            'success': True,
            'file_path': file_path,
            'file_name': os.path.basename(file_path),
            'file_size': file_size,
            'file_hash': file_hash,
            'scan_timestamp': datetime.now().isoformat(),
            'is_threat': False,
            'pattern_hits': [],
            'vt_result': None,
            'ha_result': None, 
            'otx_result': None,
            'metadefender_result': None,
            'exif_metadata': {},
            'string_analysis': None,
            'ai_analysis': None,
            'remediation_guidance': None,
            'generated_reports': [],
            'scan_duration': 0.0,
            'error': None
        }
        
        try:
            # Perform all scans in parallel using ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=7) as executor:
                # Submit all scanning tasks concurrently
                future_tasks = {
                    'pattern': executor.submit(self._perform_pattern_scan, file_path),
                    'vt': executor.submit(self._perform_virustotal_scan, file_path),
                    'ha': executor.submit(self._perform_hybrid_analysis_scan, file_path),
                    'otx': executor.submit(self._perform_otx_scan, file_path),
                    'metadefender': executor.submit(self._perform_metadefender_scan, file_path),
                    'exif': executor.submit(self._extract_exif_metadata, file_path),
                    'strings': executor.submit(self._extract_strings, file_path)
                }
                
                # Collect results as they complete (true concurrency).
                # API tasks get a shorter per-task timeout so a hung/auth-failed
                # call does not delay the rest of the pipeline.
                API_TASK_TIMEOUT = 60    # seconds per remote API call
                LOCAL_TASK_TIMEOUT = 120 # seconds for local tasks

                TASK_TIMEOUTS = {
                    'pattern': LOCAL_TASK_TIMEOUT,
                    'exif': LOCAL_TASK_TIMEOUT,
                    'strings': LOCAL_TASK_TIMEOUT,
                    'vt': API_TASK_TIMEOUT,
                    'ha': API_TASK_TIMEOUT,
                    'otx': API_TASK_TIMEOUT,
                    'metadefender': API_TASK_TIMEOUT,
                }

                # Build reverse map: future → task_name
                future_to_name = {fut: name for name, fut in future_tasks.items()}

                try:
                    for completed_future in as_completed(list(future_to_name.keys()),
                                                         timeout=max(TASK_TIMEOUTS.values())):
                        task_name = future_to_name[completed_future]
                        try:
                            result = completed_future.result(timeout=TASK_TIMEOUTS.get(task_name, LOCAL_TASK_TIMEOUT))

                            if task_name == 'pattern':
                                is_threat, pattern_hits = result
                                scan_results['is_threat'] = is_threat
                                scan_results['pattern_hits'] = pattern_hits
                            elif task_name == 'vt':
                                scan_results['vt_result'] = result
                            elif task_name == 'ha':
                                scan_results['ha_result'] = result
                            elif task_name == 'otx':
                                scan_results['otx_result'] = result
                            elif task_name == 'metadefender':
                                scan_results['metadefender_result'] = result
                            elif task_name == 'exif':
                                scan_results['exif_metadata'] = result
                            elif task_name == 'strings':
                                scan_results['string_analysis'] = result

                        except TimeoutError:
                            self.logger.warning(f"[TIMEOUT] {task_name.upper()} scan timed out after {TASK_TIMEOUTS.get(task_name, LOCAL_TASK_TIMEOUT)}s")
                        except Exception as e:
                            self.logger.error(f"[ERROR] {task_name.upper()} scan failed: {e}")
                except TimeoutError:
                    self.logger.warning("[TIMEOUT] Overall scan collection timed out — some tasks may be incomplete")
            # End of ThreadPoolExecutor context — all futures are done or cancelled

            # Update overall threat status based on all scan results
            if scan_results['vt_result'] and scan_results['vt_result'].get('threat_detected'):
                scan_results['is_threat'] = True
            if scan_results['ha_result'] and scan_results['ha_result'].get('threat_detected'):
                scan_results['is_threat'] = True
            if scan_results['otx_result'] and scan_results['otx_result'].get('threat_detected'):
                scan_results['is_threat'] = True
            if scan_results['metadefender_result'] and scan_results['metadefender_result'].get('threat_detected'):
                scan_results['is_threat'] = True

            # IOC Detection (YARA) - Sequential to avoid thread safety issues if any (though yara is thread safe usually)
            # or just to simplify.
            if self.ioc_manager:
                try:
                    self.logger.info("="*60)
                    self.logger.info("[IOC PHASE 1] Running IOC detection scan on raw file...")
                    ioc_detections = self.ioc_manager.scan_image_for_iocs(file_path)
                    self.logger.info(f"[IOC PHASE 1] Raw file scan found {len(ioc_detections)} IOCs")
                    
                    # Also scan any decoded payloads from pattern hits
                    # Use the new scan_content_with_decoding method that handles encoding detection
                    pattern_hits = scan_results.get('pattern_hits', [])
                    self.logger.info(f"[IOC PHASE 2] Pattern hits available: {len(pattern_hits)} hits")
                    
                    if pattern_hits:
                        self.logger.info("Scanning pattern hits with decoding pipeline for IOCs...")
                        for hit in scan_results['pattern_hits']:
                            # Pattern hits can be tuples: (name, details, matched_text) or dicts from process_detected_payload
                            hit_name = ''
                            details = {}
                            matched_text = ''
                            decoded_payload = None
                            original_encoded = ''
                            encoding = 'original'
                            field = 'unknown_field'
                            
                            # Handle both tuple and dict formats
                            if isinstance(hit, dict):
                                # Dict format from process_detected_payload()
                                hit_name = hit.get('name', '')
                                details = hit.get('details', {})
                                matched_text = hit.get('display_code', '')
                                decoded_payload = hit.get('full_decoded_payload') or hit.get('decoded_payload')
                                encoding = hit.get('encoding_type', 'original') or hit.get('details', {}).get('encoding', 'original')
                                original_encoded = details.get('original_encoded', '')
                                field = details.get('field', 'unknown_field')
                                # Also check all_scripts in details for decoded PHP code
                                if not decoded_payload and isinstance(details, dict):
                                    all_scripts = details.get('all_scripts', [])
                                    if all_scripts:
                                        decoded_payload = '\n'.join(
                                            s if isinstance(s, str) else str(s)
                                            for s in all_scripts if s
                                        )
                            elif isinstance(hit, (tuple, list)) and len(hit) >= 2:
                                # Tuple format: (name, details, matched_text)
                                hit_name = hit[0] if len(hit) > 0 else ''
                                details = hit[1] if len(hit) > 1 else {}
                                matched_text = hit[2] if len(hit) > 2 else ''
                                
                                # Get encoding from details, or infer from hit name
                                encoding = details.get('encoding', 'original') if isinstance(details, dict) else 'original'
                                original_encoded = details.get('original_encoded', '') if isinstance(details, dict) else ''
                                field = details.get('field', 'unknown_field') if isinstance(details, dict) else 'unknown_field'
                                
                                # Get decoded payload from details
                                if isinstance(details, dict):
                                    decoded_payload = details.get('full_decoded_payload') or details.get('decoded_payload')
                                    # Also check all_scripts – for XOR/encoded payloads, Scanner.py
                                    # stores the decoded PHP code here even when decoded_payload is absent
                                    if not decoded_payload:
                                        all_scripts = details.get('all_scripts', [])
                                        if all_scripts:
                                            # Concatenate all decoded script fragments
                                            decoded_payload = '\n'.join(
                                                s if isinstance(s, str) else str(s)
                                                for s in all_scripts if s
                                            )
                                
                                # Infer encoding from hit name if not in details
                                if encoding == 'original' or not encoding:
                                    hit_name_lower = hit_name.lower()
                                    if 'base64' in hit_name_lower:
                                        encoding = 'BASE64'
                                    elif 'rot13' in hit_name_lower:
                                        encoding = 'ROT13'
                                    elif 'xor' in hit_name_lower:
                                        encoding = 'XOR'
                                    elif 'hex' in hit_name_lower:
                                        encoding = 'HEX'
                                
                                # Check original_detections for consolidated hits (e.g., from consolidate_php_threats)
                                # Encoding info is lost during consolidation but preserved in original_detections
                                if encoding == 'original' and isinstance(details, dict):
                                    original_detections = details.get('original_detections', [])
                                    if original_detections:
                                        for orig in original_detections:
                                            orig_lower = str(orig).lower()
                                            if 'base64' in orig_lower:
                                                encoding = 'BASE64'
                                                break
                                            elif 'rot13' in orig_lower:
                                                encoding = 'ROT13'
                                                break
                                            elif 'xor' in orig_lower:
                                                encoding = 'XOR'
                                                break
                                            elif 'hex' in orig_lower:
                                                encoding = 'HEX'
                                                break
                            else:
                                # Unknown format, skip
                                self.logger.warning(f"Unknown hit format: {type(hit)}")
                                continue
                            

                            # DEBUG: Log the hit details to trace encoding detection
                            self.logger.info(f"[IOC DEBUG] Hit: {hit_name}, Encoding: {encoding}, Matched text length: {len(matched_text) if matched_text else 0}")
                            self.logger.info(f"[IOC DEBUG] Hit type: {type(hit)}, Details type: {type(details)}")
                            if isinstance(details, dict):
                                self.logger.info(f"[IOC DEBUG] Details keys: {list(details.keys())}")
                                if 'full_decoded_payload' in details:
                                    self.logger.info(f"[IOC DEBUG] full_decoded_payload found in details: {len(details['full_decoded_payload'])} chars")
                                if 'decoded_payload' in details:
                                    self.logger.info(f"[IOC DEBUG] decoded_payload found in details: {len(details['decoded_payload'])} chars")
                            if decoded_payload:
                                self.logger.info(f"[IOC DEBUG] Decoded payload available: {len(decoded_payload)} chars")
                            
                            # Determine what content to scan for IOCs
                            # Use the decoding pipeline which will detect encoding, decode, and scan both
                            # This ensures Base64/XOR/ROT13/Hex encoded payloads are properly decoded before IOC scanning
                            content_to_scan = matched_text if matched_text and len(matched_text) > 10 else None
                            
                            if content_to_scan:
                                # DEBUG: Show preview of what's being scanned
                                preview = content_to_scan[:100].replace('\n', '\\n').replace('\r', '\\r')
                                self.logger.info(f"[IOC DEBUG] Content preview: {preview}...")
                                
                                identifier = f"pattern_hit_{encoding}_{field}"
                                
                                # Use scan_content_with_decoding to handle encoded payloads
                                # This will decode Base64/XOR/ROT13/Hex and scan decoded content for IOCs
                                if hasattr(self.ioc_manager, 'scan_content_with_decoding'):
                                    decode_result = self.ioc_manager.scan_content_with_decoding(content_to_scan, identifier)
                                    content_iocs = decode_result.get('all_detections', [])
                                    
                                    # Log if decoded content was found and scanned
                                    if decode_result.get('encoding_detections'):
                                        self.logger.info(f"[IOC DECODED] Found encoded content, scanning decoded variants")
                                        for enc_det in decode_result.get('encoding_detections', []):
                                            self.logger.info(f"[IOC DECODED] Encoding: {enc_det.get('encoding_type', 'unknown')}")
                                    
                                    # Also include decoded payload from hit details if available
                                    if decoded_payload and len(decoded_payload) > 10:
                                        decoded_iocs = self.ioc_manager.scan_content(decoded_payload, identifier=f"{identifier}_decoded")
                                        if decoded_iocs:
                                            self.logger.info(f"[IOC FOUND] {len(decoded_iocs)} IOCs in pre-decoded payload")
                                            content_iocs.extend(decoded_iocs)
                                else:
                                    # Fallback to regular scan if decoding pipeline not available
                                    content_iocs = self.ioc_manager.scan_content(content_to_scan, identifier=identifier)
                                
                                if content_iocs:
                                    self.logger.info(f"[IOC FOUND] {len(content_iocs)} IOCs from '{hit_name}'")
                                    
                                    # Enrich the IOCs with encoding context if encoding was detected
                                    for ioc in content_iocs:
                                        # Avoid duplicates — deduplicate by rule_name alone so the same
                                        # YARA rule cannot appear more than once regardless of which scan
                                        # phase or field produced it.
                                        rule_name_key = ioc.get('rule_name', '')
                                        is_duplicate = any(
                                            existing.get('rule_name', '') == rule_name_key
                                            for existing in ioc_detections
                                        )
                                        
                                        if not is_duplicate:
                                            # Add encoding context if this was from encoded content
                                            if encoding and encoding.upper() != 'ORIGINAL':
                                                ioc['encoding_context'] = {
                                                    'encoding_type': encoding,
                                                    'original_encoded': original_encoded or matched_text[:200] if matched_text else '',
                                                    'decoded_content': content_to_scan[:500]
                                                }
                                            ioc['field'] = field
                                            ioc_detections.append(ioc)
                                            self.logger.info(f"[IOC ADDED] Rule: {ioc.get('rule_name')}, Source: {hit_name}")
                            else:
                                self.logger.warning(f"[IOC SKIP] No content to scan for hit '{hit_name}'")

                    scan_results['ioc_detections'] = ioc_detections
                    if ioc_detections:
                        scan_results['is_threat'] = True
                        scan_results['threat_source'] = scan_results.get('threat_source', [])
                        scan_results['threat_source'].append("YARA_IOC_Rule")
                        self.logger.info(f"[IOC TOTAL] {len(ioc_detections)} IOC detections total")
                    
                    # PHASE 3: ALWAYS scan string_analysis for encoded payloads
                    # This catches Base64/XOR/ROT13/Hex encoded content that might be missed by pattern scanning
                    # The string extractor finds high entropy strings which often contain encoded payloads
                    # IMPORTANT: string_analysis is a DICT, not a string!
                    self.logger.info("[IOC PHASE 3] Scanning string_analysis for encoded payloads...")
                    string_data = scan_results.get('string_analysis')
                    
                    if string_data and isinstance(string_data, dict):
                        self.logger.info(f"[IOC PHASE 3] Found string_analysis dict with {len(string_data.get('high_entropy_strings', []))} high entropy strings")
                        
                        # Extract high entropy strings - these often contain encoded payloads
                        high_entropy_strings = string_data.get('high_entropy_strings', [])
                        
                        # Scan each high entropy string for IOCs
                        for hes in high_entropy_strings:
                            if isinstance(hes, dict):
                                hes_string = hes.get('string', '')
                                hes_entropy = hes.get('entropy', 0)
                                
                                if hes_string and len(hes_string) > 20:
                                    self.logger.info(f"[IOC PHASE 3] Scanning high entropy string (entropy={hes_entropy:.2f}, len={len(hes_string)}): {hes_string[:60]}...")
                                    
                                    # Use decoding pipeline to scan and decode
                                    if hasattr(self.ioc_manager, 'scan_content_with_decoding'):
                                        decode_result = self.ioc_manager.scan_content_with_decoding(hes_string, f"high_entropy_string_{hes_entropy:.1f}")
                                        decoded_iocs = decode_result.get('all_detections', [])
                                        
                                        if decoded_iocs:
                                            self.logger.info(f"[IOC FOUND] {len(decoded_iocs)} IOCs in high entropy string!")
                                            existing_rules = {e.get('rule_name', '') for e in ioc_detections}
                                            for ioc in decoded_iocs:
                                                if ioc.get('rule_name', '') not in existing_rules:
                                                    ioc['field'] = 'high_entropy_string'
                                                    ioc['source'] = 'string_analysis_decoded'
                                                    ioc['entropy'] = hes_entropy
                                                    ioc_detections.append(ioc)
                                                    existing_rules.add(ioc.get('rule_name', ''))
                                                    scan_results['is_threat'] = True
                                                    scan_results['threat_source'] = scan_results.get('threat_source', [])
                                                    if "YARA_IOC_Rule" not in scan_results['threat_source']:
                                                        scan_results['threat_source'].append("YARA_IOC_Rule")
                                            scan_results['ioc_detections'] = ioc_detections
                                            self.logger.info(f"[IOC TOTAL] {len(ioc_detections)} total after high entropy string scan")
                                            break  # Found IOCs, stop scanning
                                        
                                        # Log if encoding was detected but no IOCs
                                        if decode_result.get('encoding_detections'):
                                            for enc_det in decode_result.get('encoding_detections', []):
                                                enc_type = enc_det.get('encoding_type', 'unknown')
                                                decoded_preview = enc_det.get('decoded_content_preview', '')[:100]
                                                self.logger.info(f"[IOC PHASE 3] Decoded {enc_type}: {decoded_preview}...")
                        
                        # If still no IOCs, also scan printable strings for encoded content
                        if not ioc_detections:
                            printable_strings = string_data.get('printable_strings', [])
                            if printable_strings:
                                self.logger.info(f"[IOC PHASE 3] Scanning {len(printable_strings)} printable strings")
                                # Combine printable strings and scan
                                combined_strings = '\n'.join(str(s) for s in printable_strings[:50] if len(str(s)) > 10)
                                if combined_strings and len(combined_strings) > 50:
                                    if hasattr(self.ioc_manager, 'scan_content_with_decoding'):
                                        string_result = self.ioc_manager.scan_content_with_decoding(combined_strings, "printable_strings")
                                        string_iocs = string_result.get('all_detections', [])
                                        
                                        if string_iocs:
                                            self.logger.info(f"[IOC FOUND] {len(string_iocs)} IOCs in printable strings")
                                            existing_rules = {e.get('rule_name', '') for e in ioc_detections}
                                            for ioc in string_iocs:
                                                if ioc.get('rule_name', '') not in existing_rules:
                                                    ioc['field'] = 'printable_strings'
                                                    ioc['source'] = 'string_analysis'
                                                    ioc_detections.append(ioc)
                                                    existing_rules.add(ioc.get('rule_name', ''))
                                                    scan_results['is_threat'] = True
                                                    scan_results['threat_source'] = scan_results.get('threat_source', [])
                                                    if "YARA_IOC_Rule" not in scan_results['threat_source']:
                                                        scan_results['threat_source'].append("YARA_IOC_Rule")
                                            scan_results['ioc_detections'] = ioc_detections
                        
                        # Also check metadata_strings for encoded content
                        if not ioc_detections:
                            metadata_strings = string_data.get('metadata_strings', [])
                            if metadata_strings:
                                for meta_item in metadata_strings:
                                    if isinstance(meta_item, dict):
                                        meta_value = meta_item.get('value', '')
                                        if meta_value and len(meta_value) > 30:
                                            if hasattr(self.ioc_manager, 'scan_content_with_decoding'):
                                                meta_result = self.ioc_manager.scan_content_with_decoding(meta_value, "metadata_string")
                                                meta_iocs = meta_result.get('all_detections', [])
                                                
                                                if meta_iocs:
                                                    self.logger.info(f"[IOC FOUND] {len(meta_iocs)} IOCs in metadata string")
                                                    existing_rules = {e.get('rule_name', '') for e in ioc_detections}
                                                    for ioc in meta_iocs:
                                                        if ioc.get('rule_name', '') not in existing_rules:
                                                            ioc['field'] = meta_item.get('field', 'metadata_string')
                                                            ioc['source'] = 'metadata_strings'
                                                            ioc_detections.append(ioc)
                                                            existing_rules.add(ioc.get('rule_name', ''))
                                                            scan_results['is_threat'] = True
                                                            scan_results['threat_source'] = scan_results.get('threat_source', [])
                                                            if "YARA_IOC_Rule" not in scan_results['threat_source']:
                                                                scan_results['threat_source'].append("YARA_IOC_Rule")
                                                    scan_results['ioc_detections'] = ioc_detections
                                                    break
                    
                    elif isinstance(string_data, str) and len(string_data) > 50:
                        # Fallback: string format (legacy)
                        self.logger.info(f"[IOC PHASE 3] Scanning string analysis with decoding ({len(string_data)} chars)")
                        
                        if hasattr(self.ioc_manager, 'scan_content_with_decoding'):
                            string_result = self.ioc_manager.scan_content_with_decoding(string_data, "string_analysis")
                            string_iocs = string_result.get('all_detections', [])
                            
                            if string_result.get('encoding_detections'):
                                self.logger.info(f"[IOC PHASE 3] Found encoded content in strings")
                                for enc_det in string_result.get('encoding_detections', []):
                                    enc_type = enc_det.get('encoding_type', 'unknown')
                                    decoded_preview = enc_det.get('decoded_content_preview', '')[:200]
                                    self.logger.info(f"[IOC PHASE 3] Decoded {enc_type}: {decoded_preview}...")
                        else:
                            string_iocs = self.ioc_manager.scan_content(string_data, identifier="string_analysis")
                        
                        if string_iocs:
                            self.logger.info(f"[IOC FOUND] {len(string_iocs)} IOCs in string analysis")
                            existing_rules = {e.get('rule_name', '') for e in ioc_detections}
                            for ioc in string_iocs:
                                if ioc.get('rule_name', '') not in existing_rules:
                                    ioc['field'] = 'string_analysis'
                                    ioc['source'] = 'extracted_strings'
                                    ioc_detections.append(ioc)
                                    existing_rules.add(ioc.get('rule_name', ''))
                                    scan_results['is_threat'] = True
                                    scan_results['threat_source'] = scan_results.get('threat_source', [])
                                    if "YARA_IOC_Rule" not in scan_results['threat_source']:
                                        scan_results['threat_source'].append("YARA_IOC_Rule")
                            scan_results['ioc_detections'] = ioc_detections
                            self.logger.info(f"[IOC TOTAL] {len(ioc_detections)} total after string analysis scan")
                except Exception as e:
                    self.logger.error(f"IOC Scan failed: {e}")
                    import traceback
                    self.logger.error(traceback.format_exc())
                    scan_results['ioc_detections'] = []
            
            # Generate AI analysis (sequential, after other scans complete)
            if scan_results['pattern_hits'] or scan_results['is_threat'] or self.ai_available:
                ai_analysis = self._generate_ai_analysis(
                    file_path,
                    scan_results['is_threat'],
                    scan_results['pattern_hits'],
                    scan_results['vt_result'], 
                    scan_results['ha_result'],
                    scan_results['otx_result'],
                    scan_results['metadefender_result']
                )
                scan_results['ai_analysis'] = ai_analysis
            
            # Generate remediation guidance for threats
            if scan_results['pattern_hits']:
                guidance = self._generate_remediation_guidance(scan_results['pattern_hits'])
                scan_results['remediation_guidance'] = guidance
            
            # Apply final deduplication to all collected IOCs before report generation
            ioc_detections = scan_results.get('ioc_detections', [])
            if ioc_detections:
                deduplicated_iocs = self._deduplicate_iocs(ioc_detections)
                scan_results['ioc_detections'] = deduplicated_iocs
                self.logger.info(f"[IOC FINAL] {len(ioc_detections)} raw IOCs deduplicated to {len(deduplicated_iocs)} unique IOCs")
            
            # Generate reports if requested
            if generate_reports:
                reports = self._generate_reports(scan_results, report_name, report_format)
                scan_results['generated_reports'] = reports
            
            # Calculate scan duration and update statistics
            scan_duration = time.time() - scan_start_time
            scan_results['scan_duration'] = scan_duration
            
            with self._lock:
                self.scan_stats['successful_scans'] += 1
                # Update average scan time
                total_successful = self.scan_stats['successful_scans']
                current_avg = self.scan_stats['avg_scan_time']
                self.scan_stats['avg_scan_time'] = ((current_avg * (total_successful - 1)) + scan_duration) / total_successful
            
            # Log scan completion
            threat_status = "THREATS DETECTED" if scan_results['is_threat'] else "CLEAN"
            self.logger.info(f"[OK] Scan completed in {scan_duration:.2f}s - Status: {threat_status}")
            
            if scan_results['is_threat']:
                pattern_count = len(scan_results['pattern_hits'])
                vt_detected = scan_results['vt_result'] and scan_results['vt_result'].get('threat_detected')
                ha_detected = scan_results['ha_result'] and scan_results['ha_result'].get('threat_detected')
                md_detected = scan_results['metadefender_result'] and scan_results['metadefender_result'].get('threat_detected')
                self.logger.warning(f"[WARNING] Threat Summary - Patterns: {pattern_count}, VT: {vt_detected}, HA: {ha_detected}, MD: {md_detected}")
            
            return scan_results
            
        except Exception as e:
            error_msg = f"Comprehensive scan failed: {str(e)}"
            self.logger.error(f"[ERROR] {error_msg}")
            self.logger.error(f"[ERROR] Full traceback: {traceback.format_exc()}")
            
            with self._lock:
                self.scan_stats['failed_scans'] += 1
            
            scan_results.update({
                'success': False,
                'error': error_msg,
                'scan_duration': time.time() - scan_start_time
            })
            
            return scan_results
    
    def _generate_reports(self, scan_results: Dict[str, Any], report_name: Optional[str] = None, report_format: str = '3') -> List[str]:
        """Generate PDF and TXT reports for the scan results."""
        try:
            self.logger.info("[REPORT] Generating comprehensive reports...")
            
            # Prepare report name
            if not report_name:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                base_name = os.path.splitext(scan_results['file_name'])[0]
                report_name = f"{base_name}_scan_{timestamp}"
            
            # Ensure Reports directory exists
            reports_dir = "Reports"
            os.makedirs(reports_dir, exist_ok=True)
            
            generated_reports = []
            
            # Generate PDF report
            if report_format in ('2', '3'):
                try:
                    pdf_filename = os.path.join(reports_dir, f"{report_name}.pdf")
                    pdf_success = report_generator.create_single_image_pdf_report(
                        image_path=scan_results['file_path'],
                        scan_results=scan_results['pattern_hits'],
                        ai_analysis=scan_results.get('ai_analysis'),
                        vt_result=scan_results.get('vt_result'),
                        ha_result=scan_results.get('ha_result'),
                        otx_result=scan_results.get('otx_result'),
                        metadefender_result=scan_results.get('metadefender_result'),
                        exiftool_data=scan_results.get('exif_metadata'),
                        string_analysis=scan_results.get('string_analysis'),
                        ioc_result=scan_results.get('ioc_detections'),  # Pass IOC results
                        remediation_guidance=scan_results.get('remediation_guidance'),
                        output_pdf_path=pdf_filename,
                        file_hash_sha256=scan_results.get('file_hash'),
                        file_hash_md5=scan_results.get('md5')
                    )
                    
                    if pdf_success and os.path.exists(pdf_filename):
                        generated_reports.append(pdf_filename)
                        self.logger.info(f"[OK] PDF report generated: {pdf_filename}")
                    else:
                        self.logger.warning("[WARNING] PDF report generation failed")
                        
                except Exception as e:
                    self.logger.error(f"[ERROR] PDF report generation error: {e}")
            
            # Generate TXT report
            if report_format in ('1', '3'):
                try:
                    txt_filename = os.path.join(reports_dir, f"{report_name}.txt")
                    txt_success = report_generator.create_txt_report(
                        image_path=scan_results['file_path'],
                        scan_results=scan_results['pattern_hits'],
                        ai_analysis=scan_results.get('ai_analysis'),
                        vt_result=scan_results.get('vt_result'),
                        ha_result=scan_results.get('ha_result'),
                        otx_result=scan_results.get('otx_result'),
                        metadefender_result=scan_results.get('metadefender_result'),
                        exiftool_data=scan_results.get('exif_metadata'),
                        string_analysis=scan_results.get('string_analysis'),
                        ioc_result=scan_results.get('ioc_detections'),  # Pass IOC results
                        remediation_guidance=scan_results.get('remediation_guidance'),
                        output_txt_path=txt_filename,
                        file_hash_sha256=scan_results.get('file_hash'),
                        file_hash_md5=scan_results.get('md5')
                    )
                    
                    if txt_success and os.path.exists(txt_filename):
                        generated_reports.append(txt_filename)
                        self.logger.info(f"[OK] TXT report generated: {txt_filename}")
                    else:
                        self.logger.warning("[WARNING] TXT report generation failed")
                        
                except Exception as e:
                    self.logger.error(f"[ERROR] TXT report generation error: {e}")
            
            self.logger.info(f"[STATS] Report generation completed: {len(generated_reports)} files")
            return generated_reports
            
        except Exception as e:
            self.logger.error(f"[ERROR] Report generation failed: {e}")
            return []
    
    def get_scan_statistics(self) -> Dict[str, Any]:
        """Get scanner performance statistics."""
        with self._lock:
            return {
                'total_scans': self.scan_stats['total_scans'],
                'successful_scans': self.scan_stats['successful_scans'],
                'failed_scans': self.scan_stats['failed_scans'],
                'success_rate': (self.scan_stats['successful_scans'] / max(1, self.scan_stats['total_scans'])) * 100,
                'average_scan_time': round(self.scan_stats['avg_scan_time'], 2),
                'ai_available': self.ai_available,
                'api_status': {
                    'virustotal': self.api_config['vt_enabled'],
                    'hybrid_analysis': self.api_config['ha_enabled'],
                    'otx': self.api_config['otx_enabled'],
                    'metadefender': self.api_config['metadefender_enabled'],
                    'gemini_ai': self.api_config['gemini_enabled']
                }
            }


def main():
    """Command-line interface for the single image scanner."""
    import argparse
    
    parser = argparse.ArgumentParser(description='Enhanced Single Image Malware Scanner')
    parser.add_argument('image_path', help='Path to the image file to scan')
    parser.add_argument('--no-reports', action='store_true', help='Skip report generation')
    parser.add_argument('--report-name', help='Custom report name')
    parser.add_argument('--verbose', '-v', action='store_true', help='Enable verbose logging')
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Initialize scanner
    scanner = SingleImageScanner()
    
    # Perform scan
    print(f"[SCANNER] Starting comprehensive malware scan: {os.path.basename(args.image_path)}")
    result = scanner.scan_image(
        file_path=args.image_path,
        generate_reports=not args.no_reports,
        report_name=args.report_name
    )
    
    # Display results
    if result['success']:
        status = "THREATS DETECTED" if result['is_threat'] else "CLEAN"
        print(f"[OK] Scan completed - Status: {status}")
        print(f"[STATS] Duration: {result['scan_duration']:.2f} seconds")
        
        if result['is_threat']:
            print(f"[WARNING] Pattern-based threats: {len(result['pattern_hits'])}")
            if result['vt_result'] and result['vt_result'].get('threat_detected'):
                print(f"[WARNING] VirusTotal: DETECTED")
            if result['ha_result'] and result['ha_result'].get('threat_detected'):  
                print(f"[WARNING] Hybrid Analysis: DETECTED")
            if result['otx_result'] and result['otx_result'].get('threat_detected'):  
                print(f"[WARNING] AlienVault OTX: DETECTED")
        
        if result['generated_reports']:
            print(f"[REPORT] Reports generated:")
            for report in result['generated_reports']:
                print(f"   * {report}")
        
        # Display statistics
        stats = scanner.get_scan_statistics()
        print(f"\n[STATS] Scanner Statistics:")
        print(f"   * Success Rate: {stats['success_rate']:.1f}%")
        print(f"   * Average Scan Time: {stats['average_scan_time']}s")
        
    else:
        print(f"[ERROR] Scan failed: {result.get('error', 'Unknown error')}")
        sys.exit(1)


if __name__ == "__main__":
    main()