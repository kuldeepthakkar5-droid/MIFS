import os
import re
import json
import subprocess
import string
import hashlib
from typing import Dict, List, Tuple, Optional, Any
from collections import defaultdict
import tempfile
from PIL import Image
from PIL.ExifTags import TAGS

# Try to import pyexiv2 for advanced metadata extraction
try:
    import pyexiv2
    PYEXIV2_AVAILABLE = True
except ImportError:
    PYEXIV2_AVAILABLE = False

class StringExtractor:
    """
    Advanced string extraction and analysis module for malware detection.
    Handles system strings, metadata extraction, and scanner detection.
    """
    
    def __init__(self, min_string_length: int = 4, max_string_length: int = 1000):
        """
        Initialize the StringExtractor.
        
        Args:
            min_string_length: Minimum length for extracted strings
            max_string_length: Maximum length for extracted strings
        """
        self.min_string_length = min_string_length
        self.max_string_length = max_string_length
        self.extracted_strings = []
        self.metadata_strings = []
        self.system_strings = []
        self.suspicious_strings = []
        
        # Scanner detection patterns
        self.scanner_patterns = {
            'antivirus': [
                r'(?i)(avast|avg|avira|bitdefender|kaspersky|mcafee|norton|sophos|trend\s*micro)',
                r'(?i)(windows\s*defender|microsoft\s*defender|defender)',
                r'(?i)(malwarebytes|spybot|adaware|comodo)',
                r'(?i)(eset|f-secure|panda|webroot|zonealarm)'
            ],
            'sandbox': [
                r'(?i)(vmware|virtualbox|vbox|qemu|xen)',
                r'(?i)(sandboxie|cuckoo|anubis|joebox)',
                r'(?i)(wireshark|procmon|regmon|filemon)',
                r'(?i)(ollydbg|x64dbg|ida\s*pro|ghidra)'
            ],
            'analysis_tools': [
                r'(?i)(strings|hexdump|objdump|readelf)',
                r'(?i)(binwalk|foremost|volatility|autopsy)',
                r'(?i)(yara|clamav|virustotal|hybrid\s*analysis)'
            ]
        }
        
        # Suspicious string patterns
        self.suspicious_patterns = {
            'network': [
                r'(?i)(http[s]?://[^\s]+)',
                r'(?i)(ftp://[^\s]+)',
                r'(?i)(\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b)',
                # Require a realistic TLD (≥3 chars, or known 2-char TLDs)
                # Word boundaries ensure we don't match substrings of longer tokens
                r'(?i)\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.(?:com|net|org|edu|gov|mil|int|io|ai|co|uk|de|fr|jp|cn|ru|br|au|in|php|sh|exe|bat|ps1))\b'
            ],
            'crypto': [
                r'(?i)(bitcoin|btc|ethereum|eth|monero|xmr)',
                # Bitcoin addresses: strictly 26-35 Base58 chars with proper word boundaries
                # Exclude strings that are purely hexadecimal (common false-positive from encoded payloads)
                r'\b([13][a-km-zA-HJ-NP-Z1-9]{25,34})\b',
                r'(?i)(0x[a-fA-F0-9]{40})',  # Ethereum addresses
                r'(?i)(mining|miner|hashrate|pool)'
            ],
            'persistence': [
                r'(?i)(autorun|startup|registry|scheduled\s*task)',
                r'(?i)(service|daemon|cron|systemd)',
                r'(?i)(\\\\software\\\\microsoft\\\\windows\\\\currentversion)',
                r'(?i)(hkey_local_machine|hkey_current_user)'
            ],
            'evasion': [
                r'(?i)(base64|rot13|xor|encrypt|decrypt)',
                r'(?i)(obfuscat|pack|compress|encode)',
                r'(?i)(steganography|stego|hidden|embed)'
            ]
        }

        # Helper: pure hex strings should be excluded from crypto/network matching
        self._hex_only_re = re.compile(r'^[0-9a-fA-F]+$')
    
    def extract_printable_strings(self, file_path: str) -> List[str]:
        """
        Extract printable strings from a file using multiple methods.
        
        Args:
            file_path: Path to the file to analyze
            
        Returns:
            List of extracted strings
        """
        strings_found = set()
        
        try:
            # Method 1: Read file and extract ASCII strings
            with open(file_path, 'rb') as f:
                content = f.read()
                
            # Extract ASCII strings
            ascii_strings = re.findall(rb'[\x20-\x7E]{%d,%d}' % (self.min_string_length, self.max_string_length), content)
            for s in ascii_strings:
                try:
                    decoded = s.decode('ascii')
                    if self._is_meaningful_string(decoded):
                        strings_found.add(decoded)
                except UnicodeDecodeError:
                    continue
            
            # Extract Unicode strings
            unicode_strings = re.findall(rb'(?:[\x20-\x7E]\x00){%d,%d}' % (self.min_string_length//2, self.max_string_length//2), content)
            for s in unicode_strings:
                try:
                    decoded = s.decode('utf-16le').rstrip('\x00')
                    if self._is_meaningful_string(decoded) and len(decoded) >= self.min_string_length:
                        strings_found.add(decoded)
                except UnicodeDecodeError:
                    continue
                    
        except Exception as e:
            print(f"Error extracting strings from {file_path}: {e}")
            
        return list(strings_found)
    
    def _is_meaningful_string(self, s: str) -> bool:
        """
        Check if a string is meaningful (not just random characters).
        
        Args:
            s: String to check
            
        Returns:
            True if string appears meaningful
        """
        if len(s) < self.min_string_length:
            return False
            
        # Check for minimum ratio of printable characters
        printable_ratio = sum(1 for c in s if c in string.printable) / len(s)
        if printable_ratio < 0.8:
            return False
            
        # Check for reasonable character distribution
        if len(set(s)) < 2:  # All same character
            return False
            
        # Check for common patterns that indicate meaningful strings
        meaningful_patterns = [
            r'[a-zA-Z]{3,}',  # Contains words
            r'\d{2,}',        # Contains numbers
            r'[./\\]',        # Contains path separators
            r'[=:]',          # Contains assignment or key-value patterns
        ]
        
        return any(re.search(pattern, s) for pattern in meaningful_patterns)
    
    def extract_exiftool_strings(self, file_path: str) -> Dict[str, Any]:
        """
        Extract metadata strings using exiftool if available.
        
        Args:
            file_path: Path to the file to analyze
            
        Returns:
            Dictionary containing exiftool metadata
        """
        exiftool_data = {}
        
        try:
            # Try to run exiftool
            result = subprocess.run(
                ['exiftool', '-j', '-G', file_path],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0 and result.stdout:
                try:
                    data = json.loads(result.stdout)
                    if data and isinstance(data, list) and len(data) > 0:
                        exiftool_data = data[0]
                        
                        # Extract strings from metadata values
                        for key, value in exiftool_data.items():
                            if isinstance(value, str) and len(value) >= self.min_string_length:
                                self.metadata_strings.append({
                                    'source': 'exiftool',
                                    'field': key,
                                    'value': value,
                                    'length': len(value)
                                })
                                
                except json.JSONDecodeError:
                    print(f"Failed to parse exiftool JSON output for {file_path}")
                    
        except (subprocess.TimeoutExpired, FileNotFoundError):
            print("exiftool not available or timed out")
            
        return exiftool_data
    
    def extract_image_metadata_strings(self, file_path: str) -> Dict[str, Any]:
        """
        Extract metadata strings from image files using PIL and pyexiv2.
        
        Args:
            file_path: Path to the image file
            
        Returns:
            Dictionary containing image metadata
        """
        metadata = {}
        
        try:
            # Method 1: PIL EXIF extraction
            with Image.open(file_path) as img:
                exif_data = img._getexif()
                if exif_data:
                    for tag_id, value in exif_data.items():
                        tag = TAGS.get(tag_id, tag_id)
                        if isinstance(value, str) and len(value) >= self.min_string_length:
                            metadata[f'PIL_{tag}'] = value
                            self.metadata_strings.append({
                                'source': 'PIL_EXIF',
                                'field': tag,
                                'value': value,
                                'length': len(value)
                            })
                            
            # Method 2: pyexiv2 extraction (if available)
            if PYEXIV2_AVAILABLE:
                try:
                    with pyexiv2.Image(file_path) as img:
                        exif_dict = img.read_exif()
                        iptc_dict = img.read_iptc()
                        xmp_dict = img.read_xmp()
                        
                        for source, data_dict in [('EXIF', exif_dict), ('IPTC', iptc_dict), ('XMP', xmp_dict)]:
                            for key, value in data_dict.items():
                                if isinstance(value, str) and len(value) >= self.min_string_length:
                                    metadata[f'{source}_{key}'] = value
                                    self.metadata_strings.append({
                                        'source': f'pyexiv2_{source}',
                                        'field': key,
                                        'value': value,
                                        'length': len(value)
                                    })
                                    
                except Exception as e:
                    print(f"pyexiv2 extraction failed: {e}")
                    
        except Exception as e:
            print(f"Error extracting image metadata from {file_path}: {e}")
            
        return metadata
    
    def detect_scanner_evasion(self, strings_list: List[str]) -> Dict[str, List[str]]:
        """
        Detect potential scanner evasion techniques in extracted strings.
        Deduplicates matches within each category.

        Args:
            strings_list: List of strings to analyze

        Returns:
            Dictionary of detected scanner evasion indicators (no duplicates)
        """
        # Use sets to track already-seen values per category
        seen: Dict[str, set] = defaultdict(set)
        detections: Dict[str, List[str]] = defaultdict(list)

        for string_val in strings_list:
            # Pre-compute whether this string is purely hexadecimal.
            # Pure hex strings are very common false-positives for both
            # the bitcoin-address regex and the domain-name pattern when
            # the file contains XOR/hex-encoded payloads.
            is_pure_hex = bool(self._hex_only_re.match(string_val)) and len(string_val) > 8

            # Check against scanner detection patterns
            for category, patterns in self.scanner_patterns.items():
                key = f'scanner_{category}'
                for pattern in patterns:
                    if re.search(pattern, string_val):
                        if string_val not in seen[key]:
                            seen[key].add(string_val)
                            detections[key].append(string_val)

            # Check against suspicious patterns
            for category, patterns in self.suspicious_patterns.items():
                key = f'suspicious_{category}'
                # Skip hex-only strings for crypto and network categories to
                # avoid false positives from encoded payload substrings.
                if is_pure_hex and category in ('crypto', 'network'):
                    continue
                for pattern in patterns:
                    matches = re.findall(pattern, string_val)
                    for match in matches:
                        match_val = match if isinstance(match, str) else str(match)
                        if match_val not in seen[key]:
                            seen[key].add(match_val)
                            detections[key].append(match_val)

        return dict(detections)
    
    def analyze_string_entropy(self, string_val: str) -> float:
        """
        Calculate the entropy of a string to detect obfuscation.

        Args:
            string_val: String to analyze
            
        Returns:
            Entropy value (higher values indicate more randomness/obfuscation)
        """
        if not string_val:
            return 0.0
            
        # Count character frequencies
        char_counts = defaultdict(int)
        for char in string_val:
            char_counts[char] += 1
            
        # Calculate entropy using Shannon entropy formula
        import math
        length = len(string_val)
        entropy = 0.0
        
        for count in char_counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)
                
        return entropy
    
    def process_file(self, file_path: str) -> Dict[str, Any]:
        """
        Process a file and extract all types of strings and metadata.
        
        Args:
            file_path: Path to the file to process
            
        Returns:
            Dictionary containing all extracted string data
        """
        results = {
            'file_path': file_path,
            'file_size': 0,
            'file_hash': '',
            'printable_strings': [],
            'metadata_strings': [],
            'system_strings': [],
            'suspicious_detections': {},
            'high_entropy_strings': [],
            'exiftool_data': {},
            'image_metadata': {},
            'string_statistics': {}
        }
        
        try:
            # Get file info
            if os.path.exists(file_path):
                results['file_size'] = os.path.getsize(file_path)
                
                # Calculate file hash
                with open(file_path, 'rb') as f:
                    results['file_hash'] = hashlib.sha256(f.read()).hexdigest()
            
            # Reset internal lists
            self.extracted_strings = []
            self.metadata_strings = []
            self.system_strings = []
            self.suspicious_strings = []
            
            # Extract printable strings
            printable_strings = self.extract_printable_strings(file_path)
            results['printable_strings'] = printable_strings
            self.extracted_strings.extend(printable_strings)
            
            # Extract exiftool metadata
            results['exiftool_data'] = self.extract_exiftool_strings(file_path)
            
            # Extract image metadata if it's an image file
            if self._is_image_file(file_path):
                results['image_metadata'] = self.extract_image_metadata_strings(file_path)
            
            # Combine all strings for analysis
            all_strings = printable_strings + [item['value'] for item in self.metadata_strings]
            
            # Detect scanner evasion and suspicious patterns
            results['suspicious_detections'] = self.detect_scanner_evasion(all_strings)
            
            # Find high entropy strings (potential obfuscation)
            high_entropy_strings = []
            for s in all_strings:
                entropy = self.analyze_string_entropy(s)
                if entropy > 4.0:  # Threshold for high entropy
                    high_entropy_strings.append({
                        'string': s,  # Show complete string without truncation
                        'entropy': entropy,
                        'length': len(s)
                    })
            
            results['high_entropy_strings'] = sorted(high_entropy_strings, key=lambda x: x['entropy'], reverse=True)[:10]
            results['metadata_strings'] = self.metadata_strings
            
            # Calculate statistics
            results['string_statistics'] = {
                'total_strings': len(all_strings),
                'printable_strings_count': len(printable_strings),
                'metadata_strings_count': len(self.metadata_strings),
                'suspicious_detections_count': sum(len(v) for v in results['suspicious_detections'].values()),
                'high_entropy_strings_count': len(high_entropy_strings),
                'average_string_length': sum(len(s) for s in all_strings) / len(all_strings) if all_strings else 0
            }
            
        except Exception as e:
            print(f"Error processing file {file_path}: {e}")
            results['error'] = str(e)
            
        return results
    
    def _is_image_file(self, file_path: str) -> bool:
        """
        Check if a file is an image based on its extension.
        
        Args:
            file_path: Path to check
            
        Returns:
            True if file appears to be an image
        """
        image_extensions = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.tif', '.webp'}
        return os.path.splitext(file_path.lower())[1] in image_extensions
    
    def format_strings_for_report(self, string_data: Dict[str, Any]) -> str:
        """
        Format extracted string data for inclusion in reports.
        
        Args:
            string_data: Dictionary containing string extraction results
            
        Returns:
            Formatted string data for report
        """
        report_sections = []
        
        # Header
        report_sections.append("=" * 80)
        report_sections.append("STRING ANALYSIS RESULTS")
        report_sections.append("=" * 80)
        report_sections.append("")
        
        # File information
        report_sections.append(f"File: {string_data.get('file_path', 'Unknown')}")
        report_sections.append(f"Size: {string_data.get('file_size', 0)} bytes")
        report_sections.append(f"SHA256: {string_data.get('file_hash', 'Unknown')}")
        report_sections.append("")
        
        # Statistics
        stats = string_data.get('string_statistics', {})
        report_sections.append("STRING STATISTICS:")
        report_sections.append("-" * 40)
        for key, value in stats.items():
            formatted_key = key.replace('_', ' ').title()
            if isinstance(value, float):
                report_sections.append(f"{formatted_key}: {value:.2f}")
            else:
                report_sections.append(f"{formatted_key}: {value}")
        report_sections.append("")
        
        # Suspicious detections
        detections = string_data.get('suspicious_detections', {})
        if detections:
            report_sections.append("SUSPICIOUS DETECTIONS:")
            report_sections.append("-" * 40)
            for category, items in detections.items():
                if items:
                    report_sections.append(f"\n{category.replace('_', ' ').title()}:")
                    # Show all items for comprehensive analysis - no truncation
                    for item in items:
                        report_sections.append(f"  - {item}")
            report_sections.append("")
        
        # High entropy strings
        high_entropy = string_data.get('high_entropy_strings', [])
        if high_entropy:
            report_sections.append("HIGH ENTROPY STRINGS (Potential Obfuscation):")
            report_sections.append("-" * 40)
            # Show all high entropy strings for comprehensive analysis
            for item in high_entropy:
                report_sections.append(f"Entropy: {item['entropy']:.2f}, Length: {item['length']}")
                report_sections.append(f"String: {item['string']}")
                report_sections.append("")
        
        # Metadata strings
        metadata_strings = string_data.get('metadata_strings', [])
        if metadata_strings:
            report_sections.append("METADATA STRINGS:")
            report_sections.append("-" * 40)
            # Show all metadata strings for comprehensive forensic analysis
            for item in metadata_strings:
                report_sections.append(f"Source: {item['source']}")
                report_sections.append(f"Field: {item['field']}")
                report_sections.append(f"Value: {item['value']}")
                report_sections.append(f"Length: {item['length']}")
                report_sections.append("")
        
        # Sample printable strings
        printable_strings = string_data.get('printable_strings', [])
        
        if printable_strings:
            report_sections.append("SAMPLE PRINTABLE STRINGS:")
            report_sections.append("-" * 40)
            # Show interesting strings first (longer, containing keywords)
            # Exclude very long pure-hex strings (they are encoded payloads,
            # not readable indicators — they are already covered by EXIF metadata
            # and high-entropy sections).
            hex_only_pat = re.compile(r'^[0-9a-fA-F]+$')
            skipped_hex_count = 0
            interesting_strings = sorted(
                [s for s in printable_strings if len(s) > 10],
                key=len, reverse=True
            )
            for s in interesting_strings:
                if hex_only_pat.match(s) and len(s) > 100:
                    skipped_hex_count += 1
                    report_sections.append(f"[hex-encoded payload, length={len(s)}]")
                else:
                    report_sections.append(s)
            if skipped_hex_count:
                report_sections.append(
                    f"\nNote: {skipped_hex_count} large hex-encoded string(s) abbreviated above. "
                    "Full values available in METADATA STRINGS section (File:Comment field)."
                )
            report_sections.append("")
        
        return "\n".join(report_sections)


# Convenience functions for easy integration
def extract_strings_from_file(file_path: str, min_length: int = 4) -> Dict[str, Any]:
    """
    Convenience function to extract strings from a single file.
    
    Args:
        file_path: Path to the file to analyze
        min_length: Minimum string length to extract
        
    Returns:
        Dictionary containing extraction results
    """
    extractor = StringExtractor(min_string_length=min_length)
    return extractor.process_file(file_path)


def generate_string_report(file_path: str, output_path: Optional[str] = None) -> str:
    """
    Generate a formatted string analysis report for a file.
    
    Args:
        file_path: Path to the file to analyze
        output_path: Optional path to save the report
        
    Returns:
        Formatted report string
    """
    extractor = StringExtractor()
    results = extractor.process_file(file_path)
    report = extractor.format_strings_for_report(results)
    
    if output_path:
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(report)
            print(f"String analysis report saved to: {output_path}")
        except Exception as e:
            print(f"Error saving report: {e}")
    
    return report


if __name__ == "__main__":
    # Example usage
    import sys
    
    if len(sys.argv) > 1:
        file_path = sys.argv[1]
        if os.path.exists(file_path):
            print(f"Analyzing strings in: {file_path}")
            report = generate_string_report(file_path)
            print(report)
        else:
            print(f"File not found: {file_path}")
    else:
        print("Usage: python Strings.py <file_path>")
        print("Example: python Strings.py sample.jpg")