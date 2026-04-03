#!/usr/bin/env python3
"""
Verification Test for IOC Deduplication Fix
==========================================

This test simulates the original duplication issue scenario
and verifies that the fix correctly eliminates duplicates
while preserving all unique IOCs.
"""

import unittest
import sys
import os
import tempfile
from unittest.mock import Mock, patch, MagicMock

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from single_image_scanner import SingleImageScanner
    SINGLE_IMAGE_SCANNER_AVAILABLE = True
except ImportError as e:
    print(f"Warning: Could not import SingleImageScanner: {e}")
    SINGLE_IMAGE_SCANNER_AVAILABLE = False


class TestIOCDeduplicationVerification(unittest.TestCase):
    """Verification tests for the original IOC duplication issue."""
    
    def setUp(self):
        """Set up test fixtures."""
        if not SINGLE_IMAGE_SCANNER_AVAILABLE:
            self.skipTest("SingleImageScanner not available")
        
        # Create a scanner instance with mocked dependencies
        with patch('single_image_scanner.IOC_MANAGER_AVAILABLE', True):
            with patch('single_image_scanner.IOCManager'):
                self.scanner = SingleImageScanner()
    
    def test_original_issue_simulation(self):
        """Simulate the original issue: Python_Reverse_Shell appearing 3 times."""
        
        # Simulate IOCs from different scanning phases that would cause duplication
        simulated_iocs = [
            # Phase 1: Raw file scan
            {
                'rule_name': 'Python_Reverse_Shell',
                'description': 'Detects Python Reverse Shell patterns',
                'severity': 'Critical',
                'author': 'MIFS-IOC-Engine',
                'matched_strings': ['import socket', 'pty.spawn', '.connect(('],
                'tags': ['python', 'reverse_shell'],
                'field': 'comment',
                'source': 'raw_file_scan'
            },
            # Phase 2: Pattern hit scan (duplicate)
            {
                'rule_name': 'Python_Reverse_Shell',
                'description': 'Detects Python Reverse Shell patterns',
                'severity': 'Critical',
                'author': 'MIFS-IOC-Engine',
                'matched_strings': ['import socket', 'pty.spawn', '.connect(('],
                'tags': ['python', 'reverse_shell'],
                'field': 'pattern_hit_original_comment',
                'source': 'pattern_hit',
                'encoding_context': {
                    'encoding_type': 'xor',
                    'original_encoded': 'encoded_payload_here...',
                    'decoded_content': 'import socket,os,pty...'
                }
            },
            # Phase 3: String analysis scan (duplicate)
            {
                'rule_name': 'Python_Reverse_Shell',
                'description': 'Detects Python Reverse Shell patterns',
                'severity': 'Critical',
                'author': 'MIFS-IOC-Engine',
                'matched_strings': ['import socket', 'pty.spawn', '.connect(('],
                'tags': ['python', 'reverse_shell'],
                'field': 'high_entropy_string',
                'source': 'string_analysis',
                'entropy': 4.98
            },
            # Unique IOC that should be preserved
            {
                'rule_name': 'PowerShell_Reverse_Shell',
                'description': 'Detects PowerShell Reverse Shell patterns',
                'severity': 'High',
                'author': 'MIFS-IOC-Engine',
                'matched_strings': ['New-Object System.Net.Sockets.TCPClient'],
                'tags': ['powershell', 'reverse_shell'],
                'field': 'metadata_strings',
                'source': 'metadata_scan'
            }
        ]
        
        # Apply deduplication
        deduplicated = self.scanner._deduplicate_iocs(simulated_iocs)
        
        # Verify results
        self.assertEqual(len(deduplicated), 2, 
                        "Should deduplicate 4 IOCs to 2 unique IOCs (1 Python, 1 PowerShell)")
        
        # Find the deduplicated Python IOC
        python_iocs = [ioc for ioc in deduplicated if ioc['rule_name'] == 'Python_Reverse_Shell']
        self.assertEqual(len(python_iocs), 1, "Should have exactly 1 Python IOC")
        
        python_ioc = python_iocs[0]
        
        # Verify context preservation
        self.assertEqual(python_ioc['field'], 'comment', "Should preserve field from first occurrence")
        self.assertIn('raw_file_scan', python_ioc.get('source', ''), "Should include raw_file_scan source")
        self.assertIn('pattern_hit', python_ioc.get('source', ''), "Should include pattern_hit source")
        self.assertIn('string_analysis', python_ioc.get('source', ''), "Should include string_analysis source")
        self.assertIn('encoding_context', python_ioc, "Should preserve encoding context")
        self.assertEqual(python_ioc['entropy'], 4.98, "Should preserve entropy from string analysis")
        
        # Verify PowerShell IOC is preserved unchanged
        powershell_iocs = [ioc for ioc in deduplicated if ioc['rule_name'] == 'PowerShell_Reverse_Shell']
        self.assertEqual(len(powershell_iocs), 1, "Should preserve unique PowerShell IOC")
        
        powershell_ioc = powershell_iocs[0]
        self.assertEqual(powershell_ioc['field'], 'metadata_strings')
        self.assertEqual(powershell_ioc['source'], 'metadata_scan')
    
    def test_no_false_deduplication(self):
        """Test that truly different IOCs are not falsely deduplicated."""
        
        different_iocs = [
            {
                'rule_name': 'Python_Reverse_Shell',
                'severity': 'Critical',
                'matched_strings': ['import socket', 'pty.spawn']
            },
            {
                'rule_name': 'Python_Reverse_Shell',
                'severity': 'High',  # Different severity
                'matched_strings': ['import socket', 'pty.spawn']
            },
            {
                'rule_name': 'Python_Reverse_Shell',
                'severity': 'Critical',
                'matched_strings': ['import socket']  # Different matched strings
            },
            {
                'rule_name': 'Python_WebShell',
                'severity': 'Critical',  # Different rule name
                'matched_strings': ['import socket', 'pty.spawn']
            }
        ]
        
        deduplicated = self.scanner._deduplicate_iocs(different_iocs)
        
        # Should have 4 different IOCs due to different signatures
        self.assertEqual(len(deduplicated), 4, 
                        "Different IOCs should not be deduplicated")
        
        # Verify all rule names are present
        rule_names = [ioc['rule_name'] for ioc in deduplicated]
        self.assertIn('Python_Reverse_Shell', rule_names)
        self.assertIn('Python_WebShell', rule_names)
    
    def test_comprehensive_scenario(self):
        """Test comprehensive scenario with multiple IOC types and sources."""
        
        comprehensive_iocs = [
            # Multiple duplicates of same IOC from different sources
            {
                'rule_name': 'Malicious_URL',
                'severity': 'Medium',
                'matched_strings': ['http://evil.com/malware'],
                'source': 'exif_comment'
            },
            {
                'rule_name': 'Malicious_URL',
                'severity': 'Medium',
                'matched_strings': ['http://evil.com/malware'],
                'source': 'string_analysis'
            },
            {
                'rule_name': 'Malicious_URL',
                'severity': 'Medium',
                'matched_strings': ['http://evil.com/malware'],
                'source': 'pattern_hit'
            },
            # Another set of duplicates
            {
                'rule_name': 'Base64_Encoded_Payload',
                'severity': 'High',
                'matched_strings': ['PD9waHAgZXZhbCgk='],
                'source': 'high_entropy_string'
            },
            {
                'rule_name': 'Base64_Encoded_Payload',
                'severity': 'High',
                'matched_strings': ['PD9waHAgZXZhbCgk='],
                'source': 'metadata_strings'
            },
            # Unique IOCs
            {
                'rule_name': 'Suspicious_Process',
                'severity': 'Low',
                'matched_strings': ['cmd.exe /c'],
                'source': 'printable_strings'
            },
            {
                'rule_name': 'Network_Indicators',
                'severity': 'Medium',
                'matched_strings': ['192.168.1.100:4444'],
                'source': 'pattern_hit'
            }
        ]
        
        deduplicated = self.scanner._deduplicate_iocs(comprehensive_iocs)
        
        # Should deduplicate to 4 unique IOCs
        self.assertEqual(len(deduplicated), 4, 
                        "Should deduplicate 7 IOCs to 4 unique IOCs")
        
        # Verify deduplication results
        dedup_rule_names = {ioc['rule_name'] for ioc in deduplicated}
        expected_rules = {'Malicious_URL', 'Base64_Encoded_Payload', 'Suspicious_Process', 'Network_Indicators'}
        self.assertEqual(dedup_rule_names, expected_rules, "Should have expected unique rule names")
        
        # Verify source merging for duplicated IOCs
        url_ioc = next(ioc for ioc in deduplicated if ioc['rule_name'] == 'Malicious_URL')
        url_sources = url_ioc.get('source', '')
        self.assertIn('exif_comment', url_sources)
        self.assertIn('string_analysis', url_sources)
        self.assertIn('pattern_hit', url_sources)
        
        base64_ioc = next(ioc for ioc in deduplicated if ioc['rule_name'] == 'Base64_Encoded_Payload')
        base64_sources = base64_ioc.get('source', '')
        self.assertIn('high_entropy_string', base64_sources)
        self.assertIn('metadata_strings', base64_sources)
    
    def test_empty_and_edge_cases(self):
        """Test edge cases and empty inputs."""
        
        # Empty list
        result = self.scanner._deduplicate_iocs([])
        self.assertEqual(result, [], "Empty list should return empty list")
        
        # Single IOC
        single_ioc = [{
            'rule_name': 'Test_Rule',
            'severity': 'Medium',
            'matched_strings': ['test_pattern']
        }]
        result = self.scanner._deduplicate_iocs(single_ioc)
        self.assertEqual(len(result), 1, "Single IOC should remain single")
        
        # IOC with minimal fields
        minimal_ioc = [{
            'rule_name': 'Minimal_Rule'
            # Missing other fields
        }]
        result = self.scanner._deduplicate_iocs(minimal_ioc)
        self.assertEqual(len(result), 1, "Minimal IOC should be handled correctly")


def run_verification_tests():
    """Run verification tests and return results."""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add verification test cases
    suite.addTests(loader.loadTestsFromTestCase(TestIOCDeduplicationVerification))
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    return {
        'tests_run': result.testsRun,
        'failures': len(result.failures),
        'errors': len(result.errors),
        'success_rate': ((result.testsRun - len(result.failures) - len(result.errors)) / max(1, result.testsRun)) * 100,
        'passed': result.wasSuccessful()
    }


if __name__ == '__main__':
    print("=" * 70)
    print("IOC DEDUPLICATION VERIFICATION TESTS")
    print("=" * 70)
    print("Testing the fix for the original duplication issue...")
    print()
    
    if not SINGLE_IMAGE_SCANNER_AVAILABLE:
        print("ERROR: SingleImageScanner not available. Cannot run verification tests.")
        sys.exit(1)
    
    results = run_verification_tests()
    
    print("\n" + "=" * 70)
    print("VERIFICATION SUMMARY")
    print("=" * 70)
    print(f"Tests Run: {results['tests_run']}")
    print(f"Failures: {results['failures']}")
    print(f"Errors: {results['errors']}")
    print(f"Success Rate: {results['success_rate']:.1f}%")
    print(f"Overall Result: {'PASSED' if results['passed'] else 'FAILED'}")
    
    if results['passed']:
        print("\n✅ All verification tests passed!")
        print("The IOC deduplication fix successfully resolves the duplication issue.")
        print("\nKey improvements:")
        print("- Eliminates duplicate IOCs across all scanning phases")
        print("- Preserves unique IOCs without omission")
        print("- Merges context from duplicate detections")
        print("- Maintains signature consistency and reliability")
    else:
        print("\n❌ Some verification tests failed!")
        print("The fix may need further refinement.")
        sys.exit(1)
