#!/usr/bin/env python3
"""
Unit Tests for IOC Deduplication Mechanism
==========================================

This module tests the IOC deduplication functionality in single_image_scanner.py
to ensure that duplicate IOCs are properly identified and merged while
preserving all unique IOCs without omission.
"""

import unittest
import sys
import os
import tempfile
import hashlib
from unittest.mock import Mock, patch, MagicMock

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from single_image_scanner import SingleImageScanner
    SINGLE_IMAGE_SCANNER_AVAILABLE = True
except ImportError as e:
    print(f"Warning: Could not import SingleImageScanner: {e}")
    SINGLE_IMAGE_SCANNER_AVAILABLE = False


class TestIOCDeduplication(unittest.TestCase):
    """Test cases for IOC deduplication functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        if not SINGLE_IMAGE_SCANNER_AVAILABLE:
            self.skipTest("SingleImageScanner not available")
        
        # Create a scanner instance with mocked dependencies
        with patch('single_image_scanner.IOC_MANAGER_AVAILABLE', True):
            with patch('single_image_scanner.IOCManager'):
                self.scanner = SingleImageScanner()
    
    def test_create_ioc_signature_identical_iocs(self):
        """Test that identical IOCs produce the same signature."""
        ioc1 = {
            'rule_name': 'Python_Reverse_Shell',
            'severity': 'Critical',
            'matched_strings': ['import socket', 'pty.spawn', '.connect((']
        }
        
        ioc2 = {
            'rule_name': 'Python_Reverse_Shell',
            'severity': 'Critical',
            'matched_strings': ['import socket', 'pty.spawn', '.connect((']
        }
        
        sig1 = self.scanner._create_ioc_signature(ioc1)
        sig2 = self.scanner._create_ioc_signature(ioc2)
        
        self.assertEqual(sig1, sig2, "Identical IOCs should have same signature")
    
    def test_create_ioc_signature_different_iocs(self):
        """Test that different IOCs produce different signatures."""
        ioc1 = {
            'rule_name': 'Python_Reverse_Shell',
            'severity': 'Critical',
            'matched_strings': ['import socket', 'pty.spawn', '.connect((']
        }
        
        ioc2 = {
            'rule_name': 'PowerShell_Reverse_Shell',
            'severity': 'High',
            'matched_strings': ['New-Object System.Net.Sockets.TCPClient']
        }
        
        sig1 = self.scanner._create_ioc_signature(ioc1)
        sig2 = self.scanner._create_ioc_signature(ioc2)
        
        self.assertNotEqual(sig1, sig2, "Different IOCs should have different signatures")
    
    def test_create_ioc_signature_case_insensitive(self):
        """Test that signatures are case-insensitive."""
        ioc1 = {
            'rule_name': 'Python_Reverse_Shell',
            'severity': 'CRITICAL',
            'matched_strings': ['import socket']
        }
        
        ioc2 = {
            'rule_name': 'python_reverse_shell',
            'severity': 'critical',
            'matched_strings': ['IMPORT SOCKET']
        }
        
        sig1 = self.scanner._create_ioc_signature(ioc1)
        sig2 = self.scanner._create_ioc_signature(ioc2)
        
        self.assertEqual(sig1, sig2, "Signatures should be case-insensitive")
    
    def test_deduplicate_iocs_empty_list(self):
        """Test deduplication with empty list."""
        result = self.scanner._deduplicate_iocs([])
        self.assertEqual(result, [], "Empty list should return empty list")
    
    def test_deduplicate_iocs_single_item(self):
        """Test deduplication with single IOC."""
        iocs = [{
            'rule_name': 'Python_Reverse_Shell',
            'severity': 'Critical',
            'matched_strings': ['import socket']
        }]
        
        result = self.scanner._deduplicate_iocs(iocs)
        self.assertEqual(len(result), 1, "Single IOC should remain single")
        self.assertEqual(result[0]['rule_name'], 'Python_Reverse_Shell')
    
    def test_deduplicate_iocs_no_duplicates(self):
        """Test deduplication with no duplicate IOCs."""
        iocs = [
            {
                'rule_name': 'Python_Reverse_Shell',
                'severity': 'Critical',
                'matched_strings': ['import socket']
            },
            {
                'rule_name': 'PowerShell_Reverse_Shell',
                'severity': 'High',
                'matched_strings': ['New-Object System.Net.Sockets.TCPClient']
            },
            {
                'rule_name': 'Bash_Reverse_Shell',
                'severity': 'Medium',
                'matched_strings': ['/bin/bash -i']
            }
        ]
        
        result = self.scanner._deduplicate_iocs(iocs)
        self.assertEqual(len(result), 3, "No duplicates should be removed")
        
        rule_names = [ioc['rule_name'] for ioc in result]
        self.assertIn('Python_Reverse_Shell', rule_names)
        self.assertIn('PowerShell_Reverse_Shell', rule_names)
        self.assertIn('Bash_Reverse_Shell', rule_names)
    
    def test_deduplicate_iocs_with_duplicates(self):
        """Test deduplication with duplicate IOCs."""
        iocs = [
            {
                'rule_name': 'Python_Reverse_Shell',
                'severity': 'Critical',
                'matched_strings': ['import socket', 'pty.spawn'],
                'field': 'comment'
            },
            {
                'rule_name': 'Python_Reverse_Shell',
                'severity': 'Critical',
                'matched_strings': ['import socket', 'pty.spawn'],
                'field': 'exif_data'
            },
            {
                'rule_name': 'Python_Reverse_Shell',
                'severity': 'Critical',
                'matched_strings': ['import socket', 'pty.spawn'],
                'source': 'pattern_hit'
            }
        ]
        
        result = self.scanner._deduplicate_iocs(iocs)
        self.assertEqual(len(result), 1, "Duplicates should be reduced to single IOC")
        
        # Should preserve additional context from duplicates
        dedup_ioc = result[0]
        self.assertEqual(dedup_ioc['rule_name'], 'Python_Reverse_Shell')
        self.assertEqual(dedup_ioc['severity'], 'Critical')
        # Should merge sources
        self.assertIn('pattern_hit', dedup_ioc.get('source', ''))
    
    def test_deduplicate_iocs_preserves_unique_context(self):
        """Test that unique context from duplicates is preserved."""
        iocs = [
            {
                'rule_name': 'Python_Reverse_Shell',
                'severity': 'Critical',
                'matched_strings': ['import socket'],
                'field': 'comment',
                'encoding_context': {'encoding_type': 'xor'}
            },
            {
                'rule_name': 'Python_Reverse_Shell',
                'severity': 'Critical',
                'matched_strings': ['import socket'],
                'source': 'string_analysis',
                'entropy': 4.5
            }
        ]
        
        result = self.scanner._deduplicate_iocs(iocs)
        self.assertEqual(len(result), 1, "Should deduplicate to single IOC")
        
        dedup_ioc = result[0]
        # Should preserve field from first IOC
        self.assertEqual(dedup_ioc['field'], 'comment')
        # Should preserve encoding context
        self.assertIn('encoding_context', dedup_ioc)
        self.assertEqual(dedup_ioc['encoding_context']['encoding_type'], 'xor')
        # Should preserve source from second IOC
        self.assertIn('string_analysis', dedup_ioc.get('source', ''))
        # Should preserve entropy from second IOC
        self.assertEqual(dedup_ioc['entropy'], 4.5)
    
    def test_deduplicate_iocs_similar_but_different(self):
        """Test that similar but different IOCs are not deduplicated."""
        iocs = [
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
            }
        ]
        
        result = self.scanner._deduplicate_iocs(iocs)
        # Should have 3 different IOCs due to different signatures
        self.assertEqual(len(result), 3, "Similar but different IOCs should not be deduplicated")
    
    def test_deduplicate_iocs_merges_sources(self):
        """Test that sources are properly merged from duplicates."""
        iocs = [
            {
                'rule_name': 'Test_Rule',
                'severity': 'Medium',
                'matched_strings': ['test_pattern'],
                'source': 'pattern_hit'
            },
            {
                'rule_name': 'Test_Rule',
                'severity': 'Medium',
                'matched_strings': ['test_pattern'],
                'source': 'string_analysis'
            },
            {
                'rule_name': 'Test_Rule',
                'severity': 'Medium',
                'matched_strings': ['test_pattern'],
                'source': 'metadata_strings'
            }
        ]
        
        result = self.scanner._deduplicate_iocs(iocs)
        self.assertEqual(len(result), 1, "Should deduplicate to single IOC")
        
        dedup_ioc = result[0]
        # Should merge all sources
        sources = dedup_ioc.get('source', '')
        self.assertIn('pattern_hit', sources)
        self.assertIn('string_analysis', sources)
        self.assertIn('metadata_strings', sources)
    
    def test_signature_consistency(self):
        """Test that signature generation is consistent."""
        ioc = {
            'rule_name': 'Test_Rule',
            'severity': 'High',
            'matched_strings': ['unique_pattern_12345']
        }
        
        # Generate signature multiple times
        sig1 = self.scanner._create_ioc_signature(ioc)
        sig2 = self.scanner._create_ioc_signature(ioc)
        sig3 = self.scanner._create_ioc_signature(ioc)
        
        self.assertEqual(sig1, sig2, "Signature should be consistent")
        self.assertEqual(sig2, sig3, "Signature should be consistent")
        self.assertEqual(sig1, sig3, "Signature should be consistent")
        # Should be MD5 hash (32 characters)
        self.assertEqual(len(sig1), 32, "Signature should be MD5 hash length")
    
    def test_signature_handles_missing_fields(self):
        """Test signature generation with missing fields."""
        ioc_minimal = {
            'rule_name': 'Test_Rule'
            # Missing severity and matched_strings
        }
        
        ioc_full = {
            'rule_name': 'Test_Rule',
            'severity': 'High',
            'matched_strings': ['test_pattern']
        }
        
        sig_minimal = self.scanner._create_ioc_signature(ioc_minimal)
        sig_full = self.scanner._create_ioc_signature(ioc_full)
        
        # Should be different due to missing fields
        self.assertNotEqual(sig_minimal, sig_full, "Missing fields should affect signature")
        # Both should be valid MD5 hashes
        self.assertEqual(len(sig_minimal), 32, "Minimal signature should be MD5 hash")
        self.assertEqual(len(sig_full), 32, "Full signature should be MD5 hash")


class TestIOCDeduplicationIntegration(unittest.TestCase):
    """Integration tests for IOC deduplication in scanning workflow."""
    
    def setUp(self):
        """Set up test fixtures."""
        if not SINGLE_IMAGE_SCANNER_AVAILABLE:
            self.skipTest("SingleImageScanner not available")
    
    @patch('single_image_scanner.IOC_MANAGER_AVAILABLE', True)
    @patch('single_image_scanner.IOCManager')
    def test_end_to_end_deduplication(self, mock_ioc_manager):
        """Test deduplication in end-to-end scanning scenario."""
        # Mock IOC manager to return predictable duplicates
        mock_ioc_instance = Mock()
        mock_ioc_manager.return_value = mock_ioc_instance
        
        # Simulate IOC detection with duplicates
        mock_ioc_instance.scan_image_for_iocs.return_value = [
            {
                'rule_name': 'Python_Reverse_Shell',
                'severity': 'Critical',
                'matched_strings': ['import socket', 'pty.spawn'],
                'field': 'comment'
            }
        ]
        
        mock_ioc_instance.scan_content_with_decoding.return_value = {
            'all_detections': [
                {
                    'rule_name': 'Python_Reverse_Shell',  # Duplicate
                    'severity': 'Critical',
                    'matched_strings': ['import socket', 'pty.spawn'],
                    'source': 'string_analysis'
                },
                {
                    'rule_name': 'PowerShell_Reverse_Shell',  # Unique
                    'severity': 'High',
                    'matched_strings': ['New-Object System.Net.Sockets.TCPClient'],
                    'source': 'pattern_hit'
                }
            ]
        }
        
        # Create scanner and test deduplication
        with patch('single_image_scanner.Scanner'):
            with patch('single_image_scanner.StringExtractor'):
                scanner = SingleImageScanner()
                
                # Simulate IOC collection from multiple phases
                ioc_detections = []
                
                # Phase 1: Raw file scan
                raw_iocs = mock_ioc_instance.scan_image_for_iocs.return_value
                ioc_detections.extend(raw_iocs)
                
                # Phase 2: Pattern hit scan
                decode_result = mock_ioc_instance.scan_content_with_decoding.return_value
                ioc_detections.extend(decode_result['all_detections'])
                
                # Apply deduplication
                deduplicated = scanner._deduplicate_iocs(ioc_detections)
                
                # Should have 2 unique IOCs (1 Python, 1 PowerShell)
                self.assertEqual(len(deduplicated), 2, "Should deduplicate to 2 unique IOCs")
                
                # Check that Python IOC was deduplicated and context merged
                python_iocs = [ioc for ioc in deduplicated if ioc['rule_name'] == 'Python_Reverse_Shell']
                self.assertEqual(len(python_iocs), 1, "Should have 1 Python IOC after deduplication")
                
                # Check that PowerShell IOC is preserved
                powershell_iocs = [ioc for ioc in deduplicated if ioc['rule_name'] == 'PowerShell_Reverse_Shell']
                self.assertEqual(len(powershell_iocs), 1, "Should have 1 PowerShell IOC")


def run_deduplication_tests():
    """Run all deduplication tests and return results."""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add test cases
    suite.addTests(loader.loadTestsFromTestCase(TestIOCDeduplication))
    suite.addTests(loader.loadTestsFromTestCase(TestIOCDeduplicationIntegration))
    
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
    print("IOC DEDUPLICATION MECHANISM TESTS")
    print("=" * 70)
    
    if not SINGLE_IMAGE_SCANNER_AVAILABLE:
        print("ERROR: SingleImageScanner not available. Cannot run tests.")
        sys.exit(1)
    
    results = run_deduplication_tests()
    
    print("\n" + "=" * 70)
    print("TEST SUMMARY")
    print("=" * 70)
    print(f"Tests Run: {results['tests_run']}")
    print(f"Failures: {results['failures']}")
    print(f"Errors: {results['errors']}")
    print(f"Success Rate: {results['success_rate']:.1f}%")
    print(f"Overall Result: {'PASSED' if results['passed'] else 'FAILED'}")
    
    if results['passed']:
        print("\n✅ All IOC deduplication tests passed!")
        print("The deduplication mechanism is working correctly.")
    else:
        print("\n❌ Some tests failed!")
        print("Please review the test output above for details.")
        sys.exit(1)
