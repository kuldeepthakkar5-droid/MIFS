"""
test_report_format_filter.py
============================
Unit and integration tests for the report-format filter (TXT / PDF / Both).

Run:
    python -m pytest test_report_format_filter.py -v
"""
import os
import sys
import json
import types
import tempfile
import unittest
from unittest.mock import patch, MagicMock, call


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _make_dummy_scan_result(report_format='3'):
    """Return a minimal scan result dict that mimics scan_website_images return."""
    return {
        'success': True,
        'scan_data': {
            'total_images': 1,
            'processed_images': 1,
            'threats_detected': 0,
            'clean_images': 1,
            'results': [],
            'target_url': 'http://example.com',
        },
        'output_files': [],
        'error': None,
    }


# ─────────────────────────────────────────────────────────────────────────────
# 1. Unit tests: scan_website_images report_format gating
#    We patch report_generator *on the already-loaded module* to avoid triggering
#    deep transitive imports (PIL.ExifTags etc.) that only exist in the real env.
# ─────────────────────────────────────────────────────────────────────────────

import main_browser_agent as _mba   # imported once at module level; real env has all deps


class TestScanWebsiteImagesReportFormat(unittest.TestCase):
    """Verify scan_website_images respects the report_format parameter."""

    # Minimal HTML with one image so the function has something to process
    _HTML = '<html><body><img src="http://example.com/img.png"></body></html>'

    # Fake enhanced scan result (no threats)
    _FAKE_ENHANCED = {
        'pattern_hits': [], 'vt_result': None, 'ha_result': None,
        'otx_result': None, 'metadefender_result': None,
        'exif_metadata': {}, 'file_hash': 'abc', 'string_analysis': None,
        'ioc_detections': [], 'remediation_guidance': None,
    }

    def _run_scan(self, report_format):
        """Call scan_website_images with everything except report-gen I/O mocked."""
        rg_mock = MagicMock()
        rg_mock.create_single_image_pdf_report.return_value = True
        rg_mock.create_txt_report.return_value = True

        fake_http = MagicMock()
        fake_http.content = b'\x89PNG\r\n'
        fake_http.raise_for_status = MagicMock()

        with patch.object(_mba, 'report_generator', rg_mock), \
             patch.object(_mba, 'get_page_content_simple', return_value=self._HTML), \
             patch.object(_mba, 'scan_image_enhanced', return_value=(False, self._FAKE_ENHANCED)), \
             patch.object(_mba, 'ai_available', False), \
             patch('requests.get', return_value=fake_http), \
             patch('os.makedirs'), \
             patch('builtins.open', unittest.mock.mock_open()):

            _mba.scan_website_images(
                target_url='http://example.com',
                browser_method='2',
                output_name='test_scan',
                report_format=report_format,
            )

        return (
            rg_mock.create_single_image_pdf_report.call_count,
            rg_mock.create_txt_report.call_count,
        )

    def test_txt_only_does_not_generate_pdf(self):
        """report_format='1' → TXT called, PDF NOT called."""
        calls_pdf, calls_txt = self._run_scan('1')
        self.assertEqual(calls_pdf, 0, "PDF should NOT be generated for report_format='1'")
        self.assertGreater(calls_txt, 0, "TXT SHOULD be generated for report_format='1'")

    def test_pdf_only_does_not_generate_txt(self):
        """report_format='2' → PDF called, TXT NOT called."""
        calls_pdf, calls_txt = self._run_scan('2')
        self.assertGreater(calls_pdf, 0, "PDF SHOULD be generated for report_format='2'")
        self.assertEqual(calls_txt, 0, "TXT should NOT be generated for report_format='2'")

    def test_both_formats_generates_pdf_and_txt(self):
        """report_format='3' → both PDF and TXT called."""
        calls_pdf, calls_txt = self._run_scan('3')
        self.assertGreater(calls_pdf, 0, "PDF SHOULD be generated for report_format='3'")
        self.assertGreater(calls_txt, 0, "TXT SHOULD be generated for report_format='3'")



# ─────────────────────────────────────────────────────────────────────────────
# 2. Integration-style test: run_unified_website_scan passes report_format
# ─────────────────────────────────────────────────────────────────────────────

class TestRunUnifiedWebsiteScanPassesFormat(unittest.TestCase):
    """Verify that run_unified_website_scan forwards report_format to scan_func."""

    def _import_malware_scanner_with_mocks(self):
        """Import malware_scanner with heavy deps mocked."""
        mocks = {
            'report_generator': MagicMock(),
            'news_feature': MagicMock(),
            'pdf_qa': MagicMock(),
            'google.generativeai': MagicMock(),
            'main_browser_agent': MagicMock(),
            'groq_client': MagicMock(),
            'chatbot_agent': MagicMock(),
        }
        with patch.dict(sys.modules, mocks):
            if 'malware_scanner' in sys.modules:
                del sys.modules['malware_scanner']
            import malware_scanner as ms
        return ms

    def test_report_format_passed_to_scan_func_txt_only(self):
        """run_unified_website_scan must pass report_format='1' to scan_func."""
        ms = self._import_malware_scanner_with_mocks()

        scan_func_mock = MagicMock(return_value=_make_dummy_scan_result('1'))

        with patch.object(ms, 'scan_website_images', scan_func_mock), \
             patch.object(ms, 'refresh_ai_components'), \
             patch.dict(ms.SCAN_STATUS, {}):

            ms.SCAN_STATUS['test_scan_1'] = {
                'status': 'starting', 'progress': 0, 'message': '',
                'target': 'http://x.com', 'browser_choice': '2',
                'report_format': '1', 'report_name': 'test',
                'start_time': '2026-01-01T00:00:00', 'report_files': [],
                'scan_type': 'website'
            }

            ms.run_unified_website_scan(
                target_url='http://x.com',
                browser_choice='2',
                report_format='1',
                report_name='test',
                scan_id='test_scan_1',
            )

        _, kwargs = scan_func_mock.call_args
        self.assertEqual(
            kwargs.get('report_format'),
            '1',
            "report_format='1' must be forwarded to scan_func"
        )

    def test_report_format_passed_to_scan_func_pdf_only(self):
        """run_unified_website_scan must pass report_format='2' to scan_func."""
        ms = self._import_malware_scanner_with_mocks()

        scan_func_mock = MagicMock(return_value=_make_dummy_scan_result('2'))

        with patch.object(ms, 'scan_website_images', scan_func_mock), \
             patch.object(ms, 'refresh_ai_components'), \
             patch.dict(ms.SCAN_STATUS, {}):

            ms.SCAN_STATUS['test_scan_2'] = {
                'status': 'starting', 'progress': 0, 'message': '',
                'target': 'http://x.com', 'browser_choice': '2',
                'report_format': '2', 'report_name': 'test',
                'start_time': '2026-01-01T00:00:00', 'report_files': [],
                'scan_type': 'website'
            }

            ms.run_unified_website_scan(
                target_url='http://x.com',
                browser_choice='2',
                report_format='2',
                report_name='test',
                scan_id='test_scan_2',
            )

        _, kwargs = scan_func_mock.call_args
        self.assertEqual(
            kwargs.get('report_format'),
            '2',
            "report_format='2' must be forwarded to scan_func"
        )

    def test_report_format_passed_to_scan_func_both(self):
        """run_unified_website_scan must pass report_format='3' to scan_func."""
        ms = self._import_malware_scanner_with_mocks()

        scan_func_mock = MagicMock(return_value=_make_dummy_scan_result('3'))

        with patch.object(ms, 'scan_website_images', scan_func_mock), \
             patch.object(ms, 'refresh_ai_components'), \
             patch.dict(ms.SCAN_STATUS, {}):

            ms.SCAN_STATUS['test_scan_3'] = {
                'status': 'starting', 'progress': 0, 'message': '',
                'target': 'http://x.com', 'browser_choice': '2',
                'report_format': '3', 'report_name': 'test',
                'start_time': '2026-01-01T00:00:00', 'report_files': [],
                'scan_type': 'website'
            }

            ms.run_unified_website_scan(
                target_url='http://x.com',
                browser_choice='2',
                report_format='3',
                report_name='test',
                scan_id='test_scan_3',
            )

        _, kwargs = scan_func_mock.call_args
        self.assertEqual(
            kwargs.get('report_format'),
            '3',
            "report_format='3' must be forwarded to scan_func"
        )


# ─────────────────────────────────────────────────────────────────────────────
# 3. Unit tests: execute_single_file_scan reads and stores report_format
# ─────────────────────────────────────────────────────────────────────────────

class TestSingleFileScanReadsReportFormat(unittest.TestCase):
    """Verify execute_single_file_scan stores the report_format from the request."""

    def _make_flask_app(self):
        mocks = {
            'report_generator': MagicMock(),
            'news_feature': MagicMock(),
            'pdf_qa': MagicMock(),
            'google.generativeai': MagicMock(),
            'main_browser_agent': MagicMock(),
            'groq_client': MagicMock(),
            'chatbot_agent': MagicMock(),
        }
        with patch.dict(sys.modules, mocks):
            if 'malware_scanner' in sys.modules:
                del sys.modules['malware_scanner']
            import malware_scanner as ms
        return ms

    def _post_single_file(self, ms, report_format_value):
        """Send a POST to /scan/single-file with the given report_format."""
        import io
        ms.app.config['TESTING'] = True
        client = ms.app.test_client()

        dummy_image = io.BytesIO(b'\x89PNG\r\n\x1a\n' + b'\x00' * 100)

        with patch('os.makedirs'), \
             patch('werkzeug.datastructures.FileStorage.save'), \
             patch('os.path.getsize', return_value=100), \
             patch('threading.Thread') as mock_thread:

            mock_thread.return_value.start = MagicMock()

            response = client.post(
                '/scan/single-file',
                data={
                    'image_file': (dummy_image, 'test.png'),
                    'report_name': 'unit_test_scan',
                    'report_format': report_format_value,
                },
                content_type='multipart/form-data',
            )
        return response, ms.SCAN_STATUS

    def _check_format_stored(self, format_value):
        ms = self._make_flask_app()
        resp, status = self._post_single_file(ms, format_value)
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIn('scan_id', data)
        scan_id = data['scan_id']
        self.assertIn(scan_id, status)
        self.assertEqual(
            status[scan_id]['report_format'],
            format_value,
            f"SCAN_STATUS should store report_format='{format_value}'"
        )

    def test_single_file_stores_txt_only(self):
        self._check_format_stored('1')

    def test_single_file_stores_pdf_only(self):
        self._check_format_stored('2')

    def test_single_file_stores_both(self):
        self._check_format_stored('3')

    def test_single_file_defaults_to_both_on_invalid(self):
        """An invalid format value should be coerced to '3' (both)."""
        ms = self._make_flask_app()
        resp, status = self._post_single_file(ms, 'invalid')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        scan_id = data['scan_id']
        self.assertEqual(
            status[scan_id]['report_format'],
            '3',
            "Invalid report_format should default to '3'"
        )


if __name__ == '__main__':
    unittest.main()
