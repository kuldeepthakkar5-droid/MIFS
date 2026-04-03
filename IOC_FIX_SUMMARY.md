# IOC Extraction Fix for Encoded Payloads - Summary

## Problem
When encoded payloads (Base64, ROT13, XOR, Hex) were found and decoded by the pattern matcher, 
the IOC (Indicators of Compromise) extraction returned NULL/empty results. This was because:

1. The decryption/decoding mechanism ran BEFORE pattern matching
2. BUT the IOC extraction logic did NOT share this same decoding pipeline
3. IOC extraction only scanned the raw/original content, not the decoded content

## Solution
Modified `single_image_scanner.py` to ensure IOC extraction uses the SAME decoding pipeline 
as the pattern matcher.

### Key Changes in `single_image_scanner.py` (lines 656-785)

1. **Handle Both Hit Formats**: Pattern hits can be:
   - Tuples: `(name, details, matched_text)` from `check_exif()`
   - Dicts: `{'name': ..., 'details': ..., 'display_code': ...}` from `process_detected_payload()`
   
   The fix now properly extracts encoding info and decoded payloads from BOTH formats.

2. **Extract Decoded Payload Correctly**:
   - For dict format: Uses `full_decoded_payload` or `decoded_payload` from hit dict
   - For tuple format: Uses `details.get('full_decoded_payload')` or `details.get('decoded_payload')`
   - Falls back to `matched_text` if no decoded payload is available

3. **Encoding Detection**:
   - Gets encoding from details dict (`encoding` field)
   - Infers encoding from hit name if not in details (e.g., 'Base64' in 'Base64_Encoded_PHP')
   - Supports: BASE64, ROT13, XOR, HEX

4. **IOC Scanning on Decoded Content**:
   - Only scans if encoding is NOT 'original'
   - Passes decoded payload to `ioc_manager.scan_content()`
   - Enriches detected IOCs with encoding context:
     ```python
     ioc['encoding_context'] = {
         'encoding_type': encoding,
         'original_encoded': original_encoded or matched_text,
         'decoded_content': payload_to_scan[:500]  # Limit for display
     }
     ioc['field'] = field
     ```

5. **Plain Text Fallback**:
   - For non-encoded content, also scans the matched text
   - This catches IOCs in plain text that pattern matching found

6. **Better Logging and Error Handling**:
   - Added detailed logging for debugging IOC extraction
   - Added traceback logging for errors

## Report Generation
Both PDF and TXT reports already had encoding context display:

- **PDF Report** (`report_generator.py` lines 731-745): Shows encoding type, original input, and decoded payload
- **TXT Report** (`report_generator.py` lines 1519-1524): Shows encoding context section

## How It Works Now

### STEP 1 - Detect Encoding
When the scanner finds encoded content inside an image (Base64, ROT13, XOR, or Hexadecimal),
it decodes it FIRST before passing to IOC extraction - exactly like it already does before 
passing to Patterns.json.

### STEP 2 - Extract IOCs from Decoded Content
The IOC extractor now runs on the DECODED/DECRYPTED payload:
- If Base64 encoded payload found → decode it → extract IOCs from decoded text
- If ROT13 encoded payload found → decode it → extract IOCs from decoded text  
- If XOR encoded payload found → decode it → extract IOCs from decoded text
- If Hexadecimal encoded payload found → decode it → extract IOCs from decoded text

### STEP 3 - Preserve Context
When reporting IOCs, the reports now include:
- What encoding was detected (e.g. "Base64 encoded payload")
- The decoded content that the IOC was extracted from
- The original encoded string (for reference)

## Test Results
Running `test_ioc_fix.py` shows:
- Pattern scan detects: `Base64(Encoding), PHP (Severity: HIGH)`
- IOC scan runs: `[IOC DECODED SCAN] Encoding: BASE64, Field: unknown_field, Length: 60`
- Decoded content is properly passed to IOC scanner

## Files Modified
1. `single_image_scanner.py` - Updated IOC extraction logic (lines 656-785)

## Files Verified (No Changes Needed)
1. `report_generator.py` - Already had encoding context display in PDF/TXT reports
2. `rules/IOC/ioc_manager.py` - Already had `scan_content()` method for in-memory scanning

## Backward Compatibility
The fix is fully backward compatible:
- Existing non-encoded payloads continue to work as before
- Plain text pattern hits are still scanned for IOCs
- Only encoded payloads get the additional decoded-content IOC scan
