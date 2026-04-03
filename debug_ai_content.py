#!/usr/bin/env python3

import sys
sys.path.append('.')

from malware_scanner import AI_IMPORTS_AVAILABLE, ai_available, model
from main_browser_agent import scan_image_enhanced

file_path = 'test_image.png'
is_threat, enhanced_results = scan_image_enhanced(file_path)

if AI_IMPORTS_AVAILABLE and ai_available and model:
    ai_prompt = """
    Analyze this clean image file and provide a comprehensive security assessment:
    File Name: test_image.png
    File Size: 285 bytes
    Status: No threats detected
    
    Provide analysis in exactly 6 numbered sections:
    1. File Security Assessment and Clean Status Verification
    2. Technical Analysis of File Structure and Metadata
    3. Potential Security Considerations and Best Practices
    4. File Integrity and Format Analysis
    5. Recommended Security Measures for Similar Files
    6. Overall Security Confidence Level
    Write each section clearly with detailed explanations. Use plain text without markdown.
    """
    
    response = model.generate_content(ai_prompt)
    ai_analysis_text = response.text.strip()
    
    # Check for 'failed' in the text
    has_failed = 'failed' in ai_analysis_text.lower()
    print(f'AI analysis contains "failed": {has_failed}')
    
    if has_failed:
        # Find all occurrences of 'failed'
        text_lower = ai_analysis_text.lower()
        start = 0
        occurrences = []
        while True:
            pos = text_lower.find('failed', start)
            if pos == -1:
                break
            occurrences.append(pos)
            start = pos + 1
        
        print(f'Found {len(occurrences)} occurrences of "failed"')
        for i, pos in enumerate(occurrences):
            context_start = max(0, pos - 30)
            context_end = min(len(ai_analysis_text), pos + 30)
            print(f'Occurrence {i+1}: ...{ai_analysis_text[context_start:context_end]}...')
    
    # Test the report generation logic
    print(f'\nAI analysis length: {len(ai_analysis_text)}')
    print(f'AI analysis exists: {bool(ai_analysis_text)}')
    
    # This is the condition used in the report generation
    ai_status_for_summary = 'Completed' if ai_analysis_text and 'failed' not in ai_analysis_text.lower() else 'Not Available'
    print(f'AI status for summary: {ai_status_for_summary}')
    
    # This is the condition for including AI section in the report
    will_include_in_report = bool(ai_analysis_text)
    print(f'Will include AI section in report: {will_include_in_report}')
    
    # Show first 500 chars of analysis
    print(f'\nFirst 500 characters of AI analysis:')
    print(ai_analysis_text[:500])
