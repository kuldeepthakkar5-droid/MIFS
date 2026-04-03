
import os
import sys
import logging

# Add current directory to path
sys.path.append(os.getcwd())

try:
    from single_image_scanner import SingleImageScanner
except ImportError:
    print("Error: could not import SingleImageScanner")
    sys.exit(1)

# Path to the user uploaded image (from metadata)
# Use a relative path assuming we're in the project root.
# Actually I need the absolute path provided in metadata.
# The user metadata path: C:/Users/raoth/.gemini/antigravity/brain/2c8e587f-d5ba-4486-b38a-b1687dfb0b3e/uploaded_media_1769799169618.png
# But I am running in C:\Users\raoth\OneDrive\Desktop\Om Document\MIFS
# I should just use the hex payload pattern again to create a fresh test image to be sure, 
# or copy the artifact.
# Let's create a fresh test image with the exact payload to be self-contained.

def create_test_image(filename="test_payload.png"):
    # Create a crude PNG with the payload injected
    # Payload from debug_patterns.py
    hex_payload = "3c3f7068700a696628697373657428245f4745545b27636d64275d29297b0a202020206563686f20223c7072653e223b0a2020202024636d64203d2028245f4745545b27636d64275d293b0a2020202073797374656d2824636d64293b0a202020206563686f20223c2f7072653e223b0a2020202064696528293b0a7d0a3f3e0a0a3c21444f43545950452068746d6c3e0a3c68746d6c3e0a3c686561643e0a202020203c7469746c653e576562205368656c6c3c2f7469746c653e0a202020203c7374796c653e0"
    
    # Just construct a dummy file with the hex string as text in it, 
    # to simulate the scanner finding it in metadata/strings.
    # The scanner reads file content?
    # Scanner.check_exif reads metadata.
    # Scanner.check_binary reads file?
    # The user logs showed "[DEBUG] Found 1 metadata fields: ['payload']".
    # So it was in a metadata field named "Payload".
    # I need to create a PNG with EXIF/Text chunk named "Payload".
    
    try:
        from PIL import Image, PngImagePlugin
        img = Image.new('RGB', (100, 100), color = 'red')
        meta = PngImagePlugin.PngInfo()
        meta.add_text("payload", hex_payload) # Inject the hex string
        img.save(filename, "PNG", pnginfo=meta)
        print(f"Created test image: {filename}")
        return filename
    except Exception as e:
        print(f"Failed to create test image: {e}")
        return None

def main():
    image_path = create_test_image()
    if not image_path:
        return

    print("Initializing scanner...")
    scanner = SingleImageScanner()
    
    print(f"Scanning {image_path}...")
    try:
        results = scanner.scan_image(image_path)
        has_threats = results.get('is_threat', False)
        hits = results.get('pattern_hits', [])
        
        print(f"Has threats: {has_threats}")
        
        found_php = False
        found_pickle = False
        
        print("\n--- Detections ---")
        for hit in hits:
            # hit format: (name, details, matched_text)
            name = hit[0]
            print(f"Hit: {name}")
            if "PHP" in name or "Webshell" in name:
                found_php = True
            if "Pickle" in name:
                found_pickle = True
                
        print("\n--- Results ---")
        if found_php:
            print("SUCCESS: PHP Webshell detected!")
        else:
            print("FAILURE: PHP Webshell NOT detected.")
            
        if found_pickle:
            print("FAILURE: Pickle False Positive still present.")
        else:
            print("SUCCESS: Pickle False Positive removed.")
            
    except Exception as e:
        print(f"Scan error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
