"""Quick test to verify PIL can read JPEG Comment field from Kotlin.jpg"""
import glob
import re
from PIL import Image

# Find the Kotlin image
kotlin_files = glob.glob("uploads/*Kotlin*.jpg") + glob.glob("uploads/*kotlin*.jpg")
print(f"Found files: {kotlin_files}")

for path in kotlin_files:
    print(f"\nTesting: {path}")
    try:
        with Image.open(path) as img:
            info = img.info
            print(f"  img.info keys: {list(info.keys())}")
            
            comment = info.get('comment') or info.get('Comment')
            if comment:
                if isinstance(comment, bytes):
                    comment = comment.decode('utf-8', errors='ignore')
                print(f"  Comment length: {len(comment)}")
                print(f"  Comment preview: {comment[:200]}")
                
                # Strip <code> tags
                clean = re.sub(r'</?code>', '', comment, flags=re.IGNORECASE).strip()
                print(f"\n  Cleaned payload ({len(clean)} chars):")
                print(clean)
            else:
                print("  No 'comment' in img.info")
                
            # Also try _getexif
            try:
                exif = img._getexif()
                if exif:
                    from PIL.ExifTags import TAGS
                    for k, v in exif.items():
                        tag = TAGS.get(k, k)
                        vs = str(v)
                        if 'android' in vs.lower() or 'Bundle' in vs:
                            print(f"\n  Found in EXIF tag '{tag}': {vs[:200]}")
            except Exception as e:
                print(f"  _getexif error: {e}")
                
    except Exception as e:
        print(f"  Error: {e}")
