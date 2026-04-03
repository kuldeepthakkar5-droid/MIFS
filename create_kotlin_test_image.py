"""Create a test image with the Kotlin payload embedded in the JPEG Comment field
with <code> tags, exactly like the real Kotlin.jpg"""
import struct
import os

# Minimal JPEG (1x1 white pixel)
# SOI + APP0 JFIF + DQT + SOF0 + DHT + SOS + EOI
minimal_jpeg = bytes([
    0xFF, 0xD8,  # SOI
    # APP0 JFIF
    0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00,
    0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    # DQT (minimal)
    0xFF, 0xDB, 0x00, 0x43, 0x00,
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
    # SOF0
    0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    # DHT
    0xFF, 0xC4, 0x00, 0x1F, 0x00,
    0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
    # SOS
    0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,
    0xF5, 0x28, 0xA1, 0x4F,
    # EOI
    0xFF, 0xD9
])

payload = """<code>
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import java.io.BufferedReader
import java.io.InputStreamReader

class MainActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val command = "your_command_here"
        val process = Runtime.getRuntime().exec(command)
        val reader = BufferedReader(InputStreamReader(process.inputStream))
        var output = ""
        var line: String?
        while (reader.readLine().also { line = it } != null) {
            output += line + "\\n"
        }
        reader.close()

        // Perform malicious activity here
        println("Malicious Activity Executed")
    }
}</code>"""

comment_bytes = payload.encode('utf-8')
comment_len = len(comment_bytes) + 2  # 2 bytes for length field
comment_segment = bytes([0xFF, 0xFE]) + struct.pack('>H', comment_len) + comment_bytes

# Insert comment segment right after SOI
output_jpeg = minimal_jpeg[:2] + comment_segment + minimal_jpeg[2:]

output_path = "uploads/single_1772796600_test_Kotlin.jpg"
os.makedirs("uploads", exist_ok=True)
with open(output_path, 'wb') as f:
    f.write(output_jpeg)
print(f"Created: {output_path}")
print(f"File size: {len(output_jpeg)} bytes")

# Now verify PIL can read the comment
from PIL import Image
import re
with Image.open(output_path) as img:
    comment = img.info.get('comment') or img.info.get('Comment')
    if comment:
        if isinstance(comment, bytes):
            comment = comment.decode('utf-8', errors='ignore')
        clean = re.sub(r'</?code>', '', comment, flags=re.IGNORECASE).strip()
        print(f"\nPIL Comment read successfully ({len(clean)} chars):")
        print(clean)
    else:
        print("No comment found in PIL img.info")
        print("img.info keys:", list(img.info.keys()))
