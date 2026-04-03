import sys
import json
import re

# Load Patterns.json directly
with open("Patterns.json", "r") as f:
    patterns = json.load(f)

flutter_pattern = patterns["Flutter"]["pattern"]
regex = re.compile(flutter_pattern, re.DOTALL | re.IGNORECASE)

payload = """import 'dart:io';

void main() {
  Process.run('your_command_here', [], runInShell: true).then((ProcessResult result) {
    print(result.stdout);
    // Perform malicious activity here
    print('Malicious Activity Executed');
  });
}"""

print(f"Direct payload match: {bool(regex.search(payload))}")

# Let's read the EXIF data from the image
import subprocess
result = subprocess.run(["exiftool", "Reports/Flutter.txt"], capture_output=True, text=True) # wait we want the image!

# Let's try the real image
import glob
images = glob.glob("uploads/single_*_Flutter.jpg")
if images:
    img = images[0]
    result = subprocess.run(["exiftool", "-b", "-Comment", img], capture_output=True, text=True)
    if result.stdout:
        print(f"Image comment match: {bool(regex.search(result.stdout))}")
        print(f"Literal comment:\n{result.stdout[:200]}")
    else:
        print("No comment found in image, maybe it's under a different tag?")
        res2 = subprocess.run(["exiftool", img], capture_output=True, text=True)
        print(res2.stdout[:500])
else:
    print("Image not found in uploads")
