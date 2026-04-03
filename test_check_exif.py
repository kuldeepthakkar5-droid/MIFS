import Scanner
import json
import re

payload = """import 'dart:io';

void main() {
  Process.run('your_command_here', [], runInShell: true).then((ProcessResult result) {
    print(result.stdout);
    // Perform malicious activity here
    print('Malicious Activity Executed');
  });
}"""

# Mock get_cached_result and cache_result to avoid reading the image
original_get_cached = Scanner.get_cached_result
original_cache_result = Scanner.cache_result

Scanner.get_cached_result = lambda k: { 'Comment': payload }
Scanner.cache_result = lambda k, v: None
Scanner._fast_mode_level = 0
Scanner.PYEXIV2_AVAILABLE = False

patterns = Scanner.load_patterns()
hits = Scanner.check_exif("fake_path.jpg", patterns, None)

print("Hits found by check_exif:")
for hit in hits:
    print(hit[0])

# Restore functions
Scanner.get_cached_result = original_get_cached
Scanner.cache_result = original_cache_result
