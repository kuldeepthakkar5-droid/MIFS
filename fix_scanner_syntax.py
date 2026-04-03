"""Fix the syntax error in Scanner.py at the clean_extracted_dart_code function"""

with open('Scanner.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Find the problematic line and fix it
# The issue is the regex uses double quotes but is inside a double-quoted string
old_line = '''    dart_start = re.search(r\"import\\s+['\"]dart:\", cleaned)\n'''
new_line = "    dart_start = re.search(r\"import\\\\s+['\\\"']dart:\", cleaned)\n"

# Alternative: just use a simpler, unambiguous approach
# Search for the Dart import line in the function 
new_line2 = "    dart_start = re.search('import' + r'\\s+' + \"['\\\"]\", cleaned) if 'dart:' in cleaned else re.search(r'import.*dart:', cleaned)\n"

# Simplest fix: replace with working regex that avoids mixed quotes
new_line_simple = "    dart_start = re.search(r'import\\s+.dart:', cleaned)\n"

print("Looking for the problematic line...")
if old_line in content:
    content = content.replace(old_line, new_line_simple)
    print("[OK] Fixed using old_line match")
else:
    # Try to find it differently
    idx = content.find("dart_start = re.search(r")
    while idx != -1:
        snippet = content[idx:idx+60]
        print(f"  Found at pos {idx}: {repr(snippet)}")
        idx = content.find("dart_start = re.search(r", idx+1)
    
    # Try character by character search for the problematic line
    # The issue may be the r prefix and mixed quotes
    for variant in [
        'dart_start = re.search(r"import',
        "dart_start = re.search(r'import",
    ]:
        idx = content.find(variant)
        if idx != -1:
            # Find the end of this line
            line_end = content.find('\n', idx)
            old_snippet = content[idx:line_end]
            print(f"Found variant at {idx}: {repr(old_snippet)}")
            # Replace with safe version
            content = content[:idx] + "dart_start = re.search(r'import\\s+.dart:', cleaned)" + content[line_end:]
            print("[OK] Fixed!")
            break

with open('Scanner.py', 'w', encoding='utf-8') as f:
    f.write(content)

# Verify
import py_compile
try:
    py_compile.compile('Scanner.py', doraise=True)
    print("\n[OK] Scanner.py syntax is now valid!")
except py_compile.PyCompileError as e:
    print(f"\n[FAIL] Still has syntax error: {e}")
