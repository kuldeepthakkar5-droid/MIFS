
import os

def find_non_ascii_lines(file_path):
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            lines = f.readlines()
        
        non_ascii_lines = []
        for i, line in enumerate(lines):
            if any(ord(c) > 127 for c in line):
                non_ascii_lines.append((i + 1, line.strip()))
        
        return non_ascii_lines
    except Exception as e:
        print(f"Error reading {file_path}: {e}")
        return []

files_to_check = [
    r"c:\Users\raoth\OneDrive\Desktop\Om Document\MIFS\Scanner.py",
    r"c:\Users\raoth\OneDrive\Desktop\Om Document\MIFS\single_image_scanner.py",
    r"c:\Users\raoth\OneDrive\Desktop\Om Document\MIFS\report_generator.py",
    r"c:\Users\raoth\OneDrive\Desktop\Om Document\MIFS\main_browser_agent.py",
    r"c:\Users\raoth\OneDrive\Desktop\Om Document\MIFS\malware_scanner.py",
    r"c:\Users\raoth\OneDrive\Desktop\Om Document\MIFS\verify_ioc.py",
    r"c:\Users\raoth\OneDrive\Desktop\Om Document\MIFS\test_ioc_reports.py"
]

with open("emojis_log.txt", "w", encoding="utf-8") as log:
    for file_path in files_to_check:
        log.write(f"\nChecking {file_path}...\n")
        results = find_non_ascii_lines(file_path)
        if results:
            for line_num, content in results:
                log.write(f"Line {line_num}: {content}\n")
        else:
            log.write("No non-ASCII characters found.\n")
