import re

text = """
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
}
"""

def clean_extracted_code(code_text, script_type):
    lines = code_text.split('\n')
    valid_lines = []
    
    for line in lines:
        if len(line.strip()) == 0:
            valid_lines.append(line)
            continue
            
        printable = sum(1 for c in line if 32 <= ord(c) <= 126 or c in '\t')
        ratio = printable / (len(line) if len(line) > 0 else 1)
        
        if ratio > 0.8:
            valid_lines.append(line.rstrip())
            
    snippet = '\n'.join(valid_lines)
    
    if script_type == 'Kotlin':
        # Add basic Kotlin cleanup logic snippet
        if '{' in snippet and '}' not in snippet:
            return snippet.strip() # + "\n}"
            
    return snippet.strip()

print("Regex Check 1:")
pattern1 = r'import\s+android\.os\.Bundle[\s\S]{0,800}class\s+\w+\s*:\s*AppCompatActivity[\s\S]{0,1000}'
match1 = re.search(pattern1, text, re.IGNORECASE)
if match1:
    print(clean_extracted_code(match1.group(0), "Kotlin"))
else:
    print("No match")

