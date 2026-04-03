import yara
import os

def debug_yara():
    print(f"YARA version: {yara.__version__}")
    
    rule_source = """
    rule Test {
        strings:
            $a = "test"
        condition:
            $a
    }
    """
    
    rules = yara.compile(source=rule_source)
    
    test_file = "debug_test.txt"
    with open(test_file, "w") as f:
        f.write("This is a test.")
        
    try:
        matches = rules.match(test_file)
        print(f"Matches type: {type(matches)}")
        print(f"Matches: {matches}")
        
        if matches:
            m = matches[0]
            print(f"Match type: {type(m)}")
            print(f"Match attributes: {dir(m)}")
            
            if hasattr(m, 'strings'):
                print(f"Strings type: {type(m.strings)}")
                print(f"Strings: {m.strings}")
                if m.strings:
                    s = m.strings[0]
                    print(f"String item type: {type(s)}")
                    print(f"String item: {s}")
                    try:
                        print(f"s[2]: {s[2]}")
                    except Exception as e:
                        print(f"Cannot access s[2]: {e}")
            
            if hasattr(m, 'meta'):
                print(f"Meta: {m.meta}")
                
    except Exception as e:
        print(f"Error during matching: {e}")
        
    if os.path.exists(test_file):
        os.remove(test_file)

if __name__ == "__main__":
    debug_yara()
