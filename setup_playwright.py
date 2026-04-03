#!/usr/bin/env python3
"""
Setup script for Playwright installation to enable Visual Firefox browser functionality.
Run this script to install Playwright browsers and dependencies.
"""

import subprocess
import sys
import os

def run_command(command, description):
    """Run a command and show the result"""
    print(f"📋 {description}...")
    try:
        result = subprocess.run(command, shell=True, capture_output=True, text=True)
        if result.returncode == 0:
            print(f"✅ {description} - SUCCESS")
            return True
        else:
            print(f"❌ {description} - FAILED")
            print(f"Error: {result.stderr}")
            return False
    except Exception as e:
        print(f"❌ {description} - ERROR: {e}")
        return False

def main():
    """Main setup function"""
    print("🎭 PLAYWRIGHT SETUP FOR VISUAL FIREFOX BROWSER")
    print("=" * 60)
    print("This script will install Playwright and Firefox browser for visual scanning.")
    print()
    
    # Check if pip is available
    print("🔍 Checking Python environment...")
    try:
        result = subprocess.run([sys.executable, "-m", "pip", "--version"], 
                               capture_output=True, text=True)
        if result.returncode == 0:
            print(f"✅ Pip available: {result.stdout.strip()}")
        else:
            print("❌ Pip not available")
            return False
    except Exception as e:
        print(f"❌ Error checking pip: {e}")
        return False
    
    # Install Playwright Python package
    if not run_command(f'"{sys.executable}" -m pip install playwright', 
                      "Installing Playwright Python package"):
        print("❌ Failed to install Playwright Python package")
        return False
    
    # Install Playwright browsers
    if not run_command("playwright install", 
                      "Installing Playwright browsers (Firefox, Chromium, etc.)"):
        print("❌ Failed to install Playwright browsers")
        print("🔧 Try running this command manually in your terminal:")
        print("   playwright install")
        return False
    
    # Install system dependencies (if needed)
    if not run_command("playwright install-deps", 
                      "Installing system dependencies"):
        print("⚠️  System dependencies installation failed (this is sometimes normal on Windows)")
    
    # Test Firefox installation
    print("\n🦊 Testing Firefox browser installation...")
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.firefox.launch(headless=True)
            browser.close()
        print("✅ Firefox browser test - SUCCESS")
    except Exception as e:
        print(f"❌ Firefox browser test - FAILED: {e}")
        print("🔧 Try running 'playwright install firefox' manually")
        return False
    
    print("\n🎉 PLAYWRIGHT SETUP COMPLETED SUCCESSFULLY!")
    print("=" * 60)
    print("✅ Visual Firefox browser is now ready to use")
    print("✅ You can now select 'Visual Firefox Browser (Recommended)' option")
    print("✅ The scanner will open a real Firefox window to load webpages")
    print()
    print("🚀 Your malware scanner is ready for visual web scanning!")
    
    return True

if __name__ == "__main__":
    success = main()
    if not success:
        print("\n❌ SETUP FAILED")
        print("Please check the error messages above and try the manual commands.")
        sys.exit(1)
    else:
        print("\n✅ Setup completed successfully!")
        sys.exit(0)
