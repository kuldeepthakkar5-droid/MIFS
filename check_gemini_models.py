#!/usr/bin/env python3
"""
Script to check available Gemini models and test API connectivity.
"""

import os
import json
import sys

def main():
    print("🔍 CHECKING AVAILABLE GEMINI MODELS")
    print("=" * 50)
    
    try:
        # Load API key
        if not os.path.exists("api_keys.json"):
            print("❌ api_keys.json not found")
            return
            
        with open("api_keys.json", 'r') as f:
            config = json.load(f)
        
        gemini_key = config.get('google_gemini_api_key', '')
        if not gemini_key or 'PUT_YOUR' in gemini_key:
            print("❌ Gemini API key not configured")
            return
        
        print(f"✅ API Key: {gemini_key[:10]}...{gemini_key[-4:]}")
        
        # Import and configure
        import google.generativeai as genai
        genai.configure(api_key=gemini_key)
        
        print("\n📋 Available Models:")
        print("-" * 30)
        
        # List available models
        models = genai.list_models()
        for model in models:
            print(f"Model: {model.name}")
            print(f"  Display Name: {model.display_name}")
            print(f"  Description: {model.description}")
            print(f"  Supported Methods: {model.supported_generation_methods}")
            print()
        
        # Test with different model names
        model_names_to_try = [
            "gemini-pro",
            "gemini-2.5-pro",
            "models/gemini-pro",
            "models/gemini-2.5-pro",
            "gemini-2.5-flash",
            "models/gemini-2.5-flash"
        ]
        
        print("🧪 Testing Models:")
        print("-" * 30)
        
        for model_name in model_names_to_try:
            try:
                model = genai.GenerativeModel(model_name)
                response = model.generate_content("Hello, test message")
                if response and response.text:
                    print(f"✅ {model_name}: WORKING")
                    print(f"   Response: {response.text[:50]}...")
                else:
                    print(f"❌ {model_name}: Empty response")
            except Exception as e:
                print(f"❌ {model_name}: {str(e)[:80]}...")
        
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
