import os
import json
import logging
from typing import Dict, List, Optional, Any
from groq import Groq

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler()
    ]
)

logger = logging.getLogger('GroqClient')

class GroqClient:
    """Groq API client for chatbot and PDF analysis functionality"""
    
    def __init__(self, api_key: str = None, config_path: str = "api_keys.json"):
        """Initialize the Groq client
        
        Args:
            api_key: Groq API key (if not provided, will be loaded from config)
            config_path: Path to the API keys configuration file
        """
        self.config_path = config_path
        self.api_key = api_key
        self.client = None
        self.available = False
        
        # Load API key from config if not provided
        if not self.api_key:
            self.api_key = self._load_api_key()
        
        # Initialize client if API key is available
        if self.api_key:
            self._initialize_client()
    
    def _load_api_key(self) -> Optional[str]:
        """Load Groq API key from configuration file
        
        Returns:
            str: API key or None if not found
        """
        try:
            with open(self.config_path, "r") as f:
                config = json.load(f)
            
            groq_key = config.get("groq_api_key", "").strip()
            if groq_key:
                logger.info("Groq API key loaded from configuration")
                return groq_key
            else:
                logger.warning("No Groq API key found in configuration")
                return None
                
        except FileNotFoundError:
            logger.error(f"Configuration file not found: {self.config_path}")
            return None
        except Exception as e:
            logger.error(f"Error loading API configuration: {e}")
            return None
    
    def _initialize_client(self) -> bool:
        """Initialize the Groq client
        
        Returns:
            bool: True if initialization was successful, False otherwise
        """
        try:
            if not self.api_key:
                logger.warning("No Groq API key available. Client initialization failed.")
                return False
            
            # Initialize the Groq client with a timeout to prevent stalling
            self.client = Groq(api_key=self.api_key, timeout=15.0)
            
            # Test the connection with a simple API call
            test_response = self.client.chat.completions.create(
                messages=[
                    {"role": "system", "content": "You are a helpful assistant."},
                    {"role": "user", "content": "Test connection. Respond with 'Connection successful'."}
                ],
                model="llama-3.1-8b-instant",
                max_tokens=10,
                temperature=0.1
            )
            
            if test_response.choices[0].message.content:
                logger.info("Groq client initialized successfully")
                self.available = True
                return True
            else:
                logger.error("Groq API test failed - no response")
                return False
                
        except Exception as e:
            logger.error(f"Failed to initialize Groq client: {e}")
            self.available = False
            return False
    
    def generate_chat_response(self, messages: List[Dict[str, str]], 
                              model: str = "llama-3.1-8b-instant", 
                              max_tokens: int = 1024, 
                              temperature: float = 0.7) -> Optional[str]:
        """Generate a chat response using Groq API
        
        Args:
            messages: List of message dictionaries with 'role' and 'content' keys
            model: Model to use for generation
            max_tokens: Maximum tokens to generate
            temperature: Temperature for generation
            
        Returns:
            str: Generated response or None if generation failed
        """
        if not self.available or not self.client:
            logger.warning("Groq client not available for chat response generation")
            return None
        
        try:
            response = self.client.chat.completions.create(
                messages=messages,
                model=model,
                max_tokens=max_tokens,
                temperature=temperature
            )
            
            if response.choices and response.choices[0].message:
                return response.choices[0].message.content
            else:
                logger.error("No response content received from Groq API")
                return None
                
        except Exception as e:
            logger.error(f"Error generating chat response: {e}")
            return None
    
    def analyze_pdf_content(self, content: str, question: str, 
                           model: str = "llama-3.1-8b-instant", filename: str = "Unknown") -> Optional[str]:
        """Analyze PDF/TXT content and answer questions using Groq API
        
        Args:
            content: Document content to analyze
            question: Question about the document content
            model: Model to use for analysis
            filename: The name of the file being analyzed
            
        Returns:
            str: Analysis result or None if analysis failed
        """
        if not self.available or not self.client:
            logger.warning("Groq client not available for PDF analysis")
            return None
        
        try:
            messages = [
                {
                    "role": "system",
                    "content": f"""You are a helpful AI assistant that analyzes cybersecurity documents. 
                    The content below is from the uploaded report file named '{filename}'. 
                    IMPORTANT INSTRUCTION: If the user asks about '{filename}' (e.g., "summarize {filename}"), they are asking about the report content provided below. DO NOT look for the literal string '{filename}' within the text. Treat '{filename}' simply as the title of the document you are reading.
                    Use the provided document content to answer questions accurately and completely based on the actual content. 
                    If you cannot find the answer based on the content at all, explicitly acknowledge this, but seamlessly provide a helpful, context-aware cybersecurity answer based on your general knowledge."""
                },
                {
                    "role": "user",
                    "content": f"""Report Content ('{filename}'):
{content}

User Question: {question}

Please answer fluidly and adaptively based on the context above."""
                }
            ]
            
            response = self.client.chat.completions.create(
                messages=messages,
                model=model,
                max_tokens=1024,
                temperature=0.3
            )
            
            if response.choices and response.choices[0].message:
                return response.choices[0].message.content
            else:
                logger.error("No response content received from Groq API")
                return None
                
        except Exception as e:
            logger.error(f"Error analyzing PDF content: {e}")
            return None
    
    def generate_contextual_response(self, system_prompt: str, user_prompt: str,
                                   model: str = "llama-3.1-8b-instant",
                                   max_tokens: int = 512,
                                   temperature: float = 0.7) -> Optional[str]:
        """Generate a contextual response with system and user prompts
        
        Args:
            system_prompt: System prompt providing context and instructions
            user_prompt: User's message or query
            model: Model to use for generation
            max_tokens: Maximum tokens to generate
            temperature: Temperature for generation
            
        Returns:
            str: Generated response or None if generation failed
        """
        if not self.available or not self.client:
            logger.warning("Groq client not available for contextual response generation")
            return None
        
        try:
            messages = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ]
            
            response = self.client.chat.completions.create(
                messages=messages,
                model=model,
                max_tokens=max_tokens,
                temperature=temperature
            )
            
            if response.choices and response.choices[0].message:
                return response.choices[0].message.content
            else:
                logger.error("No response content received from Groq API")
                return None
                
        except Exception as e:
            logger.error(f"Error generating contextual response: {e}")
            return None
    
    def refresh_api_key(self) -> bool:
        """Refresh the API key and reinitialize the client
        
        Returns:
            bool: True if refresh was successful, False otherwise
        """
        try:
            # Reload API key from config
            self.api_key = self._load_api_key()
            
            # Reinitialize the client
            if self.api_key:
                success = self._initialize_client()
                if success:
                    logger.info("Groq API key refreshed and client reinitialized successfully")
                else:
                    logger.warning("Failed to reinitialize Groq client after API key refresh")
                return success
            else:
                logger.warning("No Groq API key available for refresh")
                self.available = False
                return False
                
        except Exception as e:
            logger.error(f"Error refreshing Groq API key: {e}")
            return False
    
    def get_available_models(self) -> List[str]:
        """Get list of available models
        
        Returns:
            List[str]: List of available model names
        """
        # Common Groq models as of current knowledge (updated)
        return [
            "llama-3.1-8b-instant",
            "llama-3.1-70b-versatile", 
            "mixtral-8x7b-32768",
            "gemma2-9b-it"
        ]

# Example usage
if __name__ == "__main__":
    # Initialize the Groq client
    groq_client = GroqClient()
    
    # Check if client is available
    if groq_client.available:
        # Test chat response
        messages = [
            {"role": "system", "content": "You are a helpful assistant."},
            {"role": "user", "content": "What are the best practices for malware detection?"}
        ]
        
        response = groq_client.generate_chat_response(messages)
        if response:
            print(f"Test Response:\n{response}")
        else:
            print("Failed to generate response")
    else:
        print("Groq client not available. Please check your API key configuration.")
