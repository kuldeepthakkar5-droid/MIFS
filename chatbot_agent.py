import os
import json
import logging
from datetime import datetime
from groq_client import GroqClient

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler()
    ]
)

logger = logging.getLogger('ChatbotAgent')

class ChatbotAgent:
    """Chatbot agent for providing website navigation and contextual help"""
    
    def __init__(self, langchain_agent=None, pdf_qa=None, google_api_key: str = None, groq_client=None):
        """Initialize the chatbot agent
        
        Args:
            langchain_agent: Optional LangChainAgent instance for AI capabilities (deprecated for chatbot)
            pdf_qa: PDF QA instance for document queries
            google_api_key: Google API key (kept for backwards compatibility)
            groq_client: GroqClient instance for chatbot functionality
        """
        self.langchain_agent = langchain_agent
        self.pdf_qa = pdf_qa
        self.google_api_key = google_api_key
        self.groq_client = groq_client
        self.context = {}
        self.navigation_map = self._build_navigation_map()
        self.help_topics = self._build_help_topics()
        
        # Initialize Groq client for chatbot functionality if not provided
        if self.groq_client is None:
            try:
                self.groq_client = GroqClient()
                if self.groq_client.available:
                    logger.info("GroqClient initialized successfully for chatbot functionality")
                else:
                    logger.warning("GroqClient not available - falling back to rule-based responses")
            except (ImportError, Exception) as e:
                logger.warning(f"Could not initialize GroqClient: {e}")
                self.groq_client = None
        
        # Keep LangChain agent as fallback (will be phased out for chatbot functionality)
        if self.langchain_agent is None:
            try:
                from Langchain.langchain_agent import LangChainAgent
                self.langchain_agent = LangChainAgent(google_api_key=self.google_api_key)
                logger.info("LangChainAgent initialized as fallback")
            except (ImportError, Exception) as e:
                logger.warning(f"Could not initialize LangChainAgent fallback: {e}")
                self.langchain_agent = None
                
        logger.info("ChatbotAgent initialized")
    
    def _build_navigation_map(self):
        """Build a map of website navigation paths and descriptions"""
        return {
            "/": {
                "name": "Dashboard",
                "description": "Main dashboard showing API status and quick actions",
                "related_pages": ["api-keys", "scan", "reports"]
            },
            "/api-keys": {
                "name": "API Keys",
                "description": "Configure API keys for VirusTotal, Hybrid Analysis, and Google Gemini AI",
                "related_pages": ["scan"]
            },
            "/scan": {
                "name": "Scan",
                "description": "Start new scans for files or websites",
                "related_pages": ["reports"]
            },
            "/reports": {
                "name": "Reports",
                "description": "View and download scan reports",
                "related_pages": ["scan"]
            },
            "/scan/progress": {
                "name": "Scan Progress",
                "description": "View the progress of an ongoing scan",
                "related_pages": ["reports"]
            }
        }
    
    def _build_help_topics(self):
        """Build a dictionary of help topics and their explanations"""
        return {
            "api_keys": {
                "title": "Setting up API Keys",
                "content": "To use all features, you need to configure API keys for VirusTotal, Hybrid Analysis, and Google Gemini AI. Go to the API Keys page and enter your keys."
            },
            "scanning": {
                "title": "How to Scan Files and Websites",
                "content": "Go to the Scan page, select the scan type (file or website), provide the file or URL, and click 'Start Scan'. You'll be redirected to a progress page."
            },
            "reports": {
                "title": "Understanding Scan Reports",
                "content": "Reports show detected threats, API analysis results, and AI security analysis. You can download reports in PDF or text format from the Reports page."
            },
            "ai_analysis": {
                "title": "AI Analysis Features",
                "content": "The Google Gemini AI integration provides enhanced security analysis, identifying potential threats and explaining their impact and mitigation strategies."
            }
        }
    
    def process_message(self, message, current_url=None, current_page=None):
        """Process a user message and generate a response
        
        Args:
            message: The user's message text
            current_url: The current URL path the user is on
            current_page: The title of the current page
            
        Returns:
            str: The chatbot's response
        """
        # Update context with current user state
        self.context.update({
            "current_url": current_url,
            "current_page": current_page,
            "timestamp": datetime.now().isoformat()
        })
        
        message_lower = message.lower()
        
        # ---------------------------------------------------------
        # 1. PRIORITY INTENTS (Navigation & Help) - Check these FIRST
        # ---------------------------------------------------------
        
        # View Reports Intent
        if "view reports" in message_lower or "show reports" in message_lower:
            return "Click the 'Reports' tab in the top navigation or [Click Here](/reports) to view your scan history."
            
        # AI Analysis Features Intent
        if "ai analysis features" in message_lower or "analysis features" in message_lower:
            return "I can analyze PDF reports for malware signatures, summarize threat intelligence, and answer questions about specific IOCs."
            
        # Specific Navigation questions (Rule-based)
        if any(keyword in message_lower for keyword in ["where", "find", "go to", "navigate", "how to get"]):
            if "api" in message_lower or "key" in message_lower:
                return "You can manage API keys by clicking on the 'API Keys' link in the navigation bar at the top of the page."
            elif "scan" in message_lower:
                return "To start a new scan, click on the 'Scan' link in the navigation bar. There you can choose to scan a file or a website."
            elif "report" in message_lower:
                return "You can view all your scan reports by clicking on the 'Reports' tab or [Click Here](/reports)."
            elif "dashboard" in message_lower or "home" in message_lower:
                return "To go to the dashboard, click on the 'Dashboard' link in the navigation bar."

        # ---------------------------------------------------------
        # 2. REPORT CONTEXT (Only check this if not a priority intent)
        # ---------------------------------------------------------
        if self.pdf_qa:
            # Broad keywords for Report/PDF queries
            report_keywords = ['pdf', 'txt', 'document', 'report', 'what does it say', 'summarize', 'analysis', 'findings', 'results', 'threats', 'malware', 'content']
            
            # Check if likely a document question
            if any(keyword in message_lower for keyword in report_keywords):
                try:
                    logger.info(f"Checking document availability for query: {message}")
                    
                    # Check if we have vector store or document content
                    has_vector_store = self.pdf_qa.vector_store is not None
                    has_document_content = hasattr(self.pdf_qa, 'document_content') and self.pdf_qa.document_content is not None
                    
                    if has_vector_store or has_document_content:
                        logger.info(f"Querying document with: {message}")
                        answer = self.pdf_qa.query(message)
                        return answer
                    else:
                        # Only prompt for upload if we are SURE it's a document question and not a general one
                        # If it's ambiguous, we might fall through to AI General Chat, which is better than blocking
                        if "pdf" in message_lower or "txt" in message_lower or "document" in message_lower or "uploaded" in message_lower or "report" in message_lower:
                            return "I don't have access to any report content right now. Please upload a PDF or TXT report first."
                        # If just 'malware' or 'threats', let the General AI handle it as a general concept question
                        
                except Exception as e:
                    logger.error(f"Error querying document: {e}")
                    return f"I encountered an error while trying to answer your question about the report: {str(e)}"
        
        # ---------------------------------------------------------
        # 3. GENERAL AI (Groq/LangChain) - Fallback for everything else
        # ---------------------------------------------------------
        if self.groq_client and self.groq_client.available:
            try:
                system_prompt = self._build_system_prompt()
                user_prompt = f"User message: {message}\nCurrent page: {current_page or 'Unknown'}\nCurrent URL: {current_url or 'Unknown'}"
                
                response = self.groq_client.generate_contextual_response(
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    max_tokens=256,
                    temperature=0.7
                )
                if response: return response
            except Exception as e:
                logger.error(f"Error generating Groq AI response: {e}")

        if self.langchain_agent and self.langchain_agent.available:
            try:
                system_prompt = self._build_system_prompt()
                user_prompt = f"User message: {message}"
                return self.langchain_agent.generate_response(system_prompt=system_prompt, user_prompt=user_prompt)
            except Exception:
                pass
                
        # ---------------------------------------------------------
        # 4. FINAL FALLBACK (Dead-end rules)
        # ---------------------------------------------------------
        return self._generate_rule_based_response(message, current_url)
    
    def _build_system_prompt(self):
        """Build a system prompt for the AI model with context"""
        navigation_info = json.dumps(self.navigation_map, indent=2)
        help_info = json.dumps(self.help_topics, indent=2)
        
        report_prompt_part = ""
        if self.pdf_qa and self.pdf_qa.vector_store:
            report_prompt_part = """You can also answer questions about the content of an uploaded PDF or TXT report document. 
            If a user asks a question about a 'PDF', 'TXT', 'document', or 'report', assume they are referring to the uploaded file.
            """

        return f"""You are an AI assistant for a Malware Scanner web application. Your role is to help users navigate the website, 
        understand its features, and provide contextual help. Be concise, helpful, and security-focused in your responses.
        
        {report_prompt_part}
        
        The website has the following pages and navigation structure:
        {navigation_info}
        
        You can provide help on these topics:
        {help_info}
        
        When responding to users:
        1. If they ask about navigation, guide them to the appropriate page
        2. If they ask about features, explain them briefly and point to relevant documentation
        3. If they ask how to perform a task, provide step-by-step instructions
        4. If they ask about security concepts, explain them in simple terms
        5. Keep responses under 150 words and use bullet points when appropriate
        6. If you don't know the answer, say so and suggest where they might find the information
        
        Current user context:
        - URL: {self.context.get('current_url', 'Unknown')}
        - Page: {self.context.get('current_page', 'Unknown')}
        """
    
    def _generate_rule_based_response(self, message, current_url):
        """Generate a response based on rules when AI is not available
        
        Args:
            message: The user's message
            current_url: The current URL path
            
        Returns:
            str: The chatbot's response
        """
        message = message.lower()
        
        # Navigation questions
        if any(keyword in message for keyword in ["where", "find", "go to", "navigate", "how to get"]):
            if "api" in message or "key" in message:
                return "You can manage API keys by clicking on the 'API Keys' link in the navigation bar at the top of the page."
            elif "scan" in message:
                return "To start a new scan, click on the 'Scan' link in the navigation bar. There you can choose to scan a file or a website."
            elif "report" in message:
                return "You can view all your scan reports by clicking on the 'Reports' link in the navigation bar."
            elif "dashboard" in message or "home" in message:
                return "To go to the dashboard, click on the 'Dashboard' link in the navigation bar or the Malware Scanner logo."
            else:
                return "The main navigation links are at the top of the page: Dashboard, API Keys, Scan, and Reports. Which one are you looking for?"
        
        # Help topics
        elif any(keyword in message for keyword in ["how", "what is", "explain", "help with"]):
            if "api" in message or "key" in message:
                return self.help_topics["api_keys"]["content"]
            elif "scan" in message:
                return self.help_topics["scanning"]["content"]
            elif "report" in message:
                return self.help_topics["reports"]["content"]
            elif "ai" in message or "analysis" in message:
                return self.help_topics["ai_analysis"]["content"]
            else:
                return "I can help with setting up API keys, scanning files or websites, understanding reports, or using AI analysis features. What would you like to know more about?"
        
        # Current page context
        elif any(keyword in message for keyword in ["this page", "here", "current page"]):
            if current_url:
                page_info = self.navigation_map.get(current_url, None)
                if page_info:
                    return f"You're currently on the {page_info['name']} page. {page_info['description']}."
            return "I'm not sure which page you're currently on. Can you tell me what you're trying to do?"
        
        # Greeting
        elif any(keyword in message for keyword in ["hello", "hi", "hey", "greetings"]):
            return "Hello! I'm your Malware Scanner assistant. I can help you navigate the website, understand scan results, or learn how to use the scanner features. How can I assist you today?"
        
        # Default response
        else:
            return "I'm here to help with the Malware Scanner. You can ask me about navigating the website, setting up API keys, scanning files or websites, or understanding scan reports. What would you like to know?"