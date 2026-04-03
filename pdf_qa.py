import os
import tempfile
from typing import List, Dict, Any, Optional
from pathlib import Path
import faiss
from langchain_community.document_loaders import PyPDFLoader, TextLoader
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_community.vectorstores import FAISS
from langchain_core.embeddings import Embeddings
from langchain_core.vectorstores import VectorStore
from langchain_google_genai import GoogleGenerativeAIEmbeddings
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from langchain_core.runnables import RunnablePassthrough
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.prompts import PromptTemplate
from langchain_google_genai import ChatGoogleGenerativeAI
from dotenv import load_dotenv
import json
from groq_client import GroqClient

# Load environment variables
load_dotenv()

class PDFQA:
    def __init__(self, model_name: str = "gemini-2.5-pro", temperature: float = 0.1, google_api_key: str = None, groq_client: GroqClient = None):
        """Initialize the PDFQA system with Groq API for text processing and Gemini for embeddings.
        
        Args:
            model_name: Name of the LLM model to use (default: "gemini-2.5-pro", kept for embeddings)
            temperature: Temperature parameter for the LLM (default: 0.1)
            google_api_key: The Google API key to use for embeddings
            groq_client: GroqClient instance for text processing (preferred for PDF QA)
        """
        self.model_name = model_name
        self.temperature = temperature
        self.google_api_key = google_api_key
        self.groq_client = groq_client
        self.vector_store = None
        self.embeddings = None
        self.llm = None  # Keep for fallback
        self.qa_chain = None
        self.document_content = None  # For text-based processing when embeddings fail
        
        # Initialize Groq client if not provided
        if self.groq_client is None:
            try:
                self.groq_client = GroqClient()
                if self.groq_client.available:
                    print("✅ GroqClient initialized successfully for PDF QA")
                else:
                    print("⚠️ GroqClient not available, will use Gemini fallback")
            except Exception as e:
                print(f"⚠️ Could not initialize GroqClient: {e}")
                self.groq_client = None
        
        self._initialize_components()
    
    def _initialize_components(self):
        """Initialize the required components (embeddings, LLM, etc.)"""
        # Try to initialize embeddings, but handle quota exceeded gracefully
        try:
            self.embeddings = GoogleGenerativeAIEmbeddings(model="models/embedding-001", google_api_key=self.google_api_key)
            print("✅ Gemini embeddings initialized successfully")
        except Exception as e:
            print(f"⚠️ Gemini embeddings failed: {e}")
            if "quota" in str(e).lower() or "429" in str(e):
                print("⚠️ Gemini quota exceeded - Report processing will use text-based approach with Groq")
            self.embeddings = None
        
        # Initialize LLM (fallback only)
        try:
            self.llm = ChatGoogleGenerativeAI(
                model=self.model_name,
                temperature=self.temperature,
                google_api_key=self.google_api_key,
                convert_system_message_to_human=True
            )
            # Set up the QA chain
            self._setup_qa_chain()
        except Exception as e:
            print(f"⚠️ Gemini LLM initialization failed: {e}")
            self.llm = None
            self.qa_chain = None
    
    def _setup_qa_chain(self):
        """Set up the QA chain with appropriate prompt and parser"""
        # Define the prompt template
        template = """You are a helpful AI assistant that answers questions about security reports.
        The user's question may explicitly mention the filename of the report. If they do, they are referring to the generic context provided below. DO NOT search the context for the literal string of the filename. Instead, summarize or extract information from the actual content.
        Use the following pieces of context to answer the question at the end. 
        If you don't find the answer in the text, explicitly acknowledge this, and fluidly transition to using your deep general cybersecurity knowledge to answer the question anyway.
        
        Context: {context}
        
        Question: {question}
        
        Answer:"""
        
        self.qa_prompt = PromptTemplate(
            template=template,
            input_variables=["context", "question"]
        )
        
        # Set up the QA chain
        self.qa_chain = (
            {"context": self._format_docs, "question": RunnablePassthrough()}
            | self.qa_prompt
            | self.llm
            | StrOutputParser()
        )
    
    def _format_docs(self, docs):
        """Format the documents for the QA chain"""
        return "\n\n".join(doc.page_content for doc in docs)
    
    def process_report(self, file_path: str) -> None:
        """Process a report file (PDF or TXT) and create a vector store from its contents.
        
        Args:
            file_path: Path to the report file to process
        """
        # Load the document based on extension
        ext = file_path.lower().split('.')[-1]
        self.current_filename = os.path.basename(file_path)
        
        if ext == 'pdf':
            loader = PyPDFLoader(file_path)
        elif ext == 'txt':
            loader = TextLoader(file_path, encoding='utf-8')
        else:
            print(f"⚠️ Unsupported file type: {ext}")
            return
            
        pages = loader.load()
        
        # Split the document into chunks
        text_splitter = RecursiveCharacterTextSplitter(
            chunk_size=1000,
            chunk_overlap=200,
            length_function=len,
        )
        chunks = text_splitter.split_documents(pages)
        
        # Store the document content for text-based processing
        self.document_content = "\n\n".join([chunk.page_content for chunk in chunks])
        
        # Try to create embeddings vector store if available
        if self.embeddings:
            try:
                self.vector_store = FAISS.from_documents(chunks, self.embeddings)
                print("✅ Vector store created with embeddings")
            except Exception as e:
                print(f"⚠️ Failed to create vector store: {e}")
                if "quota" in str(e).lower() or "429" in str(e):
                    print("⚠️ Embeddings quota exceeded - using text-based approach")
                self.vector_store = None
        else:
            print("ℹ️ No embeddings available - using text-based approach")
            self.vector_store = None
    
    def query(self, question: str, k: int = 4) -> str:
        """Query the report content with a question using Groq API (preferred) or Gemini fallback.
        
        Args:
            question: The question to ask about the report content
            k: Number of document chunks to retrieve (default: 4)
            
        Returns:
            str: The answer to the question
        """
        # Check if we have any document content
        if not hasattr(self, 'document_content') and not self.vector_store:
            return "No document has been processed yet. Please process a report first."
        
        # Get document context
        if self.vector_store:
            # Use vector store for similarity search (preferred)
            docs = self.vector_store.similarity_search(question, k=k)
            context = "\n\n".join(doc.page_content for doc in docs)
        elif hasattr(self, 'document_content'):
            # Use full document content when embeddings not available
            context = self.document_content
            # Truncate if too long to fit in context window
            if len(context) > 8000:  # Conservative limit for context
                context = context[:8000] + "\n\n[Document truncated due to length]\n"
        else:
            return "No document content available for query."
        
        # Use Groq API if available (preferred for PDF QA)
        if self.groq_client and self.groq_client.available:
            try:
                response = self.groq_client.analyze_pdf_content(
                    content=context,
                    question=question,
                    model="llama-3.1-8b-instant",  # Use available model
                    filename=getattr(self, 'current_filename', 'Unknown')
                )
                
                if response:
                    return response
                else:
                    print("⚠️ No response from Groq API, falling back to Gemini")
                    # Fall back to Gemini
                    if self.qa_chain:
                        return self.qa_chain.invoke({
                            "context": docs,
                            "question": question
                        })
                    else:
                        return "Error: Both Groq and Gemini APIs are unavailable for report analysis."
                        
            except Exception as e:
                print(f"⚠️ Error with Groq report analysis: {e}")
                # Fall back to Gemini
                if self.qa_chain:
                    response = self.qa_chain.invoke({
                        "context": docs,
                        "question": question
                    })
                    return response
                else:
                    return f"Error: Report analysis failed with both APIs. Groq error: {e}"
        
        # Fall back to original Gemini-based QA chain
        elif self.qa_chain:
            try:
                response = self.qa_chain.invoke({
                    "context": docs,
                    "question": question
                })
                return response
            except Exception as e:
                return f"Error: Gemini report analysis failed: {e}"
        else:
            return "Error: No AI service is available for report analysis. Please check your API keys."
    
    def save_vector_store(self, path: str) -> None:
        """Save the vector store to disk.
        
        Args:
            path: Path to save the vector store
        """
        if self.vector_store:
            self.vector_store.save_local(path)
    
    def load_vector_store(self, path: str) -> None:
        """Load a vector store from disk.
        
        Args:
            path: Path to the saved vector store
        """
        if os.path.exists(path):
            self.vector_store = FAISS.load_local(path, self.embeddings, allow_dangerous_deserialization=True)


def main():
    # Example usage
    pdf_qa = PDFQA()
    
    # Process a report
    report_path = input("Enter the path to the report file (PDF or TXT): ")
    if os.path.exists(report_path):
        print("Processing report...")
        pdf_qa.process_report(report_path)
        print("Report processed successfully!")
        
        # Save the vector store for future use
        save_dir = os.path.join(os.path.dirname(report_path), "vector_store")
        os.makedirs(save_dir, exist_ok=True)
        pdf_qa.save_vector_store(save_dir)
        print(f"Vector store saved to {save_dir}")
        
        # Interactive Q&A
        print("\nYou can now ask questions about the report. Type 'exit' to quit.")
        while True:
            question = input("\nYour question: ")
            if question.lower() == 'exit':
                break
                
            answer = pdf_qa.query(question)
            print("\nAnswer:", answer)
    else:
        print(f"Error: File not found at {report_path}")


if __name__ == "__main__":
    main()
