import os
import re
from datetime import datetime, timedelta
from exa_py import Exa

def get_exa_client(api_key):
    """Initialize and return Exa client."""
    if not api_key:
        return None
    return Exa(api_key)

def search_news(query: str, api_key: str):
    """
    Search for news articles using the Exa API.
    
    Args:
        query (str): The search query.
        api_key (str): The Exa API key.
        
    Returns:
        list: A list of result objects from Exa.
    """
    try:
        exa = get_exa_client(api_key)
        if not exa:
            print("⚠️ Exa API key missing.")
            return []

        today = datetime.now()
        start_date = today - timedelta(days=3)
        end_of_day = today.replace(hour=23, minute=59, second=59, microsecond=999999)

        search_results = exa.search_and_contents(
            query,
            num_results=10,
            start_published_date=start_date.strftime('%Y-%m-%d'),
            end_published_date=end_of_day.strftime('%Y-%m-%d'),
            text=True
        )
        return search_results.results
    except Exception as e:
        print(f"❌ Error searching news: {e}")
        return []

def format_news_item(item):
    """
    Format a single news item for display.
    
    Args:
        item: The Exa result item.
        
    Returns:
        dict: Formatted news item dictionary.
    """
    try:
        headline = item.title
        summary_text = 'No summary available.'
        
        if item.text:
            # Clean text
            text = re.sub(r'https?://\S+|www\.\S+', '', item.text)  # Remove URLs
            text = re.sub(r'<.*?>', '', text)  # Remove HTML tags
            text = re.sub(r'\[(.*?)\]\(.*?\)', r'\1', text) # Keep text from markdown links
            text = re.sub(r'[^a-zA-Z0-9\s.,]', '', text) # Remove special characters except .,
            text = re.sub(r'\s+', ' ', text).strip() # Normalize whitespace

            # Take the first two sentences
            sentences = text.split('.')
            summary_buffer = ''
            if len(sentences) > 1:
                summary_buffer = sentences[0].strip() + '. ' + sentences[1].strip() + '.'
            elif sentences:
                summary_buffer = sentences[0].strip() + '.'

            # Limit word count
            words = summary_buffer.split()
            if len(words) > 50:
                summary_text = ' '.join(words[:50]) + '...'
            elif len(words) >= 5: # Only use if it has meaningful content
                summary_text = summary_buffer

        source_name = 'Unknown'
        if item.url:
            try:
                # Extract domain name
                from urllib.parse import urlparse
                domain = urlparse(item.url).netloc
                source_name = domain.replace('www.', '')
            except:
                source_name = item.url

        date = 'Recent'
        if hasattr(item, 'published_date') and item.published_date:
            try:
                # Try handling ISO format
                if 'T' in item.published_date:
                    date_obj = datetime.fromisoformat(item.published_date.replace('Z', '+00:00'))
                    date = date_obj.strftime('%d %B %Y')
                else:
                    date_obj = datetime.strptime(item.published_date, '%Y-%m-%d')
                    date = date_obj.strftime('%d %B %Y')
            except:
                date = item.published_date

        return {
            'headline': headline,
            'summary': summary_text,
            'source': item.url,
            'source_name': source_name,
            'date': date
        }
    except Exception as e:
        print(f"⚠️ Error formatting news item: {e}")
        return {
            'headline': 'Error formatting item',
            'summary': 'Could not process this news item.',
            'source': '#',
            'source_name': 'System',
            'date': 'N/A'
        }
