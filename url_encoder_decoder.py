import urllib.parse
import base64
import html
import re

class URLEncoderDecoder:
    """
    Module to detect, decode, and encode URLs with various encoding formats
    """
    
    def __init__(self, url):
        self.url = url
        self.detected_encodings = []
    
    def detect_url_encoding(self):
        """Detect if URL has percent encoding (like %20, %3A)"""
        if re.search(r'%[0-9A-Fa-f]{2}', self.url):
            self.detected_encodings.append("URL/Percent Encoding")
            return True
        return False
    
    def detect_base64_encoding(self):
        """Detect if URL contains Base64 encoded parts"""
        # Base64 pattern: alphanumeric + / + = padding
        base64_pattern = r'[A-Za-z0-9+/]{4,}={0,2}'
        if re.search(base64_pattern, self.url):
            self.detected_encodings.append("Possible Base64 Encoding")
            return True
        return False
    
    def detect_html_entities(self):
        """Detect HTML entity encoding (like &amp; &#x20;)"""
        if re.search(r'&[a-zA-Z]+;|&#[0-9]+;|&#x[0-9A-Fa-f]+;', self.url):
            self.detected_encodings.append("HTML Entity Encoding")
            return True
        return False
    
    def decode_url_encoding(self):
        """Decode percent-encoded URL"""
        try:
            decoded = urllib.parse.unquote(self.url)
            return decoded
        except Exception as e:
            return f"Error decoding URL: {e}"
    
    def decode_base64(self, encoded_string):
        """Decode Base64 encoded string"""
        try:
            decoded_bytes = base64.b64decode(encoded_string)
            decoded_string = decoded_bytes.decode('utf-8')
            return decoded_string
        except Exception as e:
            return f"Error decoding Base64: {e}"
    
    def decode_html_entities(self):
        """Decode HTML entities"""
        try:
            decoded = html.unescape(self.url)
            return decoded
        except Exception as e:
            return f"Error decoding HTML: {e}"
    
    def encode_to_url(self, text):
        """Encode text to URL/percent encoding"""
        return urllib.parse.quote(text)
    
    def encode_to_base64(self, text):
        """Encode text to Base64"""
        encoded_bytes = base64.b64encode(text.encode('utf-8'))
        return encoded_bytes.decode('utf-8')
    
    def encode_to_html_entities(self, text):
        """Encode text to HTML entities"""
        return html.escape(text)
    
    def analyze_url(self):
        """Complete analysis of URL encodings"""
        print(f"\n{'='*60}")
        print(f"Analyzing URL: {self.url}")
        print(f"{'='*60}\n")
        
        # Detection phase
        print("🔍 ENCODING DETECTION:")
        self.detect_url_encoding()
        self.detect_base64_encoding()
        self.detect_html_entities()
        
        if self.detected_encodings:
            for encoding in self.detected_encodings:
                print(f"  ✓ Detected: {encoding}")
        else:
            print("  ✗ No encoding detected - URL appears clean")
        
        # Decoding phase
        print("\n📝 DECODING RESULTS:")
        
        if "URL/Percent Encoding" in self.detected_encodings:
            decoded_url = self.decode_url_encoding()
            print(f"  URL Decoded: {decoded_url}")
        
        if "HTML Entity Encoding" in self.detected_encodings:
            decoded_html = self.decode_html_entities()
            print(f"  HTML Decoded: {decoded_html}")
        
        print(f"\n{'='*60}\n")
        
        return self.detected_encodings


# Test the module
#if __name__ == "__main__":
    # Test with sample URLs
 #   test_urls = [
  #      "https://example.com/search?q=hello%20world",
   #     "https://example.com/page?data=SGVsbG8gV29ybGQ=",
    #    "https://example.com/special?text=hello&amp;goodbye"
    #]
    
    #for test_url in test_urls:
     #   analyzer = URLEncoderDecoder(test_url)
      #  analyzer.analyze_url() 

def interactive_mode():
    """Interactive mode for user input"""
    print("\n" + "="*60)
    print("URL ENCODING ANALYZER - Interactive Mode")
    print("="*60)
    
    while True:
        print("\nOptions:")
        print("1. Analyze a URL")
        print("2. Encode a URL")
        print("3. Exit")
        
        choice = input("\nEnter your choice (1-3): ")
        
        if choice == "1":
            url = input("Enter URL to analyze: ")
            analyzer = URLEncoderDecoder(url)
            analyzer.analyze_url()
        
        elif choice == "2":
            text = input("Enter text to encode: ")
            print("\nChoose encoding format:")
            print("1. URL/Percent Encoding")
            print("2. Base64 Encoding")
            print("3. HTML Entity Encoding")
            
            enc_choice = input("Enter choice (1-3): ")
            encoder = URLEncoderDecoder(text)
            
            if enc_choice == "1":
                print(f"\nEncoded: {encoder.encode_to_url(text)}")
            elif enc_choice == "2":
                print(f"\nEncoded: {encoder.encode_to_base64(text)}")
            elif enc_choice == "3":
                print(f"\nEncoded: {encoder.encode_to_html_entities(text)}")
        
        elif choice == "3":
            print("Exiting... Goodbye!")
            break

if __name__ == "__main__":
    interactive_mode()
