import socket
import requests
import json
from typing import Dict, Optional

class IPAnalyzer:
    """
    Module to resolve domain to IP and gather IP intelligence
    """
    
    def __init__(self, url):
        self.url = url
        self.domain = self.extract_domain(url)
        self.ip_address = None
        self.ip_info = {}
    
    def extract_domain(self, url):
        """Extract domain from full URL"""
        # Remove protocol
        if "://" in url:
            url = url.split("://")[1]
        # Remove path
        domain = url.split("/")[0]
        # Remove port if present
        domain = domain.split(":")[0]
        return domain
    
    def resolve_ip(self):
        """Resolve domain name to IP address using DNS lookup"""
        try:
            ip_address = socket.gethostbyname(self.domain)
            self.ip_address = ip_address
            print(f"✓ IP Address: {ip_address}")
            return ip_address
        except socket.gaierror as e:
            print(f"✗ DNS Resolution Failed: {e}")
            return None
        except Exception as e:
            print(f"✗ Error: {e}")
            return None
    
    def get_hostname(self):
        """Reverse DNS lookup - Get hostname from IP"""
        if not self.ip_address:
            return None
        try:
            hostname = socket.gethostbyaddr(self.ip_address)
            print(f"✓ Hostname: {hostname[0]}")
            return hostname[0]
        except socket.herror:
            print(f"✗ No hostname found for IP: {self.ip_address}")
            return None
        except Exception as e:
            print(f"✗ Error getting hostname: {e}")
            return None
    
    def get_ip_geolocation_free(self):
        """
        Get IP geolocation using free API (ip-api.com)
        No API key required - Good for educational projects
        """
        if not self.ip_address:
            print("✗ No IP address to lookup")
            return None
        
        try:
            # Free geolocation API
            api_url = f"http://ip-api.com/json/{self.ip_address}"
            response = requests.get(api_url, timeout=5)
            
            if response.status_code == 200:
                data = response.json()
                
                if data.get('status') == 'success':
                    self.ip_info = {
                        'country': data.get('country', 'Unknown'),
                        'country_code': data.get('countryCode', 'Unknown'),
                        'region': data.get('regionName', 'Unknown'),
                        'city': data.get('city', 'Unknown'),
                        'zip': data.get('zip', 'Unknown'),
                        'latitude': data.get('lat', 'Unknown'),
                        'longitude': data.get('lon', 'Unknown'),
                        'timezone': data.get('timezone', 'Unknown'),
                        'isp': data.get('isp', 'Unknown'),
                        'org': data.get('org', 'Unknown'),
                        'as': data.get('as', 'Unknown')
                    }
                    print(f"✓ Geolocation data retrieved successfully")
                    return self.ip_info
                else:
                    print(f"✗ Geolocation lookup failed: {data.get('message', 'Unknown error')}")
                    return None
            else:
                print(f"✗ API request failed with status code: {response.status_code}")
                return None
                
        except requests.exceptions.Timeout:
            print("✗ Geolocation request timed out")
            return None
        except Exception as e:
            print(f"✗ Error getting geolocation: {e}")
            return None
    
    def display_ip_info(self):
        """Display all gathered IP information in formatted manner"""
        if not self.ip_info:
            print("✗ No IP information available")
            return
        
        print(f"\n{'='*60}")
        print(f"IP GEOLOCATION INFORMATION")
        print(f"{'='*60}")
        print(f"IP Address:      {self.ip_address}")
        print(f"Country:         {self.ip_info.get('country', 'N/A')}")
        print(f"Country Code:    {self.ip_info.get('country_code', 'N/A')}")
        print(f"Region:          {self.ip_info.get('region', 'N/A')}")
        print(f"City:            {self.ip_info.get('city', 'N/A')}")
        print(f"Zip Code:        {self.ip_info.get('zip', 'N/A')}")
        print(f"Coordinates:     {self.ip_info.get('latitude', 'N/A')}, {self.ip_info.get('longitude', 'N/A')}")
        print(f"Timezone:        {self.ip_info.get('timezone', 'N/A')}")
        print(f"ISP:             {self.ip_info.get('isp', 'N/A')}")
        print(f"Organization:    {self.ip_info.get('org', 'N/A')}")
        print(f"AS Number:       {self.ip_info.get('as', 'N/A')}")
        print(f"{'='*60}\n")
    
    def analyze_ip(self):
        """Complete IP analysis workflow"""
        print(f"\n{'='*60}")
        print(f"IP ANALYSIS FOR: {self.url}")
        print(f"Domain: {self.domain}")
        print(f"{'='*60}\n")
        
        # Step 1: Resolve IP
        print("🔍 Step 1: DNS Resolution")
        self.resolve_ip()
        
        if self.ip_address:
            # Step 2: Reverse DNS
            print("\n🔍 Step 2: Reverse DNS Lookup")
            self.get_hostname()
            
            # Step 3: Geolocation
            print("\n🔍 Step 3: IP Geolocation Lookup")
            self.get_ip_geolocation_free()
            
            # Step 4: Display all info
            self.display_ip_info()
        else:
            print("\n✗ Cannot proceed - IP resolution failed")
        
        return self.ip_address, self.ip_info


# Interactive mode for user input
def interactive_mode():
    """Interactive mode allowing user to input URLs dynamically"""
    print("\n" + "="*60)
    print("🔒 IP ANALYZER - Interactive Mode")
    print("="*60)
    
    while True:
        print("\n📋 Menu:")
        print("1. Analyze a URL/Domain")
        print("2. Exit")
        
        choice = input("\nEnter your choice (1-2): ").strip()
        
        if choice == "1":
            url = input("\n🌐 Enter URL or domain to analyze: ").strip()
            
            if url:
                analyzer = IPAnalyzer(url)
                analyzer.analyze_ip()
            else:
                print("❌ Invalid input! Please enter a valid URL.")
        
        elif choice == "2":
            print("\n👋 Exiting IP Analyzer. Goodbye!")
            break
        
        else:
            print("❌ Invalid choice! Please enter 1 or 2.")
        
        # Separator for next analysis
        print("\n" + "-"*60)


# Test mode with predefined URLs (for testing only)
def test_mode():
    """Test mode with predefined URLs"""
    print("\n🧪 Running Test Mode...\n")
    
    test_urls = [
        "https://www.google.com",
        "https://github.com",
        "http://example.com"
    ]
    
    for test_url in test_urls:
        analyzer = IPAnalyzer(test_url)
        analyzer.analyze_ip()
        print("\n" + "="*60 + "\n")


# Main execution
if __name__ == "__main__":
    print("\n" + "="*60)
    print("🔒 URL & IP SECURITY ANALYZER - MODULE 2")
    print("="*60)
    print("\nSelect Mode:")
    print("1. Interactive Mode (User Input)")
    print("2. Test Mode (Predefined URLs)")
    
    mode = input("\nEnter mode (1-2): ").strip()
    
    if mode == "1":
        interactive_mode()
    elif mode == "2":
        test_mode()
    else:
        print("❌ Invalid choice! Running Interactive Mode by default...\n")
        interactive_mode()
