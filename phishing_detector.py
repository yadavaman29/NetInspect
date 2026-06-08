import re
import requests
import json
from urllib.parse import urlparse

class PhishingDetector:
    """
    Module to detect phishing URLs using heuristic-based analysis
    and VirusTotal API for IP/URL reputation checking
    """
    
    def __init__(self, url, virustotal_api_key=None):
        self.url = url
        self.parsed_url = urlparse(url)
        self.domain = self.parsed_url.netloc
        self.suspicious_score = 0
        self.max_score = 100
        self.threat_flags = []
        self.heuristic_results = {}
        self.vt_api_key = virustotal_api_key
    
    # ================== VIRUSTOTAL INTEGRATION ==================
    
    def check_url_virustotal(self):
        """Check URL reputation using VirusTotal API"""
        if not self.vt_api_key:
            return {
                'status': 'NO_API_KEY',
                'message': 'VirusTotal API key not provided'
            }
        
        try:
            # VirusTotal URL scan endpoint
            import base64
            url_id = base64.urlsafe_b64encode(self.url.encode()).decode().strip("=")
            
            headers = {
                "x-apikey": self.vt_api_key
            }
            
            vt_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            
            print(f"🔍 Checking URL with VirusTotal...")
            response = requests.get(vt_url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                harmless = stats.get('harmless', 0)
                undetected = stats.get('undetected', 0)
                
                total_scans = malicious + suspicious + harmless + undetected
                
                # Scoring based on detections
                if malicious > 0:
                    self.suspicious_score += 40
                    self.threat_flags.append(f"🚨 VirusTotal: {malicious}/{total_scans} engines flagged as MALICIOUS")
                
                if suspicious > 0:
                    self.suspicious_score += 20
                    self.threat_flags.append(f"⚠️ VirusTotal: {suspicious}/{total_scans} engines flagged as SUSPICIOUS")
                
                return {
                    'status': 'ANALYZED',
                    'malicious': malicious,
                    'suspicious': suspicious,
                    'harmless': harmless,
                    'undetected': undetected,
                    'total_scans': total_scans,
                    'verdict': 'MALICIOUS' if malicious > 0 else ('SUSPICIOUS' if suspicious > 0 else 'CLEAN')
                }
            
            elif response.status_code == 404:
                # URL not in database, submit for scanning
                print(f"⚠️  URL not in VirusTotal database")
                return {
                    'status': 'NOT_FOUND',
                    'message': 'URL not analyzed yet by VirusTotal'
                }
            
            else:
                print(f"⚠️  VirusTotal API returned status: {response.status_code}")
                return {
                    'status': 'ERROR',
                    'message': f'API error: {response.status_code}'
                }
        
        except Exception as e:
            print(f"✗ Error checking VirusTotal: {e}")
            return {
                'status': 'ERROR',
                'message': str(e)
            }
    
    def check_ip_virustotal(self, ip_address):
        """Check IP reputation using VirusTotal API"""
        if not self.vt_api_key:
            return {
                'status': 'NO_API_KEY',
                'message': 'VirusTotal API key not provided'
            }
        
        try:
            headers = {
                "x-apikey": self.vt_api_key
            }
            
            vt_url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
            
            print(f"🔍 Checking IP {ip_address} with VirusTotal...")
            response = requests.get(vt_url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                harmless = stats.get('harmless', 0)
                undetected = stats.get('undetected', 0)
                
                total_scans = malicious + suspicious + harmless + undetected
                
                # Scoring
                if malicious > 0:
                    self.suspicious_score += 40
                    self.threat_flags.append(f"🚨 VirusTotal IP: {malicious}/{total_scans} engines flagged as MALICIOUS")
                
                if suspicious > 0:
                    self.suspicious_score += 20
                    self.threat_flags.append(f"⚠️ VirusTotal IP: {suspicious}/{total_scans} engines flagged as SUSPICIOUS")
                
                return {
                    'status': 'ANALYZED',
                    'ip': ip_address,
                    'malicious': malicious,
                    'suspicious': suspicious,
                    'harmless': harmless,
                    'undetected': undetected,
                    'total_scans': total_scans,
                    'verdict': 'MALICIOUS' if malicious > 0 else ('SUSPICIOUS' if suspicious > 0 else 'CLEAN')
                }
            
            else:
                return {
                    'status': 'ERROR',
                    'message': f'API error: {response.status_code}'
                }
        
        except Exception as e:
            print(f"✗ Error checking IP on VirusTotal: {e}")
            return {
                'status': 'ERROR',
                'message': str(e)
            }
    
    def display_virustotal_results(self, url_result, ip_result=None):
        """Display VirusTotal scan results"""
        print(f"\n{'='*60}")
        print(f"🛡️  VIRUSTOTAL THREAT INTELLIGENCE")
        print(f"{'='*60}\n")
        
        # URL Results
        print(f"URL Reputation Check:")
        if url_result['status'] == 'ANALYZED':
            verdict = url_result['verdict']
            symbol = '🚨' if verdict == 'MALICIOUS' else ('⚠️' if verdict == 'SUSPICIOUS' else '✓')
            
            print(f"  {symbol} Verdict: {verdict}")
            print(f"  Malicious: {url_result['malicious']}/{url_result['total_scans']}")
            print(f"  Suspicious: {url_result['suspicious']}/{url_result['total_scans']}")
            print(f"  Harmless: {url_result['harmless']}/{url_result['total_scans']}")
            print(f"  Undetected: {url_result['undetected']}/{url_result['total_scans']}")
        elif url_result['status'] == 'NOT_FOUND':
            print(f"  ℹ️  {url_result['message']}")
        elif url_result['status'] == 'NO_API_KEY':
            print(f"  ⚠️  {url_result['message']}")
        else:
            print(f"  ✗ {url_result.get('message', 'Unknown error')}")
        
        # IP Results (if provided)
        if ip_result:
            print(f"\nIP Reputation Check:")
            if ip_result['status'] == 'ANALYZED':
                verdict = ip_result['verdict']
                symbol = '🚨' if verdict == 'MALICIOUS' else ('⚠️' if verdict == 'SUSPICIOUS' else '✓')
                
                print(f"  {symbol} Verdict: {verdict}")
                print(f"  IP: {ip_result['ip']}")
                print(f"  Malicious: {ip_result['malicious']}/{ip_result['total_scans']}")
                print(f"  Suspicious: {ip_result['suspicious']}/{ip_result['total_scans']}")
                print(f"  Harmless: {ip_result['harmless']}/{ip_result['total_scans']}")
            else:
                print(f"  ✗ {ip_result.get('message', 'Unknown error')}")
        
        print(f"\n{'='*60}\n")
    
    # ================== URL HEURISTIC CHECKS ==================
    
    def check_url_length(self):
        """Check if URL length is suspicious"""
        length = len(self.url)
        
        if length > 75:
            self.suspicious_score += 20
            self.threat_flags.append(f"Extremely long URL ({length} chars)")
            result = "SUSPICIOUS"
        elif length > 54:
            self.suspicious_score += 10
            self.threat_flags.append(f"Long URL ({length} chars)")
            result = "WARNING"
        else:
            result = "SAFE"
        
        self.heuristic_results['URL Length'] = {
            'value': length,
            'status': result
        }
        return result
    
    def check_ip_in_url(self):
        """Check if IP address is used instead of domain name"""
        ip_pattern = re.compile(r'(\d{1,3}\.){3}\d{1,3}')
        
        if ip_pattern.search(self.domain):
            self.suspicious_score += 25
            self.threat_flags.append("IP address used instead of domain name")
            result = "HIGH RISK"
        else:
            result = "SAFE"
        
        self.heuristic_results['IP in URL'] = {
            'status': result
        }
        return result
    
    def check_at_symbol(self):
        """Check for @ symbol in URL"""
        if '@' in self.url:
            self.suspicious_score += 20
            self.threat_flags.append("@ symbol found in URL")
            result = "SUSPICIOUS"
        else:
            result = "SAFE"
        
        self.heuristic_results['@ Symbol'] = {
            'status': result
        }
        return result
    
    def check_double_slash(self):
        """Check for double slash (//) after protocol"""
        url_without_protocol = self.url.split('://')[-1]
        
        if '//' in url_without_protocol:
            self.suspicious_score += 15
            self.threat_flags.append("Double slash (//) found in URL path")
            result = "SUSPICIOUS"
        else:
            result = "SAFE"
        
        self.heuristic_results['Double Slash'] = {
            'status': result
        }
        return result
    
    def check_subdomain_depth(self):
        """Check number of subdomains"""
        dot_count = self.domain.count('.')
        
        if dot_count > 3:
            self.suspicious_score += 15
            self.threat_flags.append(f"Too many subdomains ({dot_count} dots)")
            result = "SUSPICIOUS"
        elif dot_count > 2:
            self.suspicious_score += 5
            result = "WARNING"
        else:
            result = "SAFE"
        
        self.heuristic_results['Subdomain Depth'] = {
            'value': dot_count,
            'status': result
        }
        return result
    
    def check_https_protocol(self):
        """Check if URL uses HTTPS"""
        if self.parsed_url.scheme == 'https':
            result = "SECURE"
        elif self.parsed_url.scheme == 'http':
            self.suspicious_score += 10
            self.threat_flags.append("No HTTPS - Insecure connection")
            result = "INSECURE"
        else:
            self.suspicious_score += 15
            result = "UNKNOWN PROTOCOL"
        
        self.heuristic_results['HTTPS Protocol'] = {
            'protocol': self.parsed_url.scheme,
            'status': result
        }
        return result
    
    def check_suspicious_keywords(self):
        """Check for common phishing keywords"""
        suspicious_words = [
            'login', 'signin', 'verify', 'account', 'update', 
            'secure', 'banking', 'confirm', 'suspended', 'limited',
            'paypal', 'amazon', 'apple', 'microsoft', 'ebay',
            'password', 'credential', 'security', 'urgent'
        ]
        
        found_keywords = []
        url_lower = self.url.lower()
        
        for keyword in suspicious_words:
            if keyword in url_lower:
                found_keywords.append(keyword)
        
        if len(found_keywords) >= 3:
            self.suspicious_score += 20
            self.threat_flags.append(f"Multiple suspicious keywords: {', '.join(found_keywords[:3])}")
            result = "HIGH RISK"
        elif len(found_keywords) >= 1:
            self.suspicious_score += 10
            result = "WARNING"
        else:
            result = "SAFE"
        
        self.heuristic_results['Suspicious Keywords'] = {
            'found': found_keywords if found_keywords else None,
            'count': len(found_keywords),
            'status': result
        }
        return result
    
    def check_special_characters(self):
        """Check for excessive special characters"""
        special_chars = re.findall(r'[-_]', self.url)
        count = len(special_chars)
        
        if count > 5:
            self.suspicious_score += 10
            self.threat_flags.append(f"Excessive special characters ({count})")
            result = "SUSPICIOUS"
        else:
            result = "SAFE"
        
        self.heuristic_results['Special Characters'] = {
            'count': count,
            'status': result
        }
        return result
    
    # ================== ANALYSIS & REPORTING ==================
    
    def calculate_risk_level(self):
        """Calculate overall risk level"""
        if self.suspicious_score >= 60:
            return "HIGH RISK - Likely Phishing/Malicious"
        elif self.suspicious_score >= 30:
            return "MEDIUM RISK - Suspicious"
        elif self.suspicious_score >= 10:
            return "LOW RISK - Minor warnings"
        else:
            return "SAFE - No major threats detected"
    
    def display_heuristic_results(self):
        """Display detailed heuristic analysis results"""
        print(f"\n{'='*60}")
        print(f"PHISHING HEURISTIC ANALYSIS")
        print(f"{'='*60}\n")
        
        for check_name, details in self.heuristic_results.items():
            status = details.get('status', 'N/A')
            
            if status in ['HIGH RISK', 'SUSPICIOUS', 'INSECURE']:
                status_symbol = '🚨'
            elif status in ['WARNING']:
                status_symbol = '⚠️'
            else:
                status_symbol = '✓'
            
            print(f"{status_symbol} {check_name}:")
            
            for key, value in details.items():
                if key != 'status' and value is not None:
                    print(f"   {key.capitalize()}: {value}")
            
            print(f"   Status: {status}\n")
    
    def display_threat_summary(self):
        """Display threat summary and final verdict"""
        risk_level = self.calculate_risk_level()
        
        print(f"\n{'='*60}")
        print(f"THREAT ASSESSMENT SUMMARY")
        print(f"{'='*60}\n")
        print(f"URL: {self.url}\n")
        print(f"Suspicious Score: {self.suspicious_score}/{self.max_score}")
        print(f"Risk Level: {risk_level}\n")
        
        if self.threat_flags:
            print(f"⚠️  Threat Flags Detected:")
            for i, flag in enumerate(self.threat_flags, 1):
                print(f"   {i}. {flag}")
        else:
            print(f"✓ No major threat flags detected")
        
        print(f"\n{'='*60}\n")
    
    def analyze_phishing(self, ip_address=None):
        """Complete phishing detection and VirusTotal reputation analysis"""
        print(f"\n{'='*60}")
        print(f"COMPREHENSIVE SECURITY ANALYSIS")
        print(f"{'='*60}\n")
        print(f"Analyzing URL: {self.url}\n")
        
        # Step 1: VirusTotal Reputation Check
        print("🔍 Step 1: VirusTotal Threat Intelligence Check")
        url_vt_result = self.check_url_virustotal()
        ip_vt_result = None
        if ip_address and self.vt_api_key:
            ip_vt_result = self.check_ip_virustotal(ip_address)
        self.display_virustotal_results(url_vt_result, ip_vt_result)
        
        # Step 2: URL Heuristic Checks
        print("🔍 Step 2: URL Heuristic Analysis")
        self.check_url_length()
        self.check_ip_in_url()
        self.check_at_symbol()
        self.check_double_slash()
        self.check_subdomain_depth()
        self.check_https_protocol()
        self.check_suspicious_keywords()
        self.check_special_characters()
        
        # Display results
        self.display_heuristic_results()
        self.display_threat_summary()
        
        return {
            'score': self.suspicious_score,
            'risk_level': self.calculate_risk_level(),
            'flags': self.threat_flags,
            'heuristics': self.heuristic_results,
            'virustotal_url': url_vt_result,
            'virustotal_ip': ip_vt_result
        }


# Interactive mode
def interactive_mode():
    """Interactive mode for phishing detection"""
    print("\n" + "="*60)
    print("🛡️  PHISHING DETECTOR WITH VIRUSTOTAL")
    print("="*60)
    
    # Get API key once
    api_key = input("\n🔑 Enter your VirusTotal API key (or press Enter to skip): ").strip()
    if not api_key:
        print("⚠️  Running without VirusTotal integration")
    
    while True:
        print("\n📋 Menu:")
        print("1. Analyze URL for Phishing")
        print("2. Change API Key")
        print("3. Exit")
        
        choice = input("\nEnter your choice (1-3): ").strip()
        
        if choice == "1":
            url = input("\n🌐 Enter URL to analyze: ").strip()
            ip = input("🌐 Enter associated IP (optional, press Enter to skip): ").strip()
            
            if url:
                detector = PhishingDetector(url, virustotal_api_key=api_key if api_key else None)
                detector.analyze_phishing(ip_address=ip if ip else None)
            else:
                print("❌ Invalid input! Please enter a valid URL.")
        
        elif choice == "2":
            api_key = input("\n🔑 Enter new VirusTotal API key: ").strip()
            print("✓ API key updated")
        
        elif choice == "3":
            print("\n👋 Exiting Phishing Detector. Stay safe!")
            break
        
        else:
            print("❌ Invalid choice! Please enter 1-3.")
        
        print("\n" + "-"*60)


# Test mode
def test_mode():
    """Test mode with sample URLs"""
    print("\n🧪 Running Test Mode...\n")
    
    api_key = input("🔑 Enter your VirusTotal API key for testing: ").strip()
    
    test_data = [
        ("https://www.google.com", None),
        ("http://malicious-example.com", None),
    ]
    
    for test_url, test_ip in test_data:
        detector = PhishingDetector(test_url, virustotal_api_key=api_key)
        detector.analyze_phishing(ip_address=test_ip)
        print("\n" + "="*60 + "\n")


# Main execution
if __name__ == "__main__":
    print("\n" + "="*60)
    print("🛡️  URL & IP SECURITY ANALYZER - MODULE 3")
    print("🌐 With VirusTotal Integration")
    print("="*60)
    print("\nSelect Mode:")
    print("1. Interactive Mode (User Input)")
    print("2. Test Mode (Sample URLs)")
    
    mode = input("\nEnter mode (1-2): ").strip()
    
    if mode == "1":
        interactive_mode()
    elif mode == "2":
        test_mode()
    else:
        print("❌ Invalid choice! Running Interactive Mode by default...\n")
        interactive_mode()
