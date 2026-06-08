import os
import sys
from dotenv import load_dotenv
from url_encoder_decoder import URLEncoderDecoder
from ip_analyzer import IPAnalyzer
from phishing_detector import PhishingDetector

# Load environment variables
load_dotenv()

class URLSecurityAnalyzer:
    """
    Complete URL and IP Security Analyzer
    Integrates URL encoding/decoding, IP analysis, and phishing detection
    """
    
    def __init__(self, virustotal_api_key=None):
        self.vt_api_key = virustotal_api_key
        self.current_url = None
        self.current_ip = None
    
    def display_banner(self):
        """Display application banner"""
        print("\n" + "="*70)
        print(" " * 15 + "🔒 URL & IP SECURITY ANALYZER 🔒")
        print(" " * 10 + "With Encoding & Phishing Detection")
        print("="*70)
        print("\n📌 Features:")
        print("   • URL Encoding Detection & Conversion")
        print("   • IP Resolution & Geolocation")
        print("   • Phishing Heuristics Analysis")
        print("   • VirusTotal Threat Intelligence")
        print("\n" + "="*70 + "\n")
    
    def main_menu(self):
        """Display main menu"""
        print("\n" + "="*70)
        print("MAIN MENU")
        print("="*70)
        print("\n1. 🔍 Complete URL Analysis (All Modules)")
        print("2. 🔤 URL Encoding/Decoding Only")
        print("3. 🌐 IP & Geolocation Analysis Only")
        print("4. 🛡️  Phishing Detection Only")
        print("5. 🔑 Set/Change VirusTotal API Key")
        print("6. ❌ Exit")
        print("\n" + "="*70)
    
    def complete_analysis(self, url):
        """
        Run complete analysis using all modules
        This is the main feature - comprehensive security check
        """
        self.current_url = url
        
        print("\n" + "="*70)
        print("🔒 RUNNING COMPLETE SECURITY ANALYSIS")
        print("="*70)
        print(f"\nTarget URL: {url}\n")
        
        # =============== MODULE 1: URL ENCODING ANALYSIS ===============
        print("\n" + "▶"*35)
        print("MODULE 1: URL ENCODING ANALYSIS")
        print("▶"*35)
        
        encoder_decoder = URLEncoderDecoder(url)
        encoder_decoder.analyze_url()
        
        # =============== MODULE 2: IP & GEOLOCATION ANALYSIS ===============
        print("\n" + "▶"*35)
        print("MODULE 2: IP & GEOLOCATION ANALYSIS")
        print("▶"*35)
        
        ip_analyzer = IPAnalyzer(url)
        ip_address, ip_info = ip_analyzer.analyze_ip()
        
        if ip_address:
            self.current_ip = ip_address
        
        # =============== MODULE 3: PHISHING DETECTION ===============
        print("\n" + "▶"*35)
        print("MODULE 3: PHISHING & THREAT DETECTION")
        print("▶"*35)
        
        phishing_detector = PhishingDetector(url, virustotal_api_key=self.vt_api_key)
        analysis_result = phishing_detector.analyze_phishing(ip_address=self.current_ip)
        
        # =============== FINAL VERDICT ===============
        self.display_final_verdict(analysis_result)
        
        return analysis_result
    
    def display_final_verdict(self, analysis_result):
        """Display consolidated final verdict"""
        print("\n" + "="*70)
        print("🎯 FINAL SECURITY VERDICT")
        print("="*70)
        
        risk_level = analysis_result['risk_level']
        score = analysis_result['score']
        
        # Determine verdict symbol
        if "HIGH RISK" in risk_level:
            symbol = "🚨"
            recommendation = "⚠️  RECOMMENDATION: DO NOT VISIT THIS URL"
        elif "MEDIUM RISK" in risk_level:
            symbol = "⚠️"
            recommendation = "⚠️  RECOMMENDATION: Exercise caution"
        elif "LOW RISK" in risk_level:
            symbol = "ℹ️"
            recommendation = "ℹ️  RECOMMENDATION: Minor concerns, but generally safe"
        else:
            symbol = "✅"
            recommendation = "✅ RECOMMENDATION: URL appears safe"
        
        print(f"\n{symbol} Risk Level: {risk_level}")
        print(f"{symbol} Security Score: {score}/100")
        print(f"\n{recommendation}")
        
        # Summary of key findings
        if analysis_result['flags']:
            print(f"\n📋 Key Security Concerns ({len(analysis_result['flags'])}):")
            for i, flag in enumerate(analysis_result['flags'][:5], 1):  # Show top 5
                print(f"   {i}. {flag}")
        
        print("\n" + "="*70 + "\n")
    
    def encoding_only_mode(self):
        """Run only URL encoding/decoding module"""
        print("\n" + "="*70)
        print("🔤 URL ENCODING/DECODING MODULE")
        print("="*70)
        
        print("\nOptions:")
        print("1. Analyze & Decode a URL")
        print("2. Encode a URL/Text")
        
        choice = input("\nEnter choice (1-2): ").strip()
        
        if choice == "1":
            url = input("\n🌐 Enter URL to analyze: ").strip()
            if url:
                encoder_decoder = URLEncoderDecoder(url)
                encoder_decoder.analyze_url()
        
        elif choice == "2":
            text = input("\n📝 Enter text to encode: ").strip()
            if text:
                print("\nChoose encoding format:")
                print("1. URL/Percent Encoding")
                print("2. Base64 Encoding")
                print("3. HTML Entity Encoding")
                
                enc_choice = input("\nEnter choice (1-3): ").strip()
                encoder = URLEncoderDecoder(text)
                
                if enc_choice == "1":
                    result = encoder.encode_to_url(text)
                    print(f"\n✓ URL Encoded: {result}")
                elif enc_choice == "2":
                    result = encoder.encode_to_base64(text)
                    print(f"\n✓ Base64 Encoded: {result}")
                elif enc_choice == "3":
                    result = encoder.encode_to_html_entities(text)
                    print(f"\n✓ HTML Encoded: {result}")
    
    def ip_only_mode(self):
        """Run only IP analysis module"""
        print("\n" + "="*70)
        print("🌐 IP & GEOLOCATION ANALYSIS MODULE")
        print("="*70)
        
        url = input("\n🌐 Enter URL or domain: ").strip()
        
        if url:
            ip_analyzer = IPAnalyzer(url)
            ip_address, ip_info = ip_analyzer.analyze_ip()
            
            if ip_address:
                self.current_ip = ip_address
    
    def phishing_only_mode(self):
        """Run only phishing detection module"""
        print("\n" + "="*70)
        print("🛡️  PHISHING DETECTION MODULE")
        print("="*70)
        
        url = input("\n🌐 Enter URL to check: ").strip()
        ip = input("🌐 Enter associated IP (optional, press Enter to skip): ").strip()
        
        if url:
            phishing_detector = PhishingDetector(url, virustotal_api_key=self.vt_api_key)
            phishing_detector.analyze_phishing(ip_address=ip if ip else None)
    
    def set_api_key(self):
        """Set or change VirusTotal API key"""
        print("\n" + "="*70)
        print("🔑 VIRUSTOTAL API KEY CONFIGURATION")
        print("="*70)
        
        if self.vt_api_key:
            print(f"\nCurrent API Key: {self.vt_api_key[:10]}...{self.vt_api_key[-5:]}")
            change = input("\nDo you want to change it? (y/n): ").strip().lower()
            if change != 'y':
                return
        
        print("\n📌 Get your free API key from: https://www.virustotal.com/")
        new_key = input("\n🔑 Enter VirusTotal API Key (or press Enter to skip): ").strip()
        
        if new_key:
            self.vt_api_key = new_key
            print("\n✅ API Key updated successfully!")
        else:
            print("\n⚠️  No API key set. VirusTotal features will be disabled.")
    
    def run(self):
        """Main application loop"""
        self.display_banner()
        
        # Initial API key setup
       # print("🔑 VirusTotal API Key Setup (Optional but Recommended)")
       # print("   Get free API key from: https://www.virustotal.com/\n")
       # api_key = input("Enter API Key (or press Enter to skip): ").strip()
       # 
       # if api_key:
        #    self.vt_api_key = api_key
         #   print("✅ API Key configured!\n")
       # else:
        #    print("⚠️  Running without VirusTotal integration\n")
        
        # Main loop
        while True:
            self.main_menu()
            choice = input("\nEnter your choice (1-6): ").strip()
            
            if choice == "1":
                # Complete Analysis
                url = input("\n🌐 Enter URL for complete security analysis: ").strip()
                if url:
                    self.complete_analysis(url)
                else:
                    print("❌ Invalid URL!")
            
            elif choice == "2":
                # Encoding/Decoding only
                self.encoding_only_mode()
            
            elif choice == "3":
                # IP Analysis only
                self.ip_only_mode()
            
            elif choice == "4":
                # Phishing Detection only
                self.phishing_only_mode()
            
            elif choice == "5":
                # Set API Key
                self.set_api_key()
            
            elif choice == "6":
                # Exit
                print("\n" + "="*70)
                print("👋 Thank you for using URL & IP Security Analyzer!")
                print("   Stay safe online! 🔒")
                print("="*70 + "\n")
                sys.exit(0)
            
            else:
                print("\n❌ Invalid choice! Please enter 1-6.")
            
            # Pause before showing menu again
            input("\n▶ Press Enter to continue...")


# Entry point
if __name__ == "__main__":
    print("\n🚀 Starting URL & IP Security Analyzer...")
    
    try:
        
        VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
        
        analyzer = URLSecurityAnalyzer(virustotal_api_key=VIRUSTOTAL_API_KEY)
        analyzer.run()
    except KeyboardInterrupt:
        print("\n\n⚠️  Application interrupted by user.")
        print("👋 Goodbye!\n")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Fatal Error: {e}")
        print("Please report this issue.\n")
        sys.exit(1)

