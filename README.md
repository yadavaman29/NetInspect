# URL & IP Security Analyzer

A comprehensive Python-based command-line tool designed to perform security analysis on URLs and IP addresses. It integrates multiple functionalities including URL encoding detection, IP geolocation, and phishing heuristic analysis with VirusTotal threat intelligence.

## Features

1. **URL Encoding & Decoding**
   - Detects URL/percent encoding, Base64, and HTML entity encoding.
   - Encodes and decodes URLs and text dynamically.

2. **IP & Geolocation Analysis**
   - Resolves domains to IP addresses.
   - Retrieves geographic information (Country, Region, City, Coordinates, ISP, etc.) using a free geolocation API.
   - Performs reverse DNS lookups.

3. **Phishing Detection & Threat Intelligence**
   - Conducts heuristic checks on URLs (e.g., suspicious length, IP in URL, excessive subdomains, suspicious keywords).
   - Integrates with the **VirusTotal API** for real-time URL and IP reputation checking.
   - Calculates an overall risk score and provides a security verdict.

## Prerequisites

- Python 3.7+
- Optional: A free API key from [VirusTotal](https://www.virustotal.com/) for enhanced threat intelligence.

## Installation

1. **Clone the repository:**
   ```bash
   git clone <your-repository-url>
   cd security-analyzer-tool
   ```

2. **Set up a virtual environment (Recommended):**
   ```bash
   python -m venv venv
   # On Windows
   venv\Scripts\activate
   # On macOS/Linux
   source venv/bin/activate
   ```

3. **Install the dependencies:**
   ```bash
   pip install -r requirement.txt
   ```

4. **Configure your API Key:**
   - Copy the example environment file:
     ```bash
     cp .env.example .env
     ```
   - Open `.env` and add your VirusTotal API key:
     ```env
     VIRUSTOTAL_API_KEY=your_actual_api_key_here
     ```

## Usage

Run the main analyzer application from the terminal:

```bash
python main.py
```

The interactive CLI will prompt you with a Main Menu where you can choose to:
- Run a **Complete URL Analysis** using all modules.
- Run the **URL Encoding/Decoding Module** independently.
- Run the **IP & Geolocation Analysis Module** independently.
- Run the **Phishing Detection Module** independently.
- Set or change your VirusTotal API Key at runtime.

## Project Structure

- `main.py`: The entry point and main controller of the CLI application.
- `url_encoder_decoder.py`: Module handling all text and URL encoding/decoding operations.
- `ip_analyzer.py`: Module responsible for DNS resolution and geolocation lookups.
- `phishing_detector.py`: Module containing phishing heuristics and VirusTotal integration logic.
- `requirement.txt`: Project Python dependencies.
- `.env.example`: Template for environment variables.

## Disclaimer

This tool is intended for educational and defensive security analysis purposes only.
