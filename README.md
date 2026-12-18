# Phishing URL Checker

A lightweight Python command-line tool that analyzes URLs using heuristic scoring to detect potential phishing links.

## Features
* **IP Address Detection:** Flags URLs using raw IP addresses instead of domain names.
* **URL Structure Analysis:** Checks for excessive length, `@` symbol redirects, and multiple subdomains.
* **Keyword & Security Checks:** Scans for common phishing terms (e.g., `login`, `verify`, `banking`) and missing `HTTPS` encryption.
* **Risk Scoring:** Outputs a clear risk level (`LOW RISK`, `SUSPICIOUS`, or `HIGH RISK`) along with triggered warnings.

## Requirements
* Python 3.x (uses only built-in libraries: `re` and `urllib.parse`)

## How to Run
1. Clone or download this repository:
   ```bash
   git clone https://github.com
   cd phishing-url-checker.
   ```
2. Run the script:
   ```bash
   python checker.py
   ```
3. Enter any URL when prompted to see its risk score.
