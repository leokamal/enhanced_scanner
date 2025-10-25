#!/usr/bin/env python3
"""
Enhanced Web Security Scanner
Passive reconnaissance + crawler + vulnerability checks (SQLi, XSS, Sensitive Info, Headers, etc.)

SECURITY WARNING: Run only on targets you own or are explicitly authorized to test.
You must supply --authorized when running or the script exits.

Dependencies:
  pip install requests beautifulsoup4 urllib3 colorama

Usage examples:
  python enhanced_scanner.py -t https://example.com -o report.json --authorized
  python enhanced_scanner.py -t https://example.com -o report.json --authorized --aggressive
  python enhanced_scanner.py -t https://example.com -o report.json --authorized --max-depth 3 --max-threads 15
"""

import argparse
import requests
from bs4 import BeautifulSoup
import urllib.parse
import re
import time
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Set, List, Dict, Tuple
from urllib.parse import urlparse, urljoin
import colorama
from datetime import datetime
import ssl
import socket
import os
import urllib3

# Suppress SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------- Configuration ----------
USER_AGENT = "EnhancedSecurityScanner/1.0"
HEADERS = {"User-Agent": USER_AGENT}
DEFAULT_TIMEOUT = 15

# Enhanced payloads for better detection
SQLI_PAYLOADS = [
    "'", 
    "1' OR '1'='1", 
    "' OR 1=1--", 
    "' UNION SELECT NULL--",
    "'; DROP TABLE users--",
    "' AND 1=1--",
    "' AND 1=2--"
]

XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>", 
    "javascript:alert('XSS')",
    "\"><script>alert('XSS')</script>",
    "<svg onload=alert('XSS')>"
]

# Enhanced sensitive patterns
SENSITIVE_PATTERNS = {
    'email': re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}'),
    'aws_key': re.compile(r'AKIA[0-9A-Z]{16}'),
    'private_key_block': re.compile(r'-----BEGIN (?:RSA|PRIVATE|EC|DSA) PRIVATE KEY-----'),
    'jwt_token': re.compile(r'eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]*'),
    'api_key': re.compile(r'(?:api[_-]?key|apikey|secret)[\s:=]+[\'"]?([A-Za-z0-9\-_]{16,})[\'"]?', re.IGNORECASE),
    'password_in_url': re.compile(r'password=([^&]+)', re.IGNORECASE),
    'credit_card': re.compile(r'\b(?:\d[ -]*?){13,16}\b')
}

COMMON_PATHS = [
    ".env", ".htpasswd", ".git/HEAD", ".git/config", "config.php.bak",
    "wp-config.php.bak", "backup.zip", "backup.tar.gz", "db.sql",
    "dump.sql", "readme.html", "server-status", "robots.txt", "sitemap.xml",
    "admin/", "phpinfo.php", "test/", "debug/", ".DS_Store"
]

# Security headers that should be present
SECURITY_HEADERS = [
    'content-security-policy',
    'strict-transport-security',
    'x-frame-options', 
    'x-content-type-options',
    'referrer-policy',
    'permissions-policy',
    'x-xss-protection'
]

# ---------- Utilities ----------
def normalize_root(target: str) -> str:
    """Normalize the target URL to root form."""
    if not target.startswith("http://") and not target.startswith("https://"):
        target = "https://" + target
    parsed = urlparse(target)
    root = f"{parsed.scheme}://{parsed.netloc}"
    return root.rstrip('/')

def normalize_url(url: str) -> str:
    """Normalize URL by removing fragment and query params (for dedupe)."""
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip('/')

def fetch(url: str, method: str = 'GET', timeout: int = DEFAULT_TIMEOUT, allow_redirects: bool = True):
    """HTTP request helper with error handling."""
    try:
        if method == 'GET':
            return requests.get(url, headers=HEADERS, timeout=timeout, allow_redirects=allow_redirects, verify=False)
        elif method == 'HEAD':
            return requests.head(url, headers=HEADERS, timeout=timeout, allow_redirects=allow_redirects, verify=False)
        elif method == 'OPTIONS':
            return requests.options(url, headers=HEADERS, timeout=timeout, verify=False)
        else:
            return None
    except requests.RequestException as e:
        return None

def get_tls_info(hostname: str, port: int = 443, timeout: int = 8):
    """Get TLS/SSL certificate information."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                
        return {
            'not_before': cert.get('notBefore'),
            'not_after': cert.get('notAfter'),
            'subject': dict(x[0] for x in cert.get('subject', [])),
            'issuer': dict(x[0] for x in cert.get('issuer', [])),
            'cipher': cipher,
            'expires_soon': is_cert_expiring_soon(cert.get('notAfter'))
        }
    except Exception as e:
        return {'error': str(e)}

def is_cert_expiring_soon(not_after: str) -> bool:
    """Check if certificate expires within 30 days."""
    try:
        expire_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
        days_until_expire = (expire_date - datetime.utcnow()).days
        return days_until_expire <= 30
    except:
        return False

# ---------- Scanner class ----------
class EnhancedWebSecurityScanner:
    def __init__(self, target_url: str, max_depth: int = 3, max_threads: int = 10, 
                 timeout: int = DEFAULT_TIMEOUT, aggressive: bool = False):
        colorama.init()
        self.root = normalize_root(target_url)
        self.max_depth = max_depth
        self.session = requests.Session()
        self.session.headers.update(HEADERS)
        self.visited: Set[str] = set()
        self.to_scan: List[str] = []
        self.vulns: List[Dict] = []
        self.timeout = timeout
        self.max_threads = max_threads
        self.aggressive = aggressive
        
        # Enhanced report structure
        self.report = {
            'target': self.root,
            'scan_config': {
                'max_depth': max_depth,
                'max_threads': max_threads,
                'aggressive_mode': aggressive,
                'timeout': timeout
            },
            'scan_date': datetime.utcnow().isoformat() + 'Z',
            'passive_recon': {},
            'discovered_urls': [],
            'vulnerabilities': {
                'critical': [],
                'high': [],
                'medium': [],
                'low': [],
                'info': []
            },
            'security_headers': {},
            'summary': {}
        }

    # ---------- Enhanced Crawler ----------
    def crawl(self, url: str, depth: int = 0):
        """Enhanced depth-limited crawler with forms detection."""
        if depth > self.max_depth:
            return
            
        normalized = normalize_url(url)
        if normalized in self.visited:
            return
            
        self.visited.add(normalized)
        
        try:
            response = self.session.get(url, timeout=self.timeout, verify=False, allow_redirects=True)
            if not response or response.status_code >= 400:
                return
                
            self.report['discovered_urls'].append({
                'url': url,
                'status_code': response.status_code,
                'content_type': response.headers.get('content-type', ''),
                'size': len(response.content)
            })
            
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Extract links
            for link in soup.find_all('a', href=True):
                href = link['href'].strip()
                full_url = urljoin(url, href)
                if full_url.startswith(self.root):
                    self.crawl(full_url.split('#')[0], depth + 1)
            
            # Extract forms for later analysis
            forms = soup.find_all('form')
            for form in forms:
                form_action = form.get('action', '')
                form_method = form.get('method', 'GET').upper()
                form_url = urljoin(url, form_action)
                
                if form_url.startswith(self.root):
                    self.analyze_form(form_url, form_method, form)
                    
        except Exception as e:
            return

    def analyze_form(self, url: str, method: str, form):
        """Analyze HTML forms for potential vulnerabilities."""
        inputs = form.find_all('input')
        form_data = {
            'url': url,
            'method': method,
            'inputs': []
        }
        
        for inp in inputs:
            input_info = {
                'name': inp.get('name', ''),
                'type': inp.get('type', 'text'),
                'value': inp.get('value', '')
            }
            form_data['inputs'].append(input_info)
            
            # Check for password fields without proper attributes
            if input_info['type'] == 'password':
                finding = {
                    'type': 'form_issue',
                    'severity': 'medium',
                    'url': url,
                    'description': 'Password field detected in form',
                    'evidence': 'Form contains password input field',
                    'recommendation': 'Ensure password transmission uses HTTPS and proper security headers'
                }
                self.add_vulnerability(finding)

    # ---------- Enhanced Passive Checks ----------
    def passive_checks(self):
        """Enhanced passive reconnaissance."""
        print(colorama.Fore.CYAN + "[*] Running enhanced passive reconnaissance..." + colorama.Style.RESET_ALL)
        
        # Robots.txt
        robots_url = self.root + "/robots.txt"
        robots_resp = fetch(robots_url)
        if robots_resp and robots_resp.status_code == 200:
            self.report['passive_recon']['robots_txt'] = {
                'content': robots_resp.text,
                'disallowed_paths': extract_disallowed_paths(robots_resp.text)
            }
        
        # Sitemap
        sitemap_url = self.root + "/sitemap.xml"
        sitemap_resp = fetch(sitemap_url)
        if sitemap_resp and sitemap_resp.status_code == 200:
            self.report['passive_recon']['sitemap'] = sitemap_resp.text[:1000] + "..." if len(sitemap_resp.text) > 1000 else sitemap_resp.text
        
        # Homepage analysis
        homepage_resp = fetch(self.root)
        if homepage_resp:
            self.analyze_headers(self.root, homepage_resp.headers)
            self.check_sensitive_info(self.root, homepage_resp.text)
        
        # TLS/SSL Analysis
        parsed = urlparse(self.root)
        tls_info = get_tls_info(parsed.hostname)
        self.report['passive_recon']['tls_info'] = tls_info
        
        # Check for TLS issues
        if 'error' not in tls_info:
            if tls_info.get('expires_soon'):
                finding = {
                    'type': 'tls_issue',
                    'severity': 'medium',
                    'url': self.root,
                    'description': 'SSL Certificate expires soon',
                    'evidence': f"Certificate expires: {tls_info.get('not_after')}",
                    'recommendation': 'Renew SSL certificate'
                }
                self.add_vulnerability(finding)

    def analyze_headers(self, url: str, headers):
        """Analyze security headers."""
        header_dict = {k.lower(): v for k, v in headers.items()}
        missing_headers = []
        
        for security_header in SECURITY_HEADERS:
            if security_header not in header_dict:
                missing_headers.append(security_header)
                
        self.report['security_headers'][url] = {
            'present': {h: header_dict[h] for h in SECURITY_HEADERS if h in header_dict},
            'missing': missing_headers
        }
        
        # Report missing security headers as vulnerabilities
        for missing in missing_headers:
            severity = 'high' if missing in ['strict-transport-security', 'content-security-policy'] else 'medium'
            finding = {
                'type': 'missing_header',
                'severity': severity,
                'url': url,
                'description': f'Missing security header: {missing}',
                'evidence': f'Header {missing} not found in response',
                'recommendation': f'Implement {missing} security header'
            }
            self.add_vulnerability(finding)

    # ---------- Enhanced Vulnerability Checks ----------
    def check_sensitive_info(self, url: str, content: str):
        """Enhanced sensitive information detection."""
        findings = []
        
        for pattern_name, pattern in SENSITIVE_PATTERNS.items():
            try:
                matches = pattern.findall(content)
                if matches:
                    # Sanitize matches (don't expose full sensitive data)
                    sanitized_matches = []
                    for match in matches:
                        if isinstance(match, tuple):
                            match = match[0]  # Take first group for regex with groups
                        if len(str(match)) > 50:
                            sanitized = str(match)[:20] + "..."
                        else:
                            sanitized = str(match)
                        sanitized_matches.append(sanitized)
                    
                    finding = {
                        'type': 'sensitive_data',
                        'severity': 'high' if pattern_name in ['aws_key', 'private_key_block', 'api_key'] else 'medium',
                        'url': url,
                        'description': f'Potential {pattern_name} exposure',
                        'evidence': f'Found {len(matches)} instances of {pattern_name}',
                        'examples': sanitized_matches[:3],
                        'recommendation': 'Remove sensitive information from public content'
                    }
                    self.add_vulnerability(finding)
                    
            except re.error:
                continue

    def check_sql_injection(self, url: str):
        """Enhanced SQL injection testing."""
        parsed = urlparse(url)
        query_params = urllib.parse.parse_qs(parsed.query)
        
        if not query_params:
            return
            
        for param, values in query_params.items():
            original_value = values[0] if values else ''
            
            for payload in SQLI_PAYLOADS:
                test_params = query_params.copy()
                test_params[param] = payload
                new_query = urllib.parse.urlencode(test_params, doseq=True)
                test_url = urllib.parse.urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path, 
                    parsed.params, new_query, parsed.fragment
                ))
                
                try:
                    response = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if not response:
                        continue
                        
                    response_text = response.text.lower()
                    
                    # Enhanced error detection
                    error_indicators = [
                        'sql syntax', 'mysql', 'oracle', 'postgresql',
                        'microsoft odbc', 'odbc driver', 'syntax error',
                        'unclosed quotation', 'unterminated quoted string'
                    ]
                    
                    if any(indicator in response_text for indicator in error_indicators):
                        finding = {
                            'type': 'sql_injection',
                            'severity': 'high',
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'description': 'Potential SQL Injection vulnerability',
                            'evidence': f'Database error detected with payload: {payload}',
                            'recommendation': 'Implement parameterized queries and input validation'
                        }
                        self.add_vulnerability(finding)
                        return  # One finding per parameter is enough
                        
                except Exception:
                    continue

    def check_xss(self, url: str):
        """Enhanced XSS testing."""
        parsed = urlparse(url)
        query_params = urllib.parse.parse_qs(parsed.query)
        
        if not query_params:
            return
            
        for param, values in query_params.items():
            original_value = values[0] if values else ''
            
            for payload in XSS_PAYLOADS:
                test_params = query_params.copy()
                test_params[param] = payload
                new_query = urllib.parse.urlencode(test_params, doseq=True)
                test_url = urllib.parse.urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    parsed.params, new_query, parsed.fragment
                ))
                
                try:
                    response = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if not response:
                        continue
                    
                    # Check if payload is reflected in response
                    if payload in response.text:
                        finding = {
                            'type': 'xss',
                            'severity': 'high',
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'description': 'Potential Cross-Site Scripting (XSS) vulnerability',
                            'evidence': f'Payload reflected in response: {payload[:50]}...',
                            'recommendation': 'Implement proper output encoding and input validation'
                        }
                        self.add_vulnerability(finding)
                        return
                        
                except Exception:
                    continue

    # ---------- Common Paths Probing ----------
    def probe_common_paths(self):
        """Probe for common sensitive files and directories."""
        print(colorama.Fore.CYAN + "[*] Probing common paths..." + colorama.Style.RESET_ALL)
        
        results = []
        for path in COMMON_PATHS:
            full_url = self.root.rstrip('/') + '/' + path.lstrip('/')
            response = fetch(full_url, method='HEAD')
            
            status = getattr(response, 'status_code', 'Timeout/Error')
            results.append({
                'path': full_url,
                'status': status,
                'exists': status == 200
            })
            
            # If file exists and we can access it, check for sensitive info
            if status == 200:
                finding = {
                    'type': 'exposed_file',
                    'severity': 'medium' if any(x in path for x in ['.git', '.env', 'config']) else 'low',
                    'url': full_url,
                    'description': f'Sensitive file/directory exposed: {path}',
                    'evidence': f'HTTP Status: {status}',
                    'recommendation': f'Restrict access to {path}'
                }
                self.add_vulnerability(finding)
                
                # Fetch and analyze content for sensitive files
                if any(x in path for x in ['.env', 'config', '.htpasswd']):
                    content_response = fetch(full_url, method='GET')
                    if content_response and content_response.text:
                        self.check_sensitive_info(full_url, content_response.text)
            
            time.sleep(0.1)  # Be polite
        
        self.report['passive_recon']['common_paths'] = results

    def add_vulnerability(self, finding: Dict):
        """Add vulnerability to appropriate severity category."""
        severity = finding.get('severity', 'info')
        self.vulns.append(finding)
        self.report['vulnerabilities'][severity].append(finding)

    # ---------- Main Scanner Orchestrator ----------
    def run(self):
        """Execute the complete security scan."""
        print(colorama.Fore.GREEN + f"[+] Starting security scan for: {self.root}" + colorama.Style.RESET_ALL)
        
        # Phase 1: Passive Reconnaissance
        self.passive_checks()
        
        # Phase 2: Common Paths Probing
        self.probe_common_paths()
        
        # Phase 3: Crawling
        print(colorama.Fore.CYAN + f"[*] Crawling website (max depth: {self.max_depth})..." + colorama.Style.RESET_ALL)
        self.crawl(self.root)
        
        # Prepare URLs for scanning
        urls_to_scan = list(self.visited)
        if self.root not in urls_to_scan:
            urls_to_scan.insert(0, self.root)
        
        print(colorama.Fore.CYAN + f"[*] Testing {len(urls_to_scan)} URLs with {self.max_threads} threads..." + colorama.Style.RESET_ALL)
        
        # Phase 4: Active Scanning
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            futures = [executor.submit(self.scan_single_url, url) for url in urls_to_scan]
            
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    continue
        
        # Generate final summary
        self.generate_summary()
        
        print(colorama.Fore.GREEN + "[+] Scan completed!" + colorama.Style.RESET_ALL)
        return self.report

    def scan_single_url(self, url: str):
        """Scan a single URL for vulnerabilities."""
        try:
            response = self.session.get(url, timeout=self.timeout, verify=False)
            if not response:
                return
                
            # Check for sensitive information
            self.check_sensitive_info(url, response.text)
            
            # Analyze security headers
            self.analyze_headers(url, response.headers)
            
            # Run active tests if aggressive mode enabled
            if self.aggressive:
                self.check_sql_injection(url)
                self.check_xss(url)
                
            time.sleep(0.1)  # Rate limiting
            
        except Exception as e:
            return

    def generate_summary(self):
        """Generate scan summary statistics."""
        vuln_counts = {severity: len(vulns) for severity, vulns in self.report['vulnerabilities'].items()}
        total_vulns = sum(vuln_counts.values())
        
        self.report['summary'] = {
            'target': self.root,
            'scan_date': datetime.utcnow().isoformat() + 'Z',
            'urls_discovered': len(self.report['discovered_urls']),
            'urls_tested': len(self.visited),
            'vulnerability_counts': vuln_counts,
            'total_vulnerabilities': total_vulns,
            'risk_level': self.calculate_risk_level(vuln_counts)
        }

    def calculate_risk_level(self, vuln_counts: Dict) -> str:
        """Calculate overall risk level based on vulnerabilities."""
        if vuln_counts.get('critical', 0) > 0:
            return 'CRITICAL'
        elif vuln_counts.get('high', 0) > 0:
            return 'HIGH'
        elif vuln_counts.get('medium', 0) > 2:
            return 'MEDIUM'
        elif vuln_counts.get('medium', 0) > 0 or vuln_counts.get('low', 0) > 3:
            return 'LOW'
        else:
            return 'INFO'

# ---------- Helper Functions ----------
def extract_disallowed_paths(robots_content: str) -> List[str]:
    """Extract disallowed paths from robots.txt."""
    disallowed = []
    for line in robots_content.split('\n'):
        line = line.strip()
        if line.lower().startswith('disallow:'):
            path = line.split(':', 1)[1].strip()
            if path:
                disallowed.append(path)
    return disallowed

def print_colored_report(report: Dict):
    """Print a color-coded vulnerability report."""
    print("\n" + "="*60)
    print(colorama.Fore.YELLOW + "SECURITY SCAN REPORT" + colorama.Style.RESET_ALL)
    print("="*60)
    
    summary = report.get('summary', {})
    print(f"Target: {summary.get('target', 'N/A')}")
    print(f"Scan Date: {summary.get('scan_date', 'N/A')}")
    print(f"URLs Discovered: {summary.get('urls_discovered', 0)}")
    print(f"URLs Tested: {summary.get('urls_tested', 0)}")
    print(f"Overall Risk: {colorama.Fore.RED if summary.get('risk_level') in ['HIGH','CRITICAL'] else colorama.Fore.YELLOW}{summary.get('risk_level', 'UNKNOWN')}{colorama.Style.RESET_ALL}")
    
    vuln_counts = summary.get('vulnerability_counts', {})
    print(f"\nVulnerabilities Found:")
    for severity in ['critical', 'high', 'medium', 'low', 'info']:
        count = vuln_counts.get(severity, 0)
        color = colorama.Fore.RED if severity in ['critical', 'high'] else colorama.Fore.YELLOW if severity == 'medium' else colorama.Fore.BLUE
        print(f"  {severity.upper()}: {color}{count}{colorama.Style.RESET_ALL}")
    
    # Print vulnerability details
    for severity in ['critical', 'high', 'medium', 'low', 'info']:
        vulns = report['vulnerabilities'].get(severity, [])
        if vulns:
            print(f"\n{severity.upper()} SEVERITY FINDINGS:")
            print("-" * 40)
            for i, vuln in enumerate(vulns, 1):
                print(f"{i}. {vuln.get('type', 'Unknown')} - {vuln.get('description', 'No description')}")
                print(f"   URL: {vuln.get('url', 'N/A')}")
                if vuln.get('parameter'):
                    print(f"   Parameter: {vuln['parameter']}")
                print(f"   Evidence: {vuln.get('evidence', 'N/A')}")
                print()

def save_html_report(report: Dict, filename: str):
    """Save an HTML version of the report."""
    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Security Scan Report - {report['summary']['target']}</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 20px; }}
            .critical {{ color: #ff0000; font-weight: bold; }}
            .high {{ color: #ff6600; font-weight: bold; }}
            .medium {{ color: #ffaa00; }}
            .low {{ color: #00aa00; }}
            .info {{ color: #0066cc; }}
            .vuln {{ border: 1px solid #ccc; padding: 10px; margin: 10px 0; }}
            .summary {{ background: #f5f5f5; padding: 15px; }}
        </style>
    </head>
    <body>
        <h1>Security Scan Report</h1>
        <div class="summary">
            <h2>Scan Summary</h2>
            <p><strong>Target:</strong> {report['summary']['target']}</p>
            <p><strong>Scan Date:</strong> {report['summary']['scan_date']}</p>
            <p><strong>Risk Level:</strong> <span class="{report['summary']['risk_level'].lower()}">{report['summary']['risk_level']}</span></p>
            <p><strong>Total Vulnerabilities:</strong> {report['summary']['total_vulnerabilities']}</p>
        </div>
        
        <h2>Vulnerability Details</h2>
    """
    
    for severity in ['critical', 'high', 'medium', 'low', 'info']:
        vulns = report['vulnerabilities'][severity]
        if vulns:
            html_content += f'<h3 class="{severity}">{severity.upper()} Severity ({len(vulns)})</h3>'
            for vuln in vulns:
                html_content += f"""
                <div class="vuln">
                    <h4>{vuln['type']} - {vuln['description']}</h4>
                    <p><strong>URL:</strong> {vuln['url']}</p>
                    <p><strong>Evidence:</strong> {vuln.get('evidence', 'N/A')}</p>
                    <p><strong>Recommendation:</strong> {vuln.get('recommendation', 'N/A')}</p>
                </div>
                """
    
    html_content += "</body></html>"
    
    with open(filename, 'w', encoding='utf-8') as f:
        f.write(html_content)

# ---------- Main Function ----------
def main():
    parser = argparse.ArgumentParser(
        description="Enhanced Web Security Scanner for Engineering Studies",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python enhanced_scanner.py -t https://example.com -o report.json --authorized
  python enhanced_scanner.py -t example.com -o scan_results.json --authorized --aggressive
  python enhanced_scanner.py -t https://test.com -o results.html --authorized --max-depth 3 --max-threads 15 --html
        """
    )
    
    parser.add_argument('-t', '--target', required=True, help='Target URL or domain')
    parser.add_argument('-o', '--output', required=True, help='Output filename')
    parser.add_argument('--max-depth', type=int, default=2, help='Maximum crawl depth')
    parser.add_argument('--max-threads', type=int, default=10, help='Maximum concurrent threads')
    parser.add_argument('--timeout', type=int, default=DEFAULT_TIMEOUT, help='HTTP timeout in seconds')
    parser.add_argument('--aggressive', action='store_true', help='Enable active vulnerability testing')
    parser.add_argument('--authorized', action='store_true', help='Confirm authorization to scan')
    parser.add_argument('--html', action='store_true', help='Generate HTML report in addition to JSON')
    
    args = parser.parse_args()

    if not args.authorized:
        print(colorama.Fore.RED + "ERROR: You must specify --authorized to run this scanner." + colorama.Style.RESET_ALL)
        print("This tool should only be used on websites you own or have explicit permission to test.")
        sys.exit(1)

    # Initialize and run scanner
    scanner = EnhancedWebSecurityScanner(
        target_url=args.target,
        max_depth=args.max_depth,
        max_threads=args.max_threads,
        timeout=args.timeout,
        aggressive=args.aggressive
    )
    
    report = scanner.run()
    
    # Save JSON report
    try:
        with open(args.output, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(colorama.Fore.GREEN + f"\n[+] JSON report saved to: {args.output}" + colorama.Style.RESET_ALL)
    except Exception as e:
        print(colorama.Fore.RED + f"\n[!] Failed to save JSON report: {e}" + colorama.Style.RESET_ALL)
    
    # Save HTML report if requested
    if args.html:
        html_filename = args.output.replace('.json', '.html')
        try:
            save_html_report(report, html_filename)
            print(colorama.Fore.GREEN + f"[+] HTML report saved to: {html_filename}" + colorama.Style.RESET_ALL)
        except Exception as e:
            print(colorama.Fore.RED + f"[!] Failed to save HTML report: {e}" + colorama.Style.RESET_ALL)
    
    # Print colored summary to console
    print_colored_report(report)

if __name__ == '__main__':
    main()