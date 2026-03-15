from colorama import Fore, Style
import time

def banner():
    print(Fore.RED + """
██    ██ ██    ██ ██      ███    ██ ██   ██ ██    ██ ███    ██ ████████
██    ██ ██    ██ ██      ████   ██ ██   ██ ██    ██ ████   ██    ██
██    ██ ██    ██ ██      ██ ██  ██ ███████ ██    ██ ██ ██  ██    ██
 ██  ██  ██    ██ ██      ██  ██ ██ ██   ██ ██    ██ ██  ██ ██    ██
  ████    ██████  ███████ ██   ████ ██   ██  ██████  ██   ████    ██
    """ + Style.RESET_ALL)

    print(Fore.GREEN + " Automated Web Vulnerability Scanner\n")
    time.sleep(1)

banner()
import requests
from bs4 import BeautifulSoup
import sys

SQL_PAYLOADS = [
    "' OR 1=1--",
    "' OR '1'='1"
]
XSS_PAYLOADS = ["<script>alert('XSS')</script>"]

def get_forms(url):
    soup = BeautifulSoup(requests.get(url).content, "html.parser")
    return soup.find_all("form")

def get_form_details(form):
    details = {}
    action = form.attrs.get("action")
    method = form.attrs.get("method", "get").lower()
    inputs = []
    for input_tag in form.find_all("input"):
        input_type = input_tag.attrs.get("type", "text")
        input_name = input_tag.attrs.get("name")
        inputs.append({"type": input_type, "name": input_name})
    details["action"] = action
    details["method"] = method
    details["inputs"] = inputs
    return details

def submit_form(form_details, url, value):
    target_url = url + form_details["action"]
    data = {}
    for input in form_details["inputs"]:
        if input["type"] == "text":
            data[input["name"]] = value
    if form_details["method"] == "post":
        return requests.post(target_url, data=data)
    else:
        return requests.get(target_url, params=data)

def scan_sql_injection(url):
    forms = get_forms(url)
    print(f"[+] Detected {len(forms)} forms on {url}")
    for form in forms:
        details = get_form_details(form)
        for payload in SQL_PAYLOADS:
            res = submit_form(details, url, payload)
            if "sql" in res.text.lower():
                print("[!] SQL Injection vulnerability detected!")
                return

def scan_xss(url):
    forms = get_forms(url)
    for form in forms:
        details = get_form_details(form)
        for payload in XSS_PAYLOADS:
            res = submit_form(details, url, payload)
            if payload in res.text:
                print("[!] XSS vulnerability detected!")
                return

def check_security_headers(url):
    res = requests.get(url)
    headers = res.headers
    important_headers = [
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-XSS-Protection",
        "Strict-Transport-Security"
    ]
    for header in important_headers:
        if header not in headers:
            print(f"[!] Missing Security Header: {header}")
            
import nmap

def port_scan(target):
    print("\n[*] Starting Port Scan...\n")
    
    nm = nmap.PortScanner()
    nm.scan(target, '1-1024')
    
    for host in nm.all_hosts():
        print("Host:", host)
        
        for proto in nm[host].all_protocols():
            ports = nm[host][proto].keys()
            
            for port in ports:
                print(f"[+] Port {port} is open")           

def save_report(result):
    with open("scan_report.txt", "w") as f:
        f.write(result)

    print("[+] Report saved as scan_report.txt")
    
def main():
    if len(sys.argv) != 2:
        print("Usage: python3 vulnhunter.py http://example.com")
        return

    url = sys.argv[1]

    print("\n--- VulnHunter Scan Started ---\n")

    # Extract domain for port scan
    target = url.replace("http://","").replace("https://","").split("/")[0]

    port_scan(target)

    scan_sql_injection(url)
    scan_xss(url)
    check_security_headers(url)

    print("\n--- Scan Completed ---")

if __name__ == "__main__":
    main()
