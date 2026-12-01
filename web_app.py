#!/usr/bin/env python3
"""Local browser interface for the private-network mini scanner."""

import json
import ipaddress
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

HOST, PORT = "127.0.0.1", 8765
PORT_HINTS = {
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 1433: "Microsoft SQL Server (possible)",
    1521: "Oracle Database (possible)", 3306: "MySQL or MariaDB (possible)",
    3389: "Remote Desktop (RDP)", 5432: "PostgreSQL (possible)", 5900: "VNC (possible)",
    6379: "Redis (possible)", 8000: "HTTP development server (possible)",
    8080: "HTTP alternate / development server (possible)", 8443: "HTTPS alternate (possible)",
    9000: "Web service (possible)", 9200: "Elasticsearch API (possible)", 27017: "MongoDB (possible)",
}
WEB_SIGNATURES = {
    "nginx": "Nginx", "apache": "Apache HTTP Server", "microsoft-iis": "Microsoft IIS",
    "cloudflare": "Cloudflare", "envoy": "Envoy", "lighttpd": "Lighttpd",
    "gunicorn": "Gunicorn", "uvicorn": "Uvicorn", "php": "PHP", "asp.net": "ASP.NET",
    "express": "Express", "next.js": "Next.js", "nextjs": "Next.js", "wordpress": "WordPress",
    "drupal": "Drupal", "joomla": "Joomla", "ghost": "Ghost CMS (possible)",
    "django": "Django (possible)", "rails": "Ruby on Rails (possible)", "spring": "Spring (possible)",
}
SECURITY_HEADERS = {
    "Strict-Transport-Security": "Encourages browsers to use HTTPS.",
    "Content-Security-Policy": "Helps limit which content a browser can load.",
    "X-Content-Type-Options": "Helps prevent content-type guessing.",
    "X-Frame-Options": "Helps prevent another site from framing this page.",
}
DEFAULT_PORTS = "22,80,443,3306,5432,8080,8443"
PROFILES = {
    "quick": [80, 443, 8080, 8443],
    "default": [int(p) for p in DEFAULT_PORTS.split(",")],
    "extended": [21,22,25,53,80,110,143,443,445,1433,1521,3306,3389,5432,5900,6379,8000,8080,8443,9000,9200,27017],
}


def resolve_private(host):
    try:
        answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve target: {exc}") from exc
    addresses = sorted({entry[4][0] for entry in answers})
    if not addresses:
        raise ValueError("No IP addresses found for target.")
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
        if not (ip.is_private or ip.is_loopback or ip.is_link_local):
            raise ValueError(f"Public address {ip} is not allowed.")
    return addresses


def parse_ports(value):
    try:
        ports = sorted({int(part.strip()) for part in value.split(",")})
    except ValueError as exc:
        raise ValueError("Enter comma-separated port numbers, such as 80,443,8080.") from exc
    if not ports or len(ports) > 50 or any(port < 1 or port > 65535 for port in ports):
        raise ValueError("Enter 1–50 port numbers from 1 to 65535.")
    return ports


def check_port(address, port, timeout=1.0):
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return True
    except OSError:
        return False


def web_check(url):
    result = {"url": url, "status": None, "technologies": [], "findings": []}
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Web URL must begin with http:// or https:// and include a host.")
    resolve_private(parts.hostname)
    request = Request(url, method="HEAD", headers={"User-Agent": "MiniVulnScanner/1.0"})

    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    try:
        with build_opener(NoRedirect).open(request, timeout=3.0) as response:
            headers = response.headers
            result["status"] = response.status
            clues = " ".join(headers.get(name, "") for name in ("Server", "X-Powered-By", "X-Generator", "Via", "Set-Cookie", "Link")).lower()
            result["technologies"] = [name for key, name in WEB_SIGNATURES.items() if key in clues]
            for header, detail in SECURITY_HEADERS.items():
                if header == "Strict-Transport-Security" and parts.scheme != "https":
                    continue
                if not headers.get(header):
                    result["findings"].append({"severity": "low", "title": f"Missing {header}", "detail": detail})
            for header in ("Server", "X-Powered-By"):
                if headers.get(header):
                    result["findings"].append({"severity": "info", "title": f"Technology detail exposed ({header})", "detail": headers[header]})
    except (URLError, TimeoutError, ssl.SSLError, OSError) as exc:
        result["error"] = str(exc)
    return result

PAGE = """<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mini Vulnerability Scanner</title>
<style>
*{box-sizing:border-box}body{font:16px system-ui,sans-serif;max-width:760px;margin:36px auto;padding:0 18px;color:#17202a}h1{font-size:1.55rem;margin-bottom:6px}p{line-height:1.5;color:#45515d}.card{border:1px solid #d7dde3;border-radius:12px;padding:18px;margin:16px 0}label{display:block;font-weight:600;margin:12px 0 5px}input,select,button{font:inherit;padding:10px;border:1px solid #aab4bf;border-radius:7px;width:100%}button{margin-top:16px;background:#1459a6;color:white;border:0;font-weight:700;cursor:pointer}button:disabled{opacity:.6}small{color:#58636f}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f5f7;padding:14px;border-radius:8px;max-height:55vh;overflow:auto}a{color:#1459a6}#status{min-height:1.5em}
</style>
<h1>Mini Vulnerability Scanner</h1>
<p>For a computer or private network you own or have permission to check. This makes non-invasive connection and header checks only.</p>
<form id="scan" class="card">
<label for="target">Target (for example, localhost or 192.168.1.20)</label><input id="target" required value="localhost" autocomplete="off">
<label for="profile">Port set</label><select id="profile"><option value="quick">Quick · common web ports</option><option value="default" selected>Default · common services</option><option value="extended">Extended · more common services</option></select>
<label for="ports">Custom ports (optional, comma-separated)</label><input id="ports" placeholder="Example: 8000,8080,8443" autocomplete="off"><small>Entering ports overrides the preset; up to 50 ports.</small>
<label for="web">Web app URL (optional)</label><input id="web" placeholder="http://127.0.0.1:8000/" autocomplete="off">
<button id="go">Scan and show report</button><div id="status" role="status"></div>
</form>
<section class="card"><b>Report</b> <a id="download" hidden download="vulnerability-report.json">Download JSON</a><pre id="result">Your report will appear here.</pre></section>
<script>
const form=document.querySelector('#scan'),button=document.querySelector('#go'),status=document.querySelector('#status'),result=document.querySelector('#result'),download=document.querySelector('#download');
form.addEventListener('submit',async e=>{e.preventDefault();button.disabled=true;status.textContent='Scanning…';download.hidden=true;result.textContent='';try{const r=await fetch('/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:document.querySelector('#target').value.trim(),profile:document.querySelector('#profile').value,ports:document.querySelector('#ports').value.trim(),web:document.querySelector('#web').value.trim()})});const data=await r.json();if(!r.ok)throw Error(data.error||'Scan failed');const text=JSON.stringify(data,null,2);result.textContent=text;download.href=URL.createObjectURL(new Blob([text],{type:'application/json'}));download.hidden=false;status.textContent='Done.'}catch(err){status.textContent=err.message;result.textContent=''}finally{button.disabled=false}});
</script></html>"""


def run_scan(data):
    if not isinstance(data, dict):
        raise ValueError("Invalid scan request.")
    target = str(data.get("target", "")).strip()
    addresses = resolve_private(target)
    profile = data.get("profile", "default")
    if profile not in PROFILES:
        raise ValueError("Choose a listed port set.")
    custom = str(data.get("ports", "")).strip()
    ports = parse_ports(custom) if custom else PROFILES[profile]
    web_url = str(data.get("web", "")).strip()
    if web_url:
        parsed = urlsplit(web_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Web URL must begin with http:// or https:// and include a host.")
        resolve_private(parsed.hostname)

    checks = [(address, port) for address in addresses for port in ports]
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "resolved_addresses": addresses,
        "scope": "Private, loopback, or link-local addresses only; non-invasive checks.",
        "open_ports": [],
        "technologies": [],
        "web_checks": [],
        "notes": [
            "An open port is not automatically a vulnerability.",
            "Technology matches are clues, not confirmation. Check vendor advisories to assess software versions.",
        ],
    }
    with ThreadPoolExecutor(max_workers=min(16, len(checks) or 1)) as pool:
        outcomes = pool.map(lambda item: (item, check_port(item[0], item[1], 1.0)), checks)
        for (address, port), is_open in outcomes:
            if is_open:
                hint = PORT_HINTS.get(port, "Unknown service")
                report["open_ports"].append({"address": address, "port": port, "service_hint": hint})
                if hint != "Unknown service" and hint not in report["technologies"]:
                    report["technologies"].append(hint)
    if web_url:
        web_result = web_check(web_url)
        report["web_checks"].append(web_result)
        report["technologies"].extend(name for name in web_result.get("technologies", []) if name not in report["technologies"])
    return report


class Handler(BaseHTTPRequestHandler):
    def send_data(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            self.send_data(404, "text/plain; charset=utf-8", b"Not found")
            return
        self.send_data(200, "text/html; charset=utf-8", PAGE.encode("utf-8"))

    def do_POST(self):
        if self.path != "/scan":
            self.send_json(404, {"error": "Not found."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 8192:
                raise ValueError("Request is empty or too large.")
            data = json.loads(self.rfile.read(length))
            report = run_scan(data)
            self.send_json(200, report)
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})

    def send_json(self, status, value):
        self.send_data(status, "application/json; charset=utf-8", json.dumps(value).encode("utf-8"))

    def log_message(self, fmt, *args):
        print("[local scanner] " + fmt % args)


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Open http://{HOST}:{PORT} in your browser. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nScanner stopped.")
    finally:
        server.server_close()
