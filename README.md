# VULNIX — Web Security & Vulnerability Assessment Platform

VULNIX is a cybersecurity mini-project built with Python, Flask, SQLite, ReportLab, and Chart.js. It helps developers, students, and security learners evaluate the baseline security configuration of public websites they own or have explicit permission to test using a **passive-first, evidence-based methodology**.

> **Disclaimer:** VULNIX is intended strictly for educational purposes and authorized security assessments. Do not scan targets without explicit permission from the asset owner.

---

## Features

- **14+ Real Passive Security Checks**:
  1. HTTPS enforcement & HTTP-to-HTTPS redirect inspection
  2. SSL/TLS certificate trust chain, hostname match, and protocol version check
  3. SSL certificate expiration monitoring (`notAfter` days remaining)
  4. HTTP security headers baseline summary
  5. `Content-Security-Policy` (CSP) presence & directive analysis
  6. `Strict-Transport-Security` (HSTS) `max-age` inspection
  7. `X-Content-Type-Options` (`nosniff`) verification
  8. `X-Frame-Options` & CSP `frame-ancestors` clickjacking defense check
  9. `Referrer-Policy` evaluation
  10. `Permissions-Policy` evaluation
  11. `Server`, `X-Powered-By`, and generator banner disclosure check
  12. `Set-Cookie` security flags (`Secure`, `HttpOnly`, `SameSite`)
  13. Passive `/robots.txt` analysis (no crawling of disallowed paths)
  14. Basic HTTP response analysis (CORS wildcard, insecure form actions, mixed active content)
  - Plus **Limited Software Version Identification** (informational only; never guesses versions or claims unverified CVEs) and **Optional Predefined Web Port Check** (`80, 443, 8080, 8443` only).
- **Transparent 0–100 Scoring Engine**:
  - Deterministic point deductions by severity and status (`PASS`, `FAIL`, `WARNING`, `INFORMATIONAL`, `ERROR`).
  - Standardized risk posture labels: `Excellent` (90–100), `Good` (75–89), `Needs Improvement` (50–74), `Poor` (25–49), `Critical` (0–24).
- **Anti-SSRF & Safe Scanning Protections**:
  - Rejects non-HTTP/HTTPS schemes, `localhost`, loopback, RFC 1918 private IPs, link-local / cloud metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), and obfuscated numeric IPs.
  - Resolves DNS before connecting and re-validates every HTTP redirect destination.
  - Enforces strict connect/read timeouts, bounded response sizes, request budgets, and no proxy environment bypass (`trust_env = False`).
- **5-Page Dark Cybersecurity Interface**:
  - Landing Page (`/`), Security Dashboard (`/dashboard`), Scan Results (`/scan/<id>`), Scan History (`/history`), and Report Page (`/report/<id>`).
- **ReportLab PDF Export**:
  - Downloadable executive/technical PDF reports and print-ready report view.

---

## Technology Stack

- **Backend**: Python 3.10+, Flask, Requests, `ssl`, `socket`, `ipaddress`, `urllib.parse`
- **Database**: SQLite (`sqlite3` with parameterized queries & foreign-key constraints)
- **PDF Generation**: ReportLab
- **Frontend**: HTML5, CSS3, Vanilla JavaScript, Chart.js (bundled locally in `static/vendor/chart.umd.min.js`)

---

## Project Structure

```text
vul_scanner/
├── app.py                   # Flask entry point (debug disabled)
├── config.py                # Centralized timeouts, limits, port allowlists, DB path
├── requirements.txt         # Python dependencies
├── README.md                # Documentation
├── vulnix/
│   ├── __init__.py          # App factory, security headers, error handlers
│   ├── validation.py        # URL syntax & SSRF / DNS-rebinding protections
│   ├── http_client.py       # Bounded HTTP client with redirect & peer-IP validation
│   ├── checks.py            # Passive TLS, header, cookie, robots.txt & response checks
│   ├── scoring.py           # Deterministic 0-100 scoring & risk classification
│   ├── scanner.py           # Scan orchestrator & concurrency/duration caps
│   ├── database.py          # Parameterized SQLite schema & queries
│   ├── pdf_report.py        # ReportLab PDF report generator
│   └── routes.py            # Page routes, JSON APIs & PDF download endpoint
├── templates/
│   ├── base.html
│   ├── landing.html
│   ├── dashboard.html
│   ├── results.html
│   ├── history.html
│   ├── report.html
│   └── error.html
├── static/
│   ├── css/styles.css
│   ├── js/
│   │   ├── app.js
│   │   ├── dashboard.js
│   │   └── results.js
│   └── vendor/
│       └── chart.umd.min.js
└── tests/
    └── test_vulnix.py       # Automated unit & integration tests
```

---

## Windows & VS Code Setup Instructions

1. **Open the project folder** (`vul_scanner`) in **Visual Studio Code**.
2. Open the VS Code integrated terminal (`Ctrl + ~`) and ensure Python 3.10+ is installed:
   ```powershell
   python --version
   ```
3. *(Recommended)* Create and activate a virtual environment:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
4. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```

---

## How to Run the Application

Start the Flask server locally:

```powershell
python app.py
```

Open your browser and navigate to:

```text
http://127.0.0.1:5000
```

To run the automated test suite:

```powershell
python -m unittest discover -s tests -v
```

---

## How to Use the Scanner

1. Open `http://127.0.0.1:5000`.
2. Enter a valid public `http://` or `https://` URL (for example, `https://example.com`).
3. *(Optional)* Check **Include limited predefined web port check** to check TCP reachability on ports `80, 443, 8080, 8443`.
4. Confirm the **authorization checkbox** stating you own or have explicit permission to assess the target.
5. Click **Scan Target**. Once complete, inspect findings, filter by status, review Dashboard analytics, search Scan History, print, or download the PDF report.

---

## Security Limitations

- **Passive Configuration Audit Only**: VULNIX checks transport security, certificates, headers, cookies, `robots.txt`, and basic HTTP response posture. It does **not** scan for SQL injection, XSS payloads, authentication bypasses, or CVE exploitability.
- **Public Targets Only**: Internal networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), `localhost`, loopback (`127.0.0.1`, `::1`), and cloud metadata endpoints (`169.254.169.254`) are intentionally blocked to prevent SSRF abuse.
- **Unverified Software Versions**: Any detected software version comes strictly from public headers or HTML `<meta name="generator">` tags and may be masked or altered by reverse proxies/CDNs. Vulnerability status is never guessed without verified advisory feeds.

---

## Deploying to Vercel

VULNIX uses Vercel's zero-config Flask entry point (`app.py`) together with `vercel.json`, `.python-version`, and `.vercelignore` for Vercel Python serverless deployment:

1. **Required Environment Variable**: Set `VULNIX_SECRET_KEY` in Vercel Project Settings -> Environment Variables (a 64-character random hex string) so Flask session cookies and CSRF tokens remain valid across serverless instances.
2. **Database Note (SQLite on Serverless)**: Because Vercel mounts the deployment bundle read-only, VULNIX automatically stores SQLite in `/tmp/vulnix.db` when running on Vercel (`VERCEL` / `VERCEL_ENV`). `/tmp` storage is ephemeral and isolated per serverless instance, so scan history may reset across cold starts. For persistent multi-instance storage in production, migrate `vulnix/database.py` to a managed database such as **PostgreSQL (Neon / Supabase / Vercel Postgres)** or **Turso (libSQL)**.
3. **Deploy**:
   ```powershell
   vercel --prod
   ```
