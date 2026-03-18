# WAF Security Test Suite

Comprehensive WAF vulnerability scanner with 187 attack vectors and 34 false-positive checks across 6 attack families.

## Attack Coverage

- **Path Traversal** — basic, encoded, double-encoded, mixed, UTF-8 overlong, null byte, backslash
- **LFI** — PHP wrappers, /proc/ filesystem, log poisoning, config file access
- **SQL Injection** — auth bypass, UNION, blind boolean/time-based, comment bypass, error-based
- **XSS** — reflected, event handlers, encoding bypass, protocol abuse, polyglots
- **Command Injection** — pipe/semicolon chaining, substitution, newline, obfuscation
- **Sensitive Endpoints** — K8s probes, Spring Actuator, job queues, API docs, config leaks

## Features

- WAF fingerprinting (Cloudflare, AWS, Imperva, Akamai, Azure, Sucuri, ModSecurity)
- Baseline detection (establishes normal response patterns before testing)
- Response classification (BLOCKED/REJECTED/ACCESSIBLE/NOT_FOUND/ERROR/TIMEOUT)
- Response body fingerprinting and timing measurement
- HTML and Markdown report generation
- Custom payload file support
- Random delay between requests (avoids rate limiting)
- Scanner UA detection tests (sqlmap, nikto, nmap, dirbuster, gobuster)

## Requirements

- bash 4+ (`brew install bash` on macOS)
- curl

## Usage
```bash
# Basic scan
./waf_scanner.sh https://target.com

# With HTML report
./waf_scanner.sh https://target.com --report html

# With Markdown report, verbose on failures
./waf_scanner.sh https://target.com --report md -v

# Custom delay and payloads
./waf_scanner.sh https://target.com --delay 0.1-0.5 --payloads custom_payloads_sample.txt

# Quiet mode (summary only)
./waf_scanner.sh https://target.com -q
```

## Before/After WAF Deployment
```bash
# Run before deploying rules
./waf_scanner.sh https://target.com
mv waf_scan_*.csv before.csv

# Deploy WAF rules, then run again
./waf_scanner.sh https://target.com
mv waf_scan_*.csv after.csv

# Compare
diff <(cut -d',' -f1-7 before.csv | sort) <(cut -d',' -f1-7 after.csv | sort)
```

## Files

- `waf_scanner.sh` — main scanner script
- `custom_payloads_sample.txt` — example custom payloads (SSRF, CRLF, open redirect)
- `WAF-Rules-Improved.md` — improved WAF regex rules with documentation
