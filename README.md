# Security Headers Scanner

Scan websites for missing security headers and get actionable recommendations.

## Features

- **Comprehensive Scanning** - Check 7 critical security headers
- **Severity Ratings** - Critical, high, medium, low priority
- **Scoring System** - 0-100 score with letter grades (A-F)
- **Batch Scanning** - Scan multiple URLs in parallel
- **Multiple Reports** - Console, JSON, and HTML output
- **Actionable Recommendations** - Specific header values to add
- **Zero Dependencies** - Pure Python implementation

## Installation

No external dependencies required - uses only Python standard library.

```bash
# Just copy the files to your project
cp scanner.py batch.py your_project/
```

## Quick Start

### Scan Single URL

```bash
python scanner.py https://example.com
```

### Generate Reports

```bash
# JSON report
python scanner.py https://example.com --json report.json

# HTML report
python scanner.py https://example.com --html report.html

# Both
python scanner.py https://example.com --json report.json --html report.html
```

### Batch Scanning

```bash
# Scan multiple URLs
python batch.py --urls https://site1.com https://site2.com https://site3.com

# Scan from file
python batch.py --file urls.txt

# Parallel workers
python batch.py --file urls.txt --workers 10
```

## Security Headers Checked

### Critical Severity

| Header | Purpose | Recommended Value |
|--------|---------|-------------------|
| **Strict-Transport-Security** | Enforces HTTPS | `max-age=31536000; includeSubDomains` |
| **Content-Security-Policy** | Prevents XSS attacks | `default-src 'self'` |

### High Severity

| Header | Purpose | Recommended Value |
|--------|---------|-------------------|
| **X-Frame-Options** | Prevents clickjacking | `DENY` |
| **X-Content-Type-Options** | Prevents MIME sniffing | `nosniff` |

### Medium Severity

| Header | Purpose | Recommended Value |
|--------|---------|-------------------|
| **Referrer-Policy** | Controls referrer info | `no-referrer` |
| **Permissions-Policy** | Controls browser features | `geolocation=(), microphone=(), camera=()` |

### Low Severity

| Header | Purpose | Recommended Value |
|--------|---------|-------------------|
| **X-XSS-Protection** | XSS filter (legacy) | `1; mode=block` |

## Output Example

```
================================================================================
SECURITY HEADERS SCAN REPORT
================================================================================

URL: https://example.com
Scanned: 2024-01-15T10:30:00
Score: 65/100
Grade: D

✓ Security Headers Found:
  🟠 X-Frame-Options
     Value: SAMEORIGIN
  🟡 Referrer-Policy
     Value: no-referrer-when-downgrade

✗ Missing Security Headers:
  🔴 Strict-Transport-Security (critical)
     Enforces HTTPS connections
  🔴 Content-Security-Policy (critical)
     Prevents XSS and data injection attacks
  🟠 X-Content-Type-Options (high)
     Prevents MIME type sniffing
  🟡 Permissions-Policy (medium)
     Controls browser features
  🟢 X-XSS-Protection (low)
     Enables XSS filter (legacy)

💡 Recommendations:
  1. Add Strict-Transport-Security: max-age=31536000; includeSubDomains
  2. Add Content-Security-Policy: default-src 'self'
  3. Add X-Content-Type-Options: nosniff
  4. Add Permissions-Policy: geolocation=(), microphone=(), camera=()
  5. Add X-XSS-Protection: 1; mode=block

================================================================================
```

## Scoring System

### Grade Calculation

- **A (90-100)** - Excellent security posture
- **B (80-89)** - Good security, minor improvements needed
- **C (70-79)** - Adequate security, several improvements needed
- **D (60-69)** - Poor security, major improvements needed
- **F (0-59)** - Critical security issues

### Score Weights

Headers are weighted by severity:
- Critical: 30 points each
- High: 20 points each
- Medium: 10 points each
- Low: 5 points each

## Batch Scanning

### URLs File Format

Create `urls.txt`:
```
https://example.com
https://mysite.com
https://another-site.com
```

### Scan from File

```bash
python batch.py --file urls.txt
```

### Comparison Report

When scanning multiple URLs, get a comparison report:

```
================================================================================
SECURITY HEADERS COMPARISON
================================================================================

Site                                     Score      Grade      Missing   
--------------------------------------------------------------------------------
https://site1.com                        95         A          1         
https://site2.com                        80         B          3         
https://site3.com                        45         F          6         

================================================================================

🏆 Best: https://site1.com (Score: 95, Grade: A)
⚠️  Worst: https://site3.com (Score: 45, Grade: F)

📊 Most Common Missing Headers:
  • Content-Security-Policy: 3/3 sites (100%)
  • Permissions-Policy: 2/3 sites (67%)
  • X-Content-Type-Options: 2/3 sites (67%)

================================================================================
```

## Use Cases

### Security Audit

Audit your websites for security header compliance:
```bash
python scanner.py https://myapp.com --html audit.html
```

### Continuous Monitoring

Add to CI/CD pipeline:
```bash
python scanner.py https://staging.myapp.com
if [ $? -ne 0 ]; then
    echo "Security headers check failed"
    exit 1
fi
```

### Competitor Analysis

Compare security posture with competitors:
```bash
python batch.py --urls \
    https://mysite.com \
    https://competitor1.com \
    https://competitor2.com
```

### Compliance Checking

Verify compliance with security standards:
```bash
python batch.py --file production-sites.txt --json compliance-report.json
```

## Implementation Guide

### Add Headers to Nginx

```nginx
# nginx.conf
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "no-referrer" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
add_header X-XSS-Protection "1; mode=block" always;
```

### Add Headers to Apache

```apache
# .htaccess
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set Content-Security-Policy "default-src 'self'"
Header always set X-Frame-Options "DENY"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "no-referrer"
Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"
Header always set X-XSS-Protection "1; mode=block"
```

### Add Headers in Node.js (Express)

```javascript
const helmet = require('helmet');

app.use(helmet({
  strictTransportSecurity: {
    maxAge: 31536000,
    includeSubDomains: true
  },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"]
    }
  },
  frameguard: { action: 'deny' },
  noSniff: true,
  referrerPolicy: { policy: 'no-referrer' }
}));
```

### Add Headers in Python (Flask)

```python
from flask import Flask
from flask_talisman import Talisman

app = Flask(__name__)
Talisman(app, 
    force_https=True,
    strict_transport_security=True,
    content_security_policy={
        'default-src': "'self'"
    }
)
```

## Best Practices

1. **Start with critical headers** - HSTS and CSP first
2. **Test in staging** - Verify headers don't break functionality
3. **Use report-only mode** - For CSP, use `Content-Security-Policy-Report-Only` first
4. **Monitor regularly** - Scan production sites weekly
5. **Document exceptions** - If you can't add a header, document why
6. **Update CSP gradually** - Start strict, relax as needed

## Advanced Usage

### Custom Timeout

```bash
python scanner.py https://slow-site.com --timeout 30
```

### Programmatic Usage

```python
from scanner import HeaderScanner, ReportGenerator

scanner = HeaderScanner(timeout=10)
result = scanner.scan('https://example.com')

print(f"Score: {result.score}")
print(f"Grade: {result.grade}")
print(f"Missing: {len(result.headers_missing)} headers")

ReportGenerator.print_console(result)
```

## Limitations

- Only checks HTTP headers, not implementation
- Cannot verify CSP effectiveness
- Does not test for header bypass techniques
- Requires manual verification of header values

## References

- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [MDN Web Security](https://developer.mozilla.org/en-US/docs/Web/Security)
- [Security Headers Best Practices](https://securityheaders.com/)

## License

MIT License - Free for commercial and personal use

## Built with MiMo V2.5

Powered by MiMo V2.5 - AI-powered development assistant
