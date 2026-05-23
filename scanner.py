"""
Security Headers Scanner - Scan websites for missing security headers
"""
import urllib.request
import urllib.error
import ssl
import json
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class SecurityHeader:
    """Security header definition"""
    name: str
    description: str
    recommended_value: str
    severity: str  # critical, high, medium, low
    references: List[str] = field(default_factory=list)


@dataclass
class ScanResult:
    """Result of security scan"""
    url: str
    timestamp: str
    headers_found: Dict[str, str]
    headers_missing: List[str]
    score: int
    grade: str
    recommendations: List[str]


class SecurityHeaders:
    """Database of security headers"""
    
    HEADERS = {
        'Strict-Transport-Security': SecurityHeader(
            name='Strict-Transport-Security',
            description='Enforces HTTPS connections',
            recommended_value='max-age=31536000; includeSubDomains',
            severity='critical',
            references=['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security']
        ),
        'Content-Security-Policy': SecurityHeader(
            name='Content-Security-Policy',
            description='Prevents XSS and data injection attacks',
            recommended_value="default-src 'self'",
            severity='critical',
            references=['https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP']
        ),
        'X-Frame-Options': SecurityHeader(
            name='X-Frame-Options',
            description='Prevents clickjacking attacks',
            recommended_value='DENY',
            severity='high',
            references=['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options']
        ),
        'X-Content-Type-Options': SecurityHeader(
            name='X-Content-Type-Options',
            description='Prevents MIME type sniffing',
            recommended_value='nosniff',
            severity='high',
            references=['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options']
        ),
        'Referrer-Policy': SecurityHeader(
            name='Referrer-Policy',
            description='Controls referrer information',
            recommended_value='no-referrer',
            severity='medium',
            references=['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy']
        ),
        'Permissions-Policy': SecurityHeader(
            name='Permissions-Policy',
            description='Controls browser features',
            recommended_value='geolocation=(), microphone=(), camera=()',
            severity='medium',
            references=['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy']
        ),
        'X-XSS-Protection': SecurityHeader(
            name='X-XSS-Protection',
            description='Enables XSS filter (legacy)',
            recommended_value='1; mode=block',
            severity='low',
            references=['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection']
        ),
    }
    
    @classmethod
    def get_all(cls) -> Dict[str, SecurityHeader]:
        """Get all security headers"""
        return cls.HEADERS.copy()


class HeaderScanner:
    """Scan websites for security headers"""
    
    def __init__(self, timeout: int = 10):
        self.timeout = timeout
    
    def scan(self, url: str) -> ScanResult:
        """Scan URL for security headers"""
        # Ensure URL has scheme
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        print(f"\nScanning: {url}")
        print("="*80)
        
        # Fetch headers
        headers = self._fetch_headers(url)
        
        # Analyze headers
        headers_found = {}
        headers_missing = []
        
        for header_name, header_def in SecurityHeaders.get_all().items():
            # Check various header name formats
            found = False
            for key in headers.keys():
                if key.lower() == header_name.lower():
                    headers_found[header_name] = headers[key]
                    found = True
                    break
            
            if not found:
                headers_missing.append(header_name)
        
        # Calculate score
        score = self._calculate_score(headers_found, headers_missing)
        grade = self._calculate_grade(score)
        
        # Generate recommendations
        recommendations = self._generate_recommendations(headers_missing)
        
        return ScanResult(
            url=url,
            timestamp=datetime.now().isoformat(),
            headers_found=headers_found,
            headers_missing=headers_missing,
            score=score,
            grade=grade,
            recommendations=recommendations
        )
    
    def _fetch_headers(self, url: str) -> Dict[str, str]:
        """Fetch HTTP headers from URL"""
        try:
            # Create SSL context that doesn't verify certificates (for testing)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            
            req = urllib.request.Request(url, method='HEAD')
            req.add_header('User-Agent', 'SecurityHeadersScanner/1.0')
            
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as response:
                return dict(response.headers)
        
        except urllib.error.URLError as e:
            print(f"Error fetching headers: {e}")
            return {}
        except Exception as e:
            print(f"Unexpected error: {e}")
            return {}
    
    def _calculate_score(self, found: Dict, missing: List) -> int:
        """Calculate security score (0-100)"""
        total_headers = len(SecurityHeaders.get_all())
        found_count = len(found)
        
        # Weight by severity
        score = 0
        max_score = 0
        
        for header_name, header_def in SecurityHeaders.get_all().items():
            weight = {
                'critical': 30,
                'high': 20,
                'medium': 10,
                'low': 5
            }.get(header_def.severity, 5)
            
            max_score += weight
            
            if header_name in found:
                score += weight
        
        return int((score / max_score) * 100) if max_score > 0 else 0
    
    def _calculate_grade(self, score: int) -> str:
        """Calculate letter grade"""
        if score >= 90:
            return 'A'
        elif score >= 80:
            return 'B'
        elif score >= 70:
            return 'C'
        elif score >= 60:
            return 'D'
        else:
            return 'F'
    
    def _generate_recommendations(self, missing: List[str]) -> List[str]:
        """Generate recommendations for missing headers"""
        recommendations = []
        
        for header_name in missing:
            header_def = SecurityHeaders.HEADERS.get(header_name)
            if header_def:
                recommendations.append(
                    f"Add {header_name}: {header_def.recommended_value}"
                )
        
        return recommendations


class ReportGenerator:
    """Generate scan reports"""
    
    @staticmethod
    def print_console(result: ScanResult):
        """Print report to console"""
        print(f"\n{'='*80}")
        print(f"SECURITY HEADERS SCAN REPORT")
        print(f"{'='*80}\n")
        
        print(f"URL: {result.url}")
        print(f"Scanned: {result.timestamp}")
        print(f"Score: {result.score}/100")
        print(f"Grade: {result.grade}\n")
        
        # Headers found
        if result.headers_found:
            print("✓ Security Headers Found:")
            for name, value in result.headers_found.items():
                header_def = SecurityHeaders.HEADERS.get(name)
                severity_icon = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🟢'
                }.get(header_def.severity if header_def else 'low', '⚪')
                
                print(f"  {severity_icon} {name}")
                print(f"     Value: {value[:80]}{'...' if len(value) > 80 else ''}")
        
        # Headers missing
        if result.headers_missing:
            print(f"\n✗ Missing Security Headers:")
            for name in result.headers_missing:
                header_def = SecurityHeaders.HEADERS.get(name)
                severity_icon = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🟢'
                }.get(header_def.severity if header_def else 'low', '⚪')
                
                print(f"  {severity_icon} {name} ({header_def.severity if header_def else 'unknown'})")
                if header_def:
                    print(f"     {header_def.description}")
        
        # Recommendations
        if result.recommendations:
            print(f"\n💡 Recommendations:")
            for i, rec in enumerate(result.recommendations, 1):
                print(f"  {i}. {rec}")
        
        print(f"\n{'='*80}\n")
    
    @staticmethod
    def generate_json(result: ScanResult, output_path: str):
        """Generate JSON report"""
        report = {
            'url': result.url,
            'timestamp': result.timestamp,
            'score': result.score,
            'grade': result.grade,
            'headers_found': result.headers_found,
            'headers_missing': result.headers_missing,
            'recommendations': result.recommendations
        }
        
        with open(output_path, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"✓ JSON report saved: {output_path}")
    
    @staticmethod
    def generate_html(result: ScanResult, output_path: str):
        """Generate HTML report"""
        grade_color = {
            'A': '#4CAF50',
            'B': '#8BC34A',
            'C': '#FFC107',
            'D': '#FF9800',
            'F': '#F44336'
        }.get(result.grade, '#999')
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Security Headers Report - {result.url}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1000px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; }}
        h1 {{ color: #333; }}
        .score {{ text-align: center; margin: 30px 0; }}
        .grade {{ font-size: 4em; font-weight: bold; color: {grade_color}; }}
        .score-value {{ font-size: 2em; color: #666; }}
        .header-section {{ margin: 30px 0; }}
        .header-item {{ padding: 15px; margin: 10px 0; border-radius: 8px; border-left: 4px solid #ddd; }}
        .header-found {{ background: #f1f8f4; border-left-color: #4CAF50; }}
        .header-missing {{ background: #fef1f0; border-left-color: #f44336; }}
        .severity {{ display: inline-block; padding: 3px 10px; border-radius: 12px; font-size: 0.8em; }}
        .severity-critical {{ background: #f44336; color: white; }}
        .severity-high {{ background: #ff9800; color: white; }}
        .severity-medium {{ background: #ffc107; color: black; }}
        .severity-low {{ background: #4CAF50; color: white; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Security Headers Report</h1>
        <p><strong>URL:</strong> {result.url}</p>
        <p><strong>Scanned:</strong> {result.timestamp}</p>
        
        <div class="score">
            <div class="grade">{result.grade}</div>
            <div class="score-value">{result.score}/100</div>
        </div>
        
        <div class="header-section">
            <h2>✓ Headers Found ({len(result.headers_found)})</h2>
"""
        
        for name, value in result.headers_found.items():
            header_def = SecurityHeaders.HEADERS.get(name)
            severity = header_def.severity if header_def else 'low'
            
            html += f"""
            <div class="header-item header-found">
                <strong>{name}</strong>
                <span class="severity severity-{severity}">{severity}</span>
                <div style="margin-top: 5px; color: #666; font-size: 0.9em;">{value[:100]}</div>
            </div>
"""
        
        html += f"""
        </div>
        
        <div class="header-section">
            <h2>✗ Missing Headers ({len(result.headers_missing)})</h2>
"""
        
        for name in result.headers_missing:
            header_def = SecurityHeaders.HEADERS.get(name)
            severity = header_def.severity if header_def else 'low'
            description = header_def.description if header_def else ''
            
            html += f"""
            <div class="header-item header-missing">
                <strong>{name}</strong>
                <span class="severity severity-{severity}">{severity}</span>
                <div style="margin-top: 5px; color: #666; font-size: 0.9em;">{description}</div>
            </div>
"""
        
        html += """
        </div>
    </div>
</body>
</html>
"""
        
        with open(output_path, 'w') as f:
            f.write(html)
        
        print(f"✓ HTML report saved: {output_path}")


def main():
    """CLI entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Security Headers Scanner")
    parser.add_argument('url', help='URL to scan')
    parser.add_argument('--json', help='Output JSON report path')
    parser.add_argument('--html', help='Output HTML report path')
    parser.add_argument('--timeout', type=int, default=10, help='Request timeout')
    
    args = parser.parse_args()
    
    # Scan URL
    scanner = HeaderScanner(timeout=args.timeout)
    result = scanner.scan(args.url)
    
    # Print console report
    ReportGenerator.print_console(result)
    
    # Generate reports
    if args.json:
        ReportGenerator.generate_json(result, args.json)
    
    if args.html:
        ReportGenerator.generate_html(result, args.html)


if __name__ == "__main__":
    main()
