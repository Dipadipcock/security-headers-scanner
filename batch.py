"""
Batch scanner for multiple URLs
"""
import concurrent.futures
from typing import List
from scanner import HeaderScanner, ScanResult, ReportGenerator


class BatchScanner:
    """Scan multiple URLs in parallel"""
    
    def __init__(self, max_workers: int = 5, timeout: int = 10):
        self.max_workers = max_workers
        self.scanner = HeaderScanner(timeout=timeout)
    
    def scan_urls(self, urls: List[str]) -> List[ScanResult]:
        """Scan multiple URLs in parallel"""
        results = []
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_url = {executor.submit(self.scanner.scan, url): url for url in urls}
            
            for future in concurrent.futures.as_completed(future_to_url):
                url = future_to_url[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    print(f"Error scanning {url}: {e}")
        
        return results
    
    def scan_from_file(self, file_path: str) -> List[ScanResult]:
        """Scan URLs from file (one per line)"""
        with open(file_path, 'r') as f:
            urls = [line.strip() for line in f if line.strip()]
        
        return self.scan_urls(urls)


class ComparisonReport:
    """Compare security headers across multiple sites"""
    
    @staticmethod
    def generate(results: List[ScanResult]):
        """Generate comparison report"""
        print("\n" + "="*80)
        print("SECURITY HEADERS COMPARISON")
        print("="*80 + "\n")
        
        # Sort by score
        sorted_results = sorted(results, key=lambda r: r.score, reverse=True)
        
        # Summary table
        print(f"{'Site':<40} {'Score':<10} {'Grade':<10} {'Missing':<10}")
        print("-"*80)
        
        for result in sorted_results:
            site = result.url[:37] + "..." if len(result.url) > 40 else result.url
            print(f"{site:<40} {result.score:<10} {result.grade:<10} {len(result.headers_missing):<10}")
        
        print("\n" + "="*80)
        
        # Best and worst
        if sorted_results:
            best = sorted_results[0]
            worst = sorted_results[-1]
            
            print(f"\n🏆 Best: {best.url} (Score: {best.score}, Grade: {best.grade})")
            print(f"⚠️  Worst: {worst.url} (Score: {worst.score}, Grade: {worst.grade})")
        
        # Common missing headers
        all_missing = {}
        for result in results:
            for header in result.headers_missing:
                all_missing[header] = all_missing.get(header, 0) + 1
        
        if all_missing:
            print(f"\n📊 Most Common Missing Headers:")
            sorted_missing = sorted(all_missing.items(), key=lambda x: x[1], reverse=True)
            for header, count in sorted_missing[:5]:
                percentage = (count / len(results)) * 100
                print(f"  • {header}: {count}/{len(results)} sites ({percentage:.0f}%)")
        
        print("\n" + "="*80 + "\n")


def main():
    """CLI for batch scanning"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Batch security headers scanner")
    parser.add_argument('--urls', nargs='+', help='URLs to scan')
    parser.add_argument('--file', help='File with URLs (one per line)')
    parser.add_argument('--workers', type=int, default=5, help='Number of parallel workers')
    parser.add_argument('--timeout', type=int, default=10, help='Request timeout')
    
    args = parser.parse_args()
    
    if not args.urls and not args.file:
        print("Error: Provide --urls or --file")
        return
    
    # Create batch scanner
    batch_scanner = BatchScanner(max_workers=args.workers, timeout=args.timeout)
    
    # Scan URLs
    if args.file:
        results = batch_scanner.scan_from_file(args.file)
    else:
        results = batch_scanner.scan_urls(args.urls)
    
    # Print individual reports
    for result in results:
        ReportGenerator.print_console(result)
    
    # Print comparison
    if len(results) > 1:
        ComparisonReport.generate(results)


if __name__ == "__main__":
    main()
