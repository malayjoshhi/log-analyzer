import argparse
import sys
import json
from analyzer import LogAnalyzer

GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
RESET = "\033[0m"

BANNER = f"""{CYAN}
  _   _   ___   _  ___  ___ _____ ___ 
 | | /_\ / __| /_\| _ \/ __|_   _/ __|
 | |/ _ \ (_ |/ _ \   / (__  | | \__ \\
 |_/_/ \_\___/_/ \_\_|_\\___| |_| |___/
{RESET}      Security Incident Log Analyzer v1.0
"""

def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="Web & Server Log Security Analyzer")
    parser.add_argument("file", help="Path to access log file to analyze")
    parser.add_argument("-o", "--output", help="Save security report to JSON file")
    args = parser.parse_args()

    try:
        analyzer = LogAnalyzer(args.file)
        print(f"[*] Analyzing log file: {YELLOW}{args.file}{RESET}...\n")
        report = analyzer.analyze()

        print("-" * 60)
        print(f"Total Requests Processed: {GREEN}{report['total_requests']}{RESET}")
        print("\nTop Active IP Addresses:")
        for ip, count in report['top_ips']:
            print(f"  - {CYAN}{ip:<15}{RESET} : {count} requests")

        print("\nHTTP Status Code Distribution:")
        for code, count in report['status_codes'].items():
            color = GREEN if code.startswith('2') else (YELLOW if code.startswith('3') else RED)
            print(f"  - HTTP {color}{code}{RESET} : {count} responses")

        alerts = report['security_alerts']
        print(f"\nSecurity Anomalies Detected: {RED if alerts else GREEN}{len(alerts)}{RESET}")
        print("-" * 60)

        for alert in alerts:
            print(f"{RED}[🚨 ALERT - {alert['type']}]{RESET}")
            print(f"   Source IP : {alert['ip']}")
            print(f"   Target Path: {alert['path']}")
            print(f"   Raw Line  : {alert['raw'][:80]}...")
            print()

        if args.output:
            with open(args.output, 'w') as f:
                json.dump(report, f, indent=4)
            print(f"[+] Security report exported to {CYAN}{args.output}{RESET}")

    except Exception as e:
        print(f"{RED}[-] Error processing log file: {e}{RESET}")
        sys.exit(1)

if __name__ == "__main__":
    main()
