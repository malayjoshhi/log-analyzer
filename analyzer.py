import re
from collections import Counter
from typing import Dict, Any, List

# Common web attack patterns for SIEM detection
ATTACK_PATTERNS = {
    "SQL_Injection": r"(union|select|insert|delete|drop|update|char|syscolumns|1=1|' OR '1'='1)",
    "XSS_Cross_Site_Scripting": r"(<script|javascript:|onerror=|onload=|alert\()",
    "Path_Traversal": r"(\.\./|\.\.\\|/etc/passwd|windows/system32)",
    "Command_Injection": r"(;\s*ls|;\s*cat|\|\s*whoami|`\s*id`)"
}

class LogAnalyzer:
    """
    Parses web access logs (Nginx/Apache combined format) and detects security anomalies.
    """
    LOG_PATTERN = r'(?P<ip>[\d\.]+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+(?P<status>\d+)\s+(?P<bytes>\d+)'

    def __init__(self, log_filepath: str):
        self.log_filepath = log_filepath

    def analyze(self) -> Dict[str, Any]:
        ip_counts = Counter()
        status_counts = Counter()
        security_alerts = []
        total_requests = 0

        with open(self.log_filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                total_requests += 1
                match = re.search(self.LOG_PATTERN, line)
                if match:
                    data = match.groupdict()
                    ip = data['ip']
                    path = data['path']
                    status = data['status']

                    ip_counts[ip] += 1
                    status_counts[status] += 1

                    # Check for attack vectors
                    for attack_type, pattern in ATTACK_PATTERNS.items():
                        if re.search(pattern, path, re.IGNORECASE):
                            security_alerts.append({
                                "type": attack_type,
                                "ip": ip,
                                "path": path,
                                "status": status,
                                "raw": line.strip()
                            })
                else:
                    # Fallback pattern check on raw line
                    for attack_type, pattern in ATTACK_PATTERNS.items():
                        if re.search(pattern, line, re.IGNORECASE):
                            security_alerts.append({
                                "type": attack_type,
                                "ip": "Unknown",
                                "path": "Raw line match",
                                "status": "N/A",
                                "raw": line.strip()
                            })

        return {
            "total_requests": total_requests,
            "top_ips": ip_counts.most_common(5),
            "status_codes": dict(status_counts),
            "security_alerts": security_alerts
        }
