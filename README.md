# 📊 SIEM Log Security Analyzer

A Python tool designed to parse web access logs (Nginx/Apache combined log format) and automatically detect security incidents, brute-force patterns, and common web attack signatures (SQL Injection, XSS, Path Traversal, Command Injection).

---

## 🌟 Features

Regex-based parsing of IP addresses, HTTP status codes, and request paths.
Automatic flagging of common web application vulnerabilities (OWASP Top 10).
Traffic statistics showing top requesting client IPs.


## 🚀 Quick Start

```bash
# Run analysis on the sample log file included in the repository
python main.py sample_access.log

# Export findings to JSON report
python main.py sample_access.log -o incident_report.json
```
