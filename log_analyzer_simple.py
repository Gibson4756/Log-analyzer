import re
import argparse
from collections import defaultdict, Counter
import ipaddress
import json
from pathlib import Path

class PyLogAnalyzer:
    def __init__(self):
        self.stats = {
            'total_entries': 0,
            'ip_addresses': defaultdict(int),
            'status_codes': defaultdict(int),
            'user_agents': defaultdict(int),
            'endpoints': defaultdict(int),
            'suspicious_activities': [],
            'security_events': []
        }
        
        self.patterns = {
            'sql_injection': re.compile(r'(\%27)|(\')|(\-\-)|(\%23)|(#)|(\%20and%20)|(union%20select)', re.IGNORECASE),
            'xss': re.compile(r'((\%3C)|<)((\%2F)|\/)*[a-z0-9\%]+((\%3E)|>)', re.IGNORECASE),
            'path_traversal': re.compile(r'(\.\.\/)|(\.\.\\\\)|(\.\.%2f)|(\.\.%5c)', re.IGNORECASE),
            'lfi': re.compile(r'(\/etc\/passwd)|(\\boot\.ini)', re.IGNORECASE),
            'brute_force': re.compile(r'(failed password)|(authentication failure)|(invalid user)', re.IGNORECASE),
        }
        
    def parse_combined_log_format(self, line):
        pattern = r'(\S+) (\S+) (\S+) \[([\w:/]+\s[+\-]\d{4})\] "(\S+) (\S+)\s*(\S*)\s*" (\d{3}) (\S+) "([^"]*)" "([^"]*)"'
        match = re.match(pattern, line)
        if match:
            return {
                'ip': match.group(1),
                'timestamp': match.group(4),
                'method': match.group(5),
                'endpoint': match.group(6),
                'protocol': match.group(7),
                'status_code': match.group(8),
                'bytes_sent': match.group(9),
                'user_agent': match.group(11)
            }
        return None

    def detect_attack_patterns(self, log_entry):
        detected_attacks = []
        
        if 'endpoint' in log_entry and self.patterns['sql_injection'].search(log_entry['endpoint']):
            detected_attacks.append('SQL Injection Attempt')
            
        if 'endpoint' in log_entry and self.patterns['xss'].search(log_entry['endpoint']):
            detected_attacks.append('XSS Attempt')
            
        if 'endpoint' in log_entry and self.patterns['path_traversal'].search(log_entry['endpoint']):
            detected_attacks.append('Path Traversal Attempt')
            
        if 'endpoint' in log_entry and self.patterns['lfi'].search(log_entry['endpoint']):
            detected_attacks.append('Local File Inclusion Attempt')
            
        return detected_attacks

    def analyze_log_file(self, file_path):
        print(f"Analyzing {file_path}...")
        
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                if line.strip() == '':
                    continue
                    
                log_entry = self.parse_combined_log_format(line)
                
                if log_entry:
                    self.stats['total_entries'] += 1
                    
                    ip = log_entry.get('ip', '')
                    if ip:
                        self.stats['ip_addresses'][ip] += 1
                    
                    status = log_entry.get('status_code', '')
                    if status:
                        self.stats['status_codes'][status] += 1
                    
                    ua = log_entry.get('user_agent', '')
                    if ua:
                        self.stats['user_agents'][ua] += 1
                    
                    endpoint = log_entry.get('endpoint', '')
                    if endpoint:
                        self.stats['endpoints'][endpoint] += 1
                    
                    attacks = self.detect_attack_patterns(log_entry)
                    if attacks:
                        self.stats['security_events'].append({
                            'attacks': attacks,
                            'ip': ip,
                            'endpoint': endpoint
                        })
        
        print(f"Processed {self.stats['total_entries']} valid log entries")
        return self.stats

    def generate_report(self, output_file=None):
        report = {
            'summary': {
                'total_entries': self.stats['total_entries'],
                'unique_ips': len(self.stats['ip_addresses']),
                'security_events': len(self.stats['security_events'])
            },
            'top_ips': dict(Counter(self.stats['ip_addresses']).most_common(5)),
            'top_status_codes': dict(Counter(self.stats['status_codes']).most_common(5)),
            'security_events': self.stats['security_events']
        }
        
        if output_file:
            with open(output_file, 'w') as f:
                json.dump(report, f, indent=2)
            print(f"Report saved to {output_file}")
        
        return report

def main():
    parser = argparse.ArgumentParser(description='Simple Log Analyzer - Cybersecurity Tool')
    parser.add_argument('file', help='Log file to analyze')
    parser.add_argument('-o', '--output', help='Output report file')
    
    args = parser.parse_args()
    
    analyzer = PyLogAnalyzer()
    stats = analyzer.analyze_log_file(args.file)
    report = analyzer.generate_report(args.output)
    
    print("\n=== SECURITY ANALYSIS SUMMARY ===")
    print(f"Total log entries: {report['summary']['total_entries']}")
    print(f"Unique IP addresses: {report['summary']['unique_ips']}")
    print(f"Security events detected: {report['summary']['security_events']}")
    
    print("\n=== TOP IP ADDRESSES ===")
    for ip, count in report['top_ips'].items():
        print(f"{ip}: {count} requests")
    
    print("\n=== STATUS CODES ===")
    for code, count in report['top_status_codes'].items():
        print(f"HTTP {code}: {count} responses")
    
    if report['security_events']:
        print("\n=== SECURITY EVENTS ===")
        for i, event in enumerate(report['security_events'], 1):
            print(f"{i}. {', '.join(event['attacks'])}")
            print(f"   IP: {event['ip']}")
            print(f"   Endpoint: {event.get('endpoint', 'N/A')}")
            print()

if __name__ == '__main__':
    main()
