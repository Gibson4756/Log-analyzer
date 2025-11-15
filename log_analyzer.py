import re
import argparse
from datetime import datetime, timedelta
from collections import defaultdict, Counter
import ipaddress
import json
import matplotlib.pyplot as plt
import pandas as pd
from pathlib import Path

class PyLogAnalyzer:
    def __init__(self):
        self.stats = {
            'total_entries': 0,
            'time_range': {},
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
            'lfi': re.compile(r'(\/etc\/passwd)|(\\boot\.ini)|(\.\.\/\.\.\/\.\.\/)', re.IGNORECASE),
            'rfi': re.compile(r'(http:\/\/)|(https:\/\/)|(ftp:\/\/)', re.IGNORECASE),
            'brute_force': re.compile(r'(failed password)|(authentication failure)|(invalid user)', re.IGNORECASE),
            'sqli_errors': re.compile(r'(sql syntax)|(mysql_fetch)|(ora-01756)|(microsoft odbc)|(postgresql error)', re.IGNORECASE)
        }
        
        self.suspicious_networks = [
            ipaddress.ip_network('192.0.2.0/24'),
            ipaddress.ip_network('203.0.113.0/24')
        ]
        
    def parse_common_log_format(self, line):
        pattern = r'(\S+) (\S+) (\S+) \[([\w:/]+\s[+\-]\d{4})\] "(\S+) (\S+)\s*(\S*)\s*" (\d{3}) (\S+)'
        match = re.match(pattern, line)
        if match:
            return {
                'ip': match.group(1),
                'identity': match.group(2),
                'user_id': match.group(3),
                'timestamp': match.group(4),
                'method': match.group(5),
                'endpoint': match.group(6),
                'protocol': match.group(7),
                'status_code': match.group(8),
                'bytes_sent': match.group(9),
                'user_agent': 'Not in CLF'
            }
        return None

    def parse_combined_log_format(self, line):
        pattern = r'(\S+) (\S+) (\S+) \[([\w:/]+\s[+\-]\d{4})\] "(\S+) (\S+)\s*(\S*)\s*" (\d{3}) (\S+) "([^"]*)" "([^"]*)"'
        match = re.match(pattern, line)
        if match:
            return {
                'ip': match.group(1),
                'identity': match.group(2),
                'user_id': match.group(3),
                'timestamp': match.group(4),
                'method': match.group(5),
                'endpoint': match.group(6),
                'protocol': match.group(7),
                'status_code': match.group(8),
                'bytes_sent': match.group(9),
                'referrer': match.group(10),
                'user_agent': match.group(11)
            }
        return None

    def parse_apache_error_log(self, line):
        pattern = r'\[([\w\s:]+\]) \[(\w+)\] \[pid (\d+)\] \[client (\S+):(\d+)\] (.+)'
        match = re.match(pattern, line)
        if match:
            return {
                'timestamp': match.group(1),
                'error_level': match.group(2),
                'process_id': match.group(3),
                'client_ip': match.group(4),
                'client_port': match.group(5),
                'message': match.group(6)
            }
        return None

    def detect_attack_patterns(self, log_entry):
        detected_attacks = []
        
        if 'endpoint' in log_entry and self.patterns['sql_injection'].search(log_entry['endpoint']):
            detected_attacks.append('SQL Injection Attempt')
            
        if 'user_agent' in log_entry and self.patterns['sql_injection'].search(log_entry['user_agent']):
            detected_attacks.append('SQL Injection Attempt (User-Agent)')
            
        if 'endpoint' in log_entry and self.patterns['xss'].search(log_entry['endpoint']):
            detected_attacks.append('XSS Attempt')
            
        if 'endpoint' in log_entry and self.patterns['path_traversal'].search(log_entry['endpoint']):
            detected_attacks.append('Path Traversal Attempt')
            
        if 'endpoint' in log_entry and self.patterns['lfi'].search(log_entry['endpoint']):
            detected_attacks.append('Local File Inclusion Attempt')
            
        if 'endpoint' in log_entry and self.patterns['rfi'].search(log_entry['endpoint']):
            detected_attacks.append('Remote File Inclusion Attempt')
            
        if 'message' in log_entry and self.patterns['brute_force'].search(log_entry['message']):
            detected_attacks.append('Possible Brute Force Attempt')
            
        if 'message' in log_entry and self.patterns['sqli_errors'].search(log_entry['message']):
            detected_attacks.append('Possible SQL Injection Probing')
            
        return detected_attacks

    def is_suspicious_ip(self, ip):
        try:
            ip_obj = ipaddress.ip_address(ip)
            for network in self.suspicious_networks:
                if ip_obj in network:
                    return True
        except ValueError:
            pass
        return False

    def analyze_log_file(self, file_path, log_type='auto'):
        print(f"Analyzing {file_path}...")
        
        line_count = 0
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                line_count += 1
                if line.strip() == '':
                    continue
                    
                log_entry = None
                
                if log_type == 'auto':
                    if 'HTTP/1.' in line or 'HTTP/2.' in line:
                        log_entry = self.parse_combined_log_format(line)
                        if not log_entry:
                            log_entry = self.parse_common_log_format(line)
                    elif 'error' in line.lower() or 'warn' in line.lower():
                        log_entry = self.parse_apache_error_log(line)
                elif log_type == 'combined':
                    log_entry = self.parse_combined_log_format(line)
                elif log_type == 'common':
                    log_entry = self.parse_common_log_format(line)
                elif log_type == 'error':
                    log_entry = self.parse_apache_error_log(line)
                
                if log_entry:
                    self.stats['total_entries'] += 1
                    
                    ip = log_entry.get('ip') or log_entry.get('client_ip', '')
                    if ip:
                        self.stats['ip_addresses'][ip] += 1
                        
                        if self.is_suspicious_ip(ip):
                            self.stats['suspicious_activities'].append({
                                'type': 'Suspicious IP',
                                'ip': ip,
                                'timestamp': log_entry.get('timestamp', ''),
                                'details': log_entry
                            })
                    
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
                            'timestamp': log_entry.get('timestamp', ''),
                            'endpoint': endpoint,
                            'user_agent': ua
                        })
        
        print(f"Processed {line_count} lines, {self.stats['total_entries']} valid log entries")
        return self.stats

    def generate_report(self, output_file=None):
        report = {
            'summary': {
                'total_entries': self.stats['total_entries'],
                'unique_ips': len(self.stats['ip_addresses']),
                'security_events': len(self.stats['security_events']),
                'suspicious_activities': len(self.stats['suspicious_activities'])
            },
            'top_ips': dict(Counter(self.stats['ip_addresses']).most_common(10)),
            'top_status_codes': dict(Counter(self.stats['status_codes']).most_common(10)),
            'top_endpoints': dict(Counter(self.stats['endpoints']).most_common(10)),
            'security_events': self.stats['security_events'],
            'suspicious_activities': self.stats['suspicious_activities']
        }
        
        if output_file:
            with open(output_file, 'w') as f:
                json.dump(report, f, indent=2)
            print(f"Report saved to {output_file}")
        
        return report

    def visualize_data(self, report):
        Path("visualizations").mkdir(exist_ok=True)
        
        if report['top_ips']:
            plt.figure(figsize=(10, 6))
            plt.barh(list(report['top_ips'].keys())[::-1], list(report['top_ips'].values())[::-1])
            plt.title('Top 10 IP Addresses')
            plt.tight_layout()
            plt.savefig('visualizations/top_ips.png')
            plt.close()
        
        if report['top_status_codes']:
            plt.figure(figsize=(10, 6))
            plt.bar(list(report['top_status_codes'].keys()), list(report['top_status_codes'].values()))
            plt.title('HTTP Status Codes Distribution')
            plt.tight_layout()
            plt.savefig('visualizations/status_codes.png')
            plt.close()
        
        if report['security_events']:
            attack_types = []
            for event in report['security_events']:
                attack_types.extend(event['attacks'])
            
            attack_counts = Counter(attack_types)
            plt.figure(figsize=(10, 6))
            plt.barh(list(attack_counts.keys())[::-1], list(attack_counts.values())[::-1])
            plt.title('Security Events by Type')
            plt.tight_layout()
            plt.savefig('visualizations/security_events.png')
            plt.close()
        
        print("Visualizations saved to 'visualizations' directory")

def main():
    parser = argparse.ArgumentParser(description='PyLog Analyzer - Cybersecurity Log Analysis Tool')
    parser.add_argument('file', help='Log file to analyze')
    parser.add_argument('-t', '--type', choices=['auto', 'common', 'combined', 'error'], default='auto', help='Log format type')
    parser.add_argument('-o', '--output', help='Output report file')
    parser.add_argument('-v', '--visualize', action='store_true', help='Generate visualizations')
    
    args = parser.parse_args()
    
    analyzer = PyLogAnalyzer()
    stats = analyzer.analyze_log_file(args.file, args.type)
    report = analyzer.generate_report(args.output)
    
    if args.visualize:
        analyzer.visualize_data(report)
    
    print("\n=== SECURITY ANALYSIS SUMMARY ===")
    print(f"Total log entries: {report['summary']['total_entries']}")
    print(f"Unique IP addresses: {report['summary']['unique_ips']}")
    print(f"Security events detected: {report['summary']['security_events']}")
    print(f"Suspicious activities: {report['summary']['suspicious_activities']}")
    
    if report['security_events']:
        print("\n=== SECURITY EVENTS ===")
        for i, event in enumerate(report['security_events'][:5], 1):
            print(f"{i}. {', '.join(event['attacks'])}")
            print(f"   IP: {event['ip']}, Endpoint: {event.get('endpoint', 'N/A')}")
            
    if report['suspicious_activities']:
        print("\n=== SUSPICIOUS ACTIVITIES ===")
        for i, activity in enumerate(report['suspicious_activities'][:5], 1):
            print(f"{i}. {activity['type']} - IP: {activity['ip']}")

if __name__ == '__main__':
    main()
