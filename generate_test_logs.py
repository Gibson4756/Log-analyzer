import random
from datetime import datetime, timedelta

# Sample data
ips = ['192.168.1.{}'.format(i) for i in range(1, 20)]
user_agents = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15',
    'curl/7.68.0',
    'python-requests/2.25.1'
]
endpoints = ['/index.html', '/about.html', '/contact.php', '/admin.php', '/login.php', '/api/v1/users']
methods = ['GET', 'POST']

# Attack patterns
attacks = [
    "/admin.php?user=admin' OR '1'='1",
    "/search.php?q=<script>alert('xss')</script>",
    "/../../etc/passwd",
    "/wp-admin/config.php",
    "/api/users?union select 1,2,3--"
]

# Generate log entries
with open('extended_test.log', 'w') as f:
    base_time = datetime.now() - timedelta(hours=24)
    for i in range(200):
        timestamp = base_time + timedelta(seconds=random.randint(0, 86400))
        ip = random.choice(ips)
        method = random.choice(methods)
        status = random.choice([200, 301, 404, 500])
        size = random.randint(500, 5000)
        user_agent = random.choice(user_agents)
        
        # 10% chance of attack pattern
        if random.random() < 0.1:
            endpoint = random.choice(attacks)
        else:
            endpoint = random.choice(endpoints)
        
        log_entry = f'{ip} - - [{timestamp.strftime("%d/%b/%Y:%H:%M:%S %z")}] "{method} {endpoint} HTTP/1.1" {status} {size} "-" "{user_agent}"\n'
        f.write(log_entry)

print("Generated extended_test.log with 200 entries (including attack patterns)")
