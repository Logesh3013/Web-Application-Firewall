#!/usr/bin/env python3
"""
Seed script — populates the logging service with realistic demo data.
Usage: python seed_logs.py [--url http://localhost:8003]
"""
import argparse
import random
import time
from datetime import datetime, timedelta, timezone

import requests

parser = argparse.ArgumentParser()
parser.add_argument("--url", default="http://localhost:8003", help="Logging service URL")
parser.add_argument("--count", type=int, default=200, help="Number of log entries to seed")
args = parser.parse_args()

LOGGING_URL = args.url

ATTACK_PAYLOADS = {
    "sqli": [
        "GET /api/users?id=1 OR 1=1-- HTTP/1.1",
        "POST /login {\"user\":\"admin'--\",\"pass\":\"x\"}",
        "GET /search?q=1 UNION SELECT * FROM users HTTP/1.1",
    ],
    "xss": [
        "GET /page?name=<script>alert(1)</script> HTTP/1.1",
        "POST /comment {\"text\":\"<img src=x onerror=alert(1)>\"}",
        "GET /search?q=<svg onload=alert(document.cookie)> HTTP/1.1",
    ],
    "command_injection": [
        "GET /exec?cmd=cat /etc/passwd HTTP/1.1",
        "POST /run {\"command\":\"$(whoami)\"}",
        "GET /ping?host=127.0.0.1; rm -rf / HTTP/1.1",
    ],
    "normal": [
        "GET /api/products HTTP/1.1",
        "POST /api/login {\"user\":\"bob\",\"pass\":\"pass123\"}",
        "GET /api/users HTTP/1.1",
    ],
}

IPS = ["192.168.1.10", "10.0.0.5", "172.16.0.3", "203.0.113.42", "198.51.100.7"]
ENDPOINTS = ["/api/products", "/api/login", "/api/users", "/api/search", "/page", "/exec"]

now = datetime.now(timezone.utc)
seeded = 0

for i in range(args.count):
    attack_type = random.choices(
        ["normal", "sqli", "xss", "command_injection"],
        weights=[0.55, 0.20, 0.15, 0.10],
    )[0]

    decision = "allowed" if attack_type == "normal" else random.choices(
        ["blocked", "allowed"], weights=[0.85, 0.15]
    )[0]

    ts = now - timedelta(minutes=random.randint(0, 120))
    payload = random.choice(ATTACK_PAYLOADS[attack_type])
    ip = random.choice(IPS)
    confidence = round(random.uniform(0.75, 0.99) if attack_type != "normal" else random.uniform(0.85, 0.99), 4)

    entry = {
        "timestamp": ts.isoformat(),
        "ip": ip,
        "method": random.choice(["GET", "POST"]),
        "endpoint": random.choice(ENDPOINTS),
        "payload": payload,
        "decision": decision,
        "attack_type": attack_type,
        "confidence": confidence,
        "status_code": 403 if decision == "blocked" else 200,
    }

    try:
        resp = requests.post(f"{LOGGING_URL}/logs", json=entry, timeout=5)
        if resp.status_code == 201:
            seeded += 1
    except Exception as e:
        print(f"Failed to seed entry: {e}")
        break

    if i % 50 == 0:
        print(f"Seeded {i}/{args.count} entries...")

print(f"\n✅ Seeded {seeded} log entries into {LOGGING_URL}")
print("   Open the dashboard at http://localhost:8501 to view them.")
