#!/usr/bin/env python3
"""
Drift Data Generator for LatentGuard
Generates benign requests with ANOMALOUS patterns to trigger drift detection
in the autoencoder model. These requests look "different" from training data.
"""

import requests
import time
import argparse
import random
import string
from urllib.parse import urlencode

def generate_anomalous_request(base_url, request_type="benign"):
    """
    Generate requests with unusual/anomalous patterns that differ from training data.
    These should have high reconstruction error in the autoencoder.
    """

    anomalous_patterns = {
        "extra_long_params": {
            "path": "/rest/user/1",
            "params": {
                "filter": "A" * 500,  # Unusually long parameter
                "search": "B" * 500,
            }
        },
        "unusual_encoding": {
            "path": "/api/products",
            "params": {
                "q": "%E2%9C%93" * 100,  # Repeated unicode
                "type": "test",
            }
        },
        "many_params": {
            "path": "/search",
            "params": {f"param{i}": f"value{i}" for i in range(50)}  # 50 parameters
        },
        "special_chars": {
            "path": "/api/data",
            "params": {
                "filter": "!@#$%^&*()",
                "search": "<>?:\"{}|",
            }
        },
        "repeated_patterns": {
            "path": "/rest/api",
            "params": {
                "data": "AAAA" * 100,
                "test": "1111" * 100,
            }
        },
        "mixed_case_heavy": {
            "path": "/API/DATA/TEST",
            "params": {
                "filter": "tHiS iS wEiRd CaSiNg PaTtErN",
            }
        },
        "high_entropy": {
            "path": "/random",
            "params": {
                "random": ''.join(random.choices(string.ascii_letters + string.digits, k=200)),
            }
        },
        "unusual_methods": {
            "path": "/api/test",
            "method": "PATCH",  # Less common method
            "params": {}
        },
        "deep_nesting": {
            "path": "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z",
            "params": {"test": "deep"}
        },
        "null_bytes": {
            "path": "/api/user",
            "params": {
                "filter": "test\x00data",
                "search": "value\x00\x00test",
            }
        }
    }

    pattern = random.choice(list(anomalous_patterns.values()))

    url = f"{base_url}{pattern['path']}"
    method = pattern.get("method", "GET")
    params = pattern.get("params", {})

    # Add X-Forwarded-For header with random IP
    headers = {
        "X-Forwarded-For": f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
        "User-Agent": "DriftGenerator/1.0"
    }

    return url, method, params, headers


def send_request(url, method="GET", params=None, headers=None):
    """Send HTTP request and return response"""
    try:
        if method == "GET":
            response = requests.get(url, params=params, headers=headers, timeout=5)
        elif method == "POST":
            response = requests.post(url, params=params, headers=headers, timeout=5)
        elif method == "PATCH":
            response = requests.patch(url, params=params, headers=headers, timeout=5)
        else:
            response = requests.request(method, url, params=params, headers=headers, timeout=5)

        return response.status_code, response.text
    except Exception as e:
        return None, str(e)


def main():
    parser = argparse.ArgumentParser(description="Generate drift data for LatentGuard")
    parser.add_argument("--proxy", default="http://127.0.0.1:8080", help="Proxy URL")
    parser.add_argument("--count", type=int, default=100, help="Number of requests to send")
    parser.add_argument("--sleep-ms", type=int, default=100, help="Sleep between requests (ms)")
    parser.add_argument("--target", default="http://juice-shop:3001", help="Target URL (behind proxy)")

    args = parser.parse_args()

    print(f"🔄 Generating {args.count} drift requests...")
    print(f"📡 Proxy: {args.proxy}")
    print(f"🎯 Target: {args.target}")
    print()

    success = 0
    failed = 0

    for i in range(args.count):
        url, method, params, headers = generate_anomalous_request(args.proxy)

        # Modify URL to target through proxy
        if not url.startswith("http"):
            url = f"{args.proxy}{url}"

        status, response = send_request(url, method, params, headers)

        if status:
            success += 1
            print(f"✅ [{i+1}/{args.count}] {method} {status} - Drift pattern sent")
        else:
            failed += 1
            print(f"❌ [{i+1}/{args.count}] Failed: {response}")

        time.sleep(args.sleep_ms / 1000)

    print()
    print(f"📊 Results:")
    print(f"   ✅ Success: {success}/{args.count}")
    print(f"   ❌ Failed: {failed}/{args.count}")
    print(f"\n🎯 Drift data generated! Check Model Promotion Queue in dashboard.")


if __name__ == "__main__":
    main()
