#!/usr/bin/env python3
"""
Network Security Scanner
A professional Python tool for network discovery and security assessment.
Educational & Ethical Use Only.
"""

import socket
import threading
import argparse
import json
import csv
from datetime import datetime
from queue import Queue
import sys

# Common vulnerable/high-value ports
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 1433, 1521, 3306, 3389, 5900, 8080]

def get_banner(host, port, timeout=2):
    """Grab service banner/version information"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            s.sendall(b'HEAD / HTTP/1.1\r\n\r\n')
            banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
            return banner[:200] if banner else "No banner"
    except:
        return None

def scan_port(host, port, results, verbose=False):
    """Scan a single port"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.5)
            result = s.connect_ex((host, port))
            
            if result == 0:
                banner = get_banner(host, port)
                service = socket.getservbyport(port, "tcp") if port in [21,22,23,25,80,443] else "unknown"
                
                status = {
                    "port": port,
                    "status": "OPEN",
                    "service": service,
                    "banner": banner
                }
                results.append(status)
                
                if verbose:
                    print(f"[+] Port {port:<5} OPEN | Service: {service}")
                    if banner:
                        print(f"    Banner: {banner[:80]}...")
    except:
        pass

def scan_host(host, ports, threads=100, verbose=False):
    """Scan multiple ports on a host"""
    print(f"\n[+] Starting scan on {host}")
    results = []
    queue = Queue()

    def worker():
        while True:
            port = queue.get()
            scan_port(host, port, results, verbose)
            queue.task_done()

    for _ in range(threads):
        t = threading.Thread(target=worker, daemon=True)
        t.start()

    for port in ports:
        queue.put(port)

    queue.join()
    return results

def save_results(results, host, output_format="json"):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"scan_{host.replace('.', '_')}_{timestamp}"
    
    if output_format == "json":
        with open(f"{filename}.json", "w") as f:
            json.dump({
                "target": host,
                "timestamp": datetime.now().isoformat(),
                "open_ports": results
            }, f, indent=2)
        print(f"[+] Results saved to {filename}.json")
    elif output_format == "csv":
        with open(f"{filename}.csv", "w", newline='') as f:
            writer = csv.DictWriter(f, fieldnames=["port", "status", "service", "banner"])
            writer.writeheader()
            writer.writerows(results)
        print(f"[+] Results saved to {filename}.csv")

def main():
    parser = argparse.ArgumentParser(description="Network Security Scanner - Educational Tool")
    parser.add_argument("target", help="Target IP or hostname")
    parser.add_argument("-p", "--ports", type=str, default=None, help="Ports to scan (e.g. 1-1000 or 80,443,8080)")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Number of threads (default: 100)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("-o", "--output", choices=["json", "csv"], default="json", help="Output format")
    
    args = parser.parse_args()

    print("="*60)
    print("NETWORK SECURITY SCANNER")
    print("Educational & Ethical Use Only - Get Permission Before Scanning!")
    print("="*60)

    if args.ports:
        if "-" in args.ports:
            start, end = map(int, args.ports.split("-"))
            ports = range(start, end + 1)
        else:
            ports = [int(p.strip()) for p in args.ports.split(",")]
    else:
        ports = COMMON_PORTS

    results = scan_host(args.target, ports, args.threads, args.verbose)

    print(f"\n[+] Scan completed! Found {len(results)} open ports.")
    
    if results:
        save_results(results, args.target, args.output)

if __name__ == "__main__":
    main()