import argparse
import sys
import os
import time
from port_scanner import PortScanner, COMMON_PORTS, UDP_COMMON_PORTS
from utils import parse_port_range, is_valid_target
from report import generate_html_report, print_terminal_report

BANNER = r"""
  ____            _     ____                                 
 |  _ \ ___  _ __| |_  / ___|  ___ __ _ _ __  _ __   ___ _ __ 
 | |_) / _ \| '__| __| \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 |  __/ (_) | |  | |_   ___) | (_| (_| | | | | | | |  __/ |   
 |_|   \___/|_|   \__| |____/ \___\__,_|_| |_|_| |_|\___|_|   
                                                  
  Python Port Scanner v2.1  |  TCP | UDP | Aggressive
"""

MODE_DISPLAY = {
    "tcp": "TCP Connect Scan  (-sT)",
    "udp": "UDP Scan          (-sU)",
    "aggressive": "Aggressive Scan   (-sA)  [TCP + OS + Deep Banner]",
}


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Python Port Scanner v2.1 — TCP, UDP, Aggressive",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Scan Types:
  (default)  TCP Connect Scan   - fast, reliable
  -sU        UDP Scan           - slower, finds DNS/SNMP/NTP etc
  -sA        Aggressive Scan    - TCP + deep banner + OS detection

Port Examples:
  -p 80              single port
  -p 22,80,443       multiple ports
  -p 1-1024          range
  -p 22,80,1000-2000 mixed

Examples:
  python3 main.py -t scanme.nmap.org
  python3 main.py -t scanme.nmap.org -p 1-5000
  python3 main.py -t 192.168.1.1 -sU
  python3 main.py -t scanme.nmap.org -sA -p 1-1024 --report
        """
    )

    parser.add_argument("-t", "--target", required=True,
                        help="Target IP or hostname")
    parser.add_argument("-p", "--ports", default=None,
                        help="Ports: '80' | '22,80,443' | '1-1024' | '22,100-200'")

    scan_group = parser.add_mutually_exclusive_group()
    scan_group.add_argument("-sT", action="store_true",
                            help="TCP Connect Scan (default)")
    scan_group.add_argument("-sU", action="store_true",
                            help="UDP Scan")
    scan_group.add_argument("-sA", action="store_true",
                            help="Aggressive Scan (TCP + OS detect + deep banner)")
    scan_group.add_argument("--scan-type",
                            choices=["tcp", "udp", "aggressive"],
                            help="Alternate way to set scan type")

    parser.add_argument("--full", action="store_true",
                        help="Scan all 65535 ports (slow)")
    parser.add_argument("--threads", type=int, default=100,
                        help="Threads (default: 100, max: 500)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Timeout per port in seconds (default: 1.0)")
    parser.add_argument("--report", action="store_true",
                        help="Save HTML report")
    parser.add_argument("--output", default="scan_report.html",
                        help="HTML report filename")

    return parser.parse_args()


def main():
    print(BANNER)
    args = parse_arguments()

    if not is_valid_target(args.target):
        print("  [ERROR] Invalid target specified.")
        sys.exit(1)

    threads = min(max(args.threads, 1), 500)

    if args.sU or args.scan_type == "udp":
        scan_mode = "udp"
    elif args.sA or args.scan_type == "aggressive":
        scan_mode = "aggressive"
    else:
        scan_mode = "tcp"

    if args.ports:
        ports = parse_port_range(args.ports)
        if not ports:
            print("  [ERROR] No valid ports in -p input.")
            sys.exit(1)
        port_label = f"Custom: {args.ports} ({len(ports)} ports)"

    elif args.full:
        ports = list(range(1, 65536))
        port_label = "Full: 1-65535"

    elif scan_mode == "udp":
        ports = UDP_COMMON_PORTS
        port_label = f"UDP Common ({len(UDP_COMMON_PORTS)} ports)"

    else:
        ports = COMMON_PORTS
        port_label = f"Common ({len(COMMON_PORTS)} ports)"

    print(f"  Target    : {args.target}")
    print(f"  Scan Type : {MODE_DISPLAY[scan_mode]}")
    print(f"  Ports     : {port_label}")
    print(f"  Threads   : {threads}  |  Timeout: {args.timeout}s")

    if args.full and threads > 200:
        print("  [TIP] Full scans with 200+ threads may hit 'Too many open files'.")
        print("        If that happens, run: ulimit -n 4096")

    scanner = PortScanner(target=args.target, timeout=args.timeout, max_threads=threads)

    if not scanner.resolve_target():
        sys.exit(1)

    if scan_mode == "aggressive":
        print("\n  [*] Running OS fingerprint via TTL...")
        scanner.os_guess = scanner.guess_os()
        print(f"  [*] OS Guess: {scanner.os_guess}")

    try:
        print("\n" + "="*60)
        scanner.start_time = time.time()
        scanner.scan_ports(ports, scan_mode=scan_mode)
        scanner.end_time = time.time()

    except KeyboardInterrupt:
        print("\n\n  [!] Scan interrupted by user.")
        sys.exit(0)

    summary = scanner.get_summary()
    summary["scan_mode"] = scan_mode.upper()
    print_terminal_report(summary)

    if args.report:
        generate_html_report(summary, output_file=args.output)
        print(f"  firefox {os.path.abspath(args.output)}")

    print()


if __name__ == "__main__":
    main()