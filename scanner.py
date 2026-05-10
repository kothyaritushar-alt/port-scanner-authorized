import argparse
import json
import socket
import time
from pathlib import Path


COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443,
    445, 465, 587, 993, 995, 1433, 1521, 2049, 3306, 3389,
    5432, 5900, 6379, 8080, 8443
]


def parse_ports(port_text: str):
    """
    Accepts:
    - "22,80,443"
    - "1-100"
    - "22,80,1000-1010"
    """
    ports = set()

    for part in port_text.split(","):
        part = part.strip()
        if not part:
            continue

        if "-" in part:
            start_str, end_str = part.split("-", 1)
            start = int(start_str)
            end = int(end_str)

            if start > end:
                start, end = end, start

            for port in range(start, end + 1):
                ports.add(port)
        else:
            ports.add(int(part))

    return sorted(p for p in ports if 1 <= p <= 65535)


def get_service_name(port: int) -> str:
    try:
        return socket.getservbyport(port)
    except OSError:
        return "unknown"


def scan_port(host: str, port: int, timeout: float):
    start = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        result = sock.connect_ex((host, port))
        elapsed = time.perf_counter() - start

        if result == 0:
            service = get_service_name(port)
            return {
                "port": port,
                "status": "open",
                "service": service,
                "time": elapsed,
            }

        return {
            "port": port,
            "status": "closed",
            "service": get_service_name(port),
            "time": elapsed,
        }

    except socket.gaierror as exc:
        return {
            "port": port,
            "status": "error",
            "service": "unknown",
            "time": 0,
            "error": f"Name resolution failed: {exc}",
        }
    except socket.timeout:
        return {
            "port": port,
            "status": "filtered",
            "service": get_service_name(port),
            "time": timeout,
        }
    except Exception as exc:
        return {
            "port": port,
            "status": "error",
            "service": get_service_name(port),
            "time": 0,
            "error": str(exc),
        }
    finally:
        sock.close()


def scan_host(host: str, ports, timeout: float):
    results = []
    for port in ports:
        results.append(scan_port(host, port, timeout))
    return results


def summarize_results(host: str, results: list):
    open_ports = [r for r in results if r["status"] == "open"]
    closed_ports = [r for r in results if r["status"] == "closed"]
    filtered_ports = [r for r in results if r["status"] == "filtered"]
    error_ports = [r for r in results if r["status"] == "error"]

    return {
        "host": host,
        "total_ports_scanned": len(results),
        "open_count": len(open_ports),
        "closed_count": len(closed_ports),
        "filtered_count": len(filtered_ports),
        "error_count": len(error_ports),
        "open_ports": open_ports,
        "closed_ports": closed_ports,
        "filtered_ports": filtered_ports,
        "error_ports": error_ports,
    }


def print_report(summary: dict):
    print("\n" + "=" * 70)
    print("AUTHORIZED PORT SCAN REPORT")
    print("=" * 70)
    print(f"Target Host        : {summary['host']}")
    print(f"Ports Scanned      : {summary['total_ports_scanned']}")
    print(f"Open Ports         : {summary['open_count']}")
    print(f"Closed Ports       : {summary['closed_count']}")
    print(f"Filtered Ports     : {summary['filtered_count']}")
    print(f"Errors             : {summary['error_count']}")
    print("-" * 70)

    if summary["open_ports"]:
        print("\nOPEN PORTS:")
        for item in summary["open_ports"]:
            print(f"- {item['port']:>5} | {item['service']:<10} | {item['status']:<7} | {item['time']:.4f}s")
    else:
        print("\nOPEN PORTS: None")

    print("=" * 70)


def build_text_report(summary: dict) -> str:
    lines = []
    lines.append("AUTHORIZED PORT SCAN REPORT")
    lines.append("=" * 40)
    lines.append(f"Target Host        : {summary['host']}")
    lines.append(f"Ports Scanned      : {summary['total_ports_scanned']}")
    lines.append(f"Open Ports         : {summary['open_count']}")
    lines.append(f"Closed Ports       : {summary['closed_count']}")
    lines.append(f"Filtered Ports     : {summary['filtered_count']}")
    lines.append(f"Errors             : {summary['error_count']}")
    lines.append("")

    lines.append("Open Ports:")
    if summary["open_ports"]:
        for item in summary["open_ports"]:
            lines.append(
                f"- {item['port']} | {item['service']} | {item['status']} | {item['time']:.4f}s"
            )
    else:
        lines.append("- None")

    return "\n".join(lines)


def save_text_report(text_report: str, output_file: str):
    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(text_report, encoding="utf-8")


def save_json_report(summary: dict, output_file: str):
    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description="Scan authorized TCP ports on a host you own or have permission to test."
    )
    parser.add_argument("host", help="Target host (localhost or IP/domain you are allowed to test)")
    parser.add_argument(
        "--ports",
        default=",".join(map(str, COMMON_PORTS)),
        help='Port list or range, e.g. "22,80,443" or "1-100" or "22,80,8000-8100"'
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.5,
        help="Socket timeout in seconds"
    )
    parser.add_argument(
        "--save",
        default=None,
        help="Save a text report to a file"
    )
    parser.add_argument(
        "--json",
        dest="json_file",
        default=None,
        help="Save a JSON report to a file"
    )

    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)
        results = scan_host(args.host, ports, args.timeout)
        summary = summarize_results(args.host, results)

        print_report(summary)

        text_report = build_text_report(summary)

        if args.save:
            save_text_report(text_report, args.save)
            print(f"\nText report saved to: {args.save}")

        if args.json_file:
            save_json_report(summary, args.json_file)
            print(f"JSON report saved to: {args.json_file}")

    except ValueError as exc:
        print(f"[ERROR] Invalid port format: {exc}")
    except Exception as exc:
        print(f"[ERROR] Unexpected failure: {exc}")


if __name__ == "__main__":
    main()