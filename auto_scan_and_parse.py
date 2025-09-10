#!/usr/bin/env python3
"""
auto_scan_and_parse.py

Usage:
    python3 auto_scan_and_parse.py --target 10.0.0.5 --nmap-path /usr/bin/nmap --syslog /var/log/syslog --apache /var/log/apache2/access.log

What it does:
 - Runs nmap against the target and saves XML output.
 - Parses nmap XML for hosts/ports/services.
 - Parses syslog-like files for timestamps, host, program, message.
 - Parses Apache combined log file for useful fields.
 - Exports CSVs and combined JSONL.

Dependencies:
 - Python 3.8+
 - nmap installed and in path (or pass --nmap-path)
 - (Optional) python libraries: none external required (uses stdlib)

Author: ChatGPT (for educational/authorized use only)
"""
import argparse
import csv
import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Dict, List, Optional

# --------------------------
# Utility helpers
# --------------------------
def timestamp_now_iso():
    return datetime.utcnow().isoformat() + "Z"

def safe_mkdir(path):
    os.makedirs(path, exist_ok=True)

# --------------------------
# Nmap scanning
# --------------------------
def run_nmap(target: str, nmap_path: str = "nmap", extra_args: Optional[List[str]] = None, out_dir: str = "output") -> str:
    """
    Runs nmap with XML output. Returns path to XML file.
    """
    safe_mkdir(out_dir)
    timestamp = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    xml_out = os.path.join(out_dir, f"nmap_{target.replace('/', '_')}_{timestamp}.xml")
    args = [nmap_path, "-sS", "-sV", "-O", "-oX", xml_out, target]  # SYN scan, version, OS guess
    if extra_args:
        args = args[:-1] + extra_args + [args[-1]]
    print(f"[+] Running nmap: {' '.join(args)}")
    try:
        subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except subprocess.CalledProcessError as e:
        print(f"[!] nmap error (returncode {e.returncode}), stderr:\n{e.stderr.decode(errors='ignore')}", file=sys.stderr)
        # If xml_out exists partially, return it; else re-raise
        if os.path.exists(xml_out):
            return xml_out
        raise
    print(f"[+] nmap saved XML to {xml_out}")
    return xml_out

def parse_nmap_xml(xml_path: str) -> List[Dict]:
    """
    Parse nmap XML into structured dictionary entries per host:port
    """
    if not os.path.exists(xml_path):
        raise FileNotFoundError(xml_path)
    tree = ET.parse(xml_path)
    root = tree.getroot()
    results = []
    for host in root.findall("host"):
        addr = None
        status = host.find("status")
        state = status.get("state") if status is not None else "unknown"
        for a in host.findall("address"):
            if a.get("addrtype") == "ipv4" or a.get("addrtype") == "ipv6":
                addr = a.get("addr")
                break
        hostnames = [hn.find("name").get("name") for hn in host.findall("hostnames/hostname")] if host.find("hostnames") is not None else []
        os_elem = host.find("os")
        os_matches = []
        if os_elem is not None:
            for m in os_elem.findall("osmatch"):
                os_matches.append({
                    "name": m.get("name"),
                    "accuracy": m.get("accuracy")
                })
        ports = host.findall("ports/port")
        for p in ports:
            portid = p.get("portid")
            protocol = p.get("protocol")
            state_el = p.find("state")
            state_p = state_el.get("state") if state_el is not None else "unknown"
            service = p.find("service")
            service_info = {}
            if service is not None:
                service_info = {k:v for k,v in service.attrib.items()}
            result = {
                "scan_time": timestamp_now_iso(),
                "host": addr,
                "hostnames": hostnames,
                "host_state": state,
                "os_guesses": os_matches,
                "port": portid,
                "protocol": protocol,
                "port_state": state_p,
                "service": service_info
            }
            results.append(result)
    return results

# --------------------------
# Log parsing
# --------------------------
# Syslog-like parser (very generic)
SYSLOG_REGEX = re.compile(r"""^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<program>[\w\-\./]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$""")

def parse_syslog_line(line: str, year: Optional[int] = None) -> Optional[Dict]:
    m = SYSLOG_REGEX.match(line)
    if not m:
        return None
    now = datetime.utcnow()
    if year is None:
        year = now.year
    month_str = m.group("month")
    try:
        dt = datetime.strptime(f"{month_str} {m.group('day')} {year} {m.group('time')}", "%b %d %Y %H:%M:%S")
    except Exception:
        dt = now
    return {
        "timestamp": dt.isoformat(),
        "host": m.group("host"),
        "program": m.group("program"),
        "pid": m.group("pid"),
        "message": m.group("msg")
    }

# Apache combined log parser (common format)
APACHE_COMBINED_REGEX = re.compile(
    r'(?P<remote_ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<request>[^"]+)" (?P<status>\d{3}) (?P<size>\S+) "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)"'
)

def parse_apache_line(line: str) -> Optional[Dict]:
    m = APACHE_COMBINED_REGEX.match(line)
    if not m:
        return None
    # parse time like: 06/Sep/2025:18:15:32 +0530
    time_str = m.group("time")
    try:
        dt = datetime.strptime(time_str.split()[0], "%d/%b/%Y:%H:%M:%S")
    except Exception:
        dt = datetime.utcnow()
    return {
        "timestamp": dt.isoformat(),
        "remote_ip": m.group("remote_ip"),
        "request": m.group("request"),
        "status": int(m.group("status")),
        "size": None if m.group("size") == "-" else int(m.group("size")),
        "referrer": m.group("referrer"),
        "agent": m.group("agent")
    }

# Generic file parser that yields parsed records
def parse_log_file(path: str, parser_fn, max_lines: Optional[int]=None):
    if not os.path.exists(path):
        print(f"[!] Log file not found: {path}", file=sys.stderr)
        return
    with open(path, "r", errors="ignore") as fh:
        for i, line in enumerate(fh):
            if max_lines and i >= max_lines:
                break
            rec = parser_fn(line.strip())
            if rec:
                yield rec

# --------------------------
# Writers
# --------------------------
def write_csv(path: str, rows: List[Dict], fieldnames: Optional[List[str]] = None):
    safe_mkdir(os.path.dirname(path) or ".")
    if not rows:
        print(f"[!] No rows to write to CSV: {path}")
        return
    if fieldnames is None:
        # union of keys preserving order
        seen = []
        for r in rows:
            for k in r.keys():
                if k not in seen:
                    seen.append(k)
        fieldnames = seen
    with open(path, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for r in rows:
            writer.writerow(r)
    print(f"[+] Wrote CSV: {path}")

def write_jsonl(path: str, rows: List[Dict]):
    safe_mkdir(os.path.dirname(path) or ".")
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, default=str) + "\n")
    print(f"[+] Wrote JSONL: {path}")

# --------------------------
# Main orchestration
# --------------------------
def main():
    parser = argparse.ArgumentParser(description="Automated scanning + log parsing tool (authorized use only).")
    parser.add_argument("--target", required=False, help="Target host or CIDR to nmap scan (e.g., 10.0.0.5 or 192.168.1.0/24)")
    parser.add_argument("--nmap-path", default="nmap", help="Path to nmap binary")
    parser.add_argument("--nmap-extra", nargs="*", help="Extra nmap args, e.g., -p 1-1000")
    parser.add_argument("--syslog", help="Path to syslog file to parse (e.g., /var/log/syslog)")
    parser.add_argument("--apache", help="Path to Apache access.log (combined format)")
    parser.add_argument("--out-dir", default="output", help="Output directory")
    parser.add_argument("--max-log-lines", type=int, default=None, help="If set, parse only the last N lines of each log")
    args = parser.parse_args()

    safe_mkdir(args.out_dir)
    all_rows = []  # combined results

    # 1) Nmap scan + parse
    nmap_rows = []
    if args.target:
        try:
            xml_path = run_nmap(args.target, nmap_path=args.nmap_path, extra_args=args.nmap_extra, out_dir=args.out_dir)
            nmap_rows = parse_nmap_xml(xml_path)
            write_csv(os.path.join(args.out_dir, f"nmap_{args.target.replace('/', '_')}.csv"), nmap_rows)
            write_jsonl(os.path.join(args.out_dir, f"nmap_{args.target.replace('/', '_')}.jsonl"), nmap_rows)
            all_rows.extend(nmap_rows)
        except Exception as e:
            print(f"[!] Nmap scanning/parsing failed: {e}", file=sys.stderr)

    # 2) Syslog parsing
    sys_rows = []
    if args.syslog and os.path.exists(args.syslog):
        print(f"[+] Parsing syslog: {args.syslog}")
        # If max_lines is set, we will read file tail efficiently
        if args.max_log_lines:
            # read last N lines quickly
            with open(args.syslog, "rb") as f:
                f.seek(0, os.SEEK_END)
                file_size = f.tell()
                block_size = 1024
                data = b""
                lines_found = 0
                while file_size > 0 and lines_found <= args.max_log_lines:
                    read_size = min(block_size, file_size)
                    f.seek(file_size - read_size)
                    chunk = f.read(read_size)
                    data = chunk + data
                    lines_found = data.count(b"\n")
                    file_size -= read_size
                tail = data.decode(errors="ignore").splitlines()[-args.max_log_lines:]
            for line in tail:
                rec = parse_syslog_line(line)
                if rec:
                    sys_rows.append(rec)
        else:
            sys_rows = list(parse_log_file(args.syslog, parse_syslog_line))
        if sys_rows:
            write_csv(os.path.join(args.out_dir, "syslog_parsed.csv"), sys_rows)
            write_jsonl(os.path.join(args.out_dir, "syslog_parsed.jsonl"), sys_rows)
            all_rows.extend(sys_rows)

    # 3) Apache access log parsing
    apache_rows = []
    if args.apache and os.path.exists(args.apache):
        print(f"[+] Parsing apache access log: {args.apache}")
        if args.max_log_lines:
            # simple tail read (same approach as above)
            with open(args.apache, "rb") as f:
                f.seek(0, os.SEEK_END)
                file_size = f.tell()
                block_size = 1024
                data = b""
                lines_found = 0
                while file_size > 0 and lines_found <= args.max_log_lines:
                    read_size = min(block_size, file_size)
                    f.seek(file_size - read_size)
                    chunk = f.read(read_size)
                    data = chunk + data
                    lines_found = data.count(b"\n")
                    file_size -= read_size
                tail = data.decode(errors="ignore").splitlines()[-args.max_log_lines:]
            for line in tail:
                rec = parse_apache_line(line)
                if rec:
                    apache_rows.append(rec)
        else:
            apache_rows = list(parse_log_file(args.apache, parse_apache_line))
        if apache_rows:
            write_csv(os.path.join(args.out_dir, "apache_access_parsed.csv"), apache_rows)
            write_jsonl(os.path.join(args.out_dir, "apache_access_parsed.jsonl"), apache_rows)
            all_rows.extend(apache_rows)

    # 4) Write combined output
    if all_rows:
        write_jsonl(os.path.join(args.out_dir, f"combined_results_{timestamp_now_iso().replace(':','')}.jsonl"), all_rows)
        print(f"[+] Combined results: {len(all_rows)} records")
    else:
        print("[*] No results collected.")

    print("[*] Done.")

if __name__ == "__main__":
    main()
