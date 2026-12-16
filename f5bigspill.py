#!/usr/bin/env python3
import argparse
import ipaddress
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import urllib3

__version__ = "1.0.0"

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
TLS_PORTS = {443, 8443, 4443, 10443}

STD = re.compile(r"^(\d{1,10})\.(\d{1,5})\.0000$")
MAPPED = re.compile(r"^(?:rd\d+o)?0{20}ffff([0-9a-f]{8})o(\d{1,5})$", re.I)
HEX4 = re.compile(r"^(?:rd\d+o)?([0-9a-f]{8})o(\d{1,5})$", re.I)
VI = re.compile(r"^(?:rd\d+\.)?vi([0-9a-f]{32})\.(\d{1,5})", re.I)


def paint(code):
    return f"\033[{code}m" if USE_COLOR else ""


BOLD, DIM, RED, GREEN, YELLOW, CYAN, MAGENTA, RESET = (
    paint(c) for c in ("1", "2", "31", "32", "33", "36", "35", "0")
)


def banner():
    print(
        f"\n  {BOLD}bigSpill{RESET} {DIM}v{__version__}{RESET}\n"
        f"  {DIM}f5 big-ip cookie topology disclosure · github.com/robotshell{RESET}\n",
        file=sys.stderr,
    )


def info(msg):
    print(f"{CYAN}[*]{RESET} {msg}", file=sys.stderr)


def warn(msg):
    print(f"{YELLOW}[!]{RESET} {msg}", file=sys.stderr)


def fail(msg):
    print(f"{RED}[x]{RESET} {msg}", file=sys.stderr)
    sys.exit(1)


def le_ip(value):
    return ".".join(str((value >> (8 * i)) & 0xFF) for i in range(4))


def hex_ip(value):
    return ".".join(str(int(value[i:i + 2], 16)) for i in (0, 2, 4, 6))


def swap16(port):
    return ((port & 0xFF) << 8) | ((port >> 8) & 0xFF)


def decode_cookie(value):
    value = value.strip().strip('"')
    if value.startswith("!") or value.lower().startswith("rd") and "!" in value:
        return {"kind": "encrypted", "address": None}

    m = STD.match(value)
    if m:
        return {"kind": "IPv4", "address": f"{le_ip(int(m.group(1)))}:{swap16(int(m.group(2)))}"}

    m = MAPPED.match(value)
    if m:
        return {"kind": "IPv4", "address": f"{hex_ip(m.group(1))}:{int(m.group(2))}"}

    m = HEX4.match(value)
    if m:
        return {"kind": "IPv4", "address": f"{hex_ip(m.group(1))}:{int(m.group(2))}"}

    m = VI.match(value)
    if m:
        ip = ipaddress.IPv6Address(int(m.group(1), 16)).compressed
        return {"kind": "IPv6", "address": f"[{ip}]:{swap16(int(m.group(2)))}"}

    return None


def pool_name(cookie_name):
    name = cookie_name
    if name.startswith("BIGipServer"):
        name = name[len("BIGipServer"):]
    return name.replace("~", "/")


def looks_like_f5(name, value):
    return name.startswith("BIGipServer") or decode_cookie(value) is not None


def build_targets(entry, ports, path):
    entry = entry.strip()
    if not entry:
        return []
    if entry.startswith(("http://", "https://")):
        return [entry]
    host = entry.split("/")[0]
    if ":" in host and not host.startswith("["):
        host, _, port = host.rpartition(":")
        ports = [int(port)]
    targets = []
    for port in ports:
        scheme = "https" if port in TLS_PORTS else "http"
        targets.append(f"{scheme}://{host}:{port}{path}")
    return targets


class Scanner:
    def __init__(self, args):
        self.timeout = args.timeout
        self.verify = not args.insecure
        self.proxies = {"http": args.proxy, "https": args.proxy} if args.proxy else None
        self.headers = {"User-Agent": args.user_agent}
        for h in args.header or []:
            if ":" in h:
                k, v = h.split(":", 1)
                self.headers[k.strip()] = v.strip()

    def probe(self, url):
        try:
            r = requests.get(
                url, headers=self.headers, timeout=self.timeout,
                verify=self.verify, proxies=self.proxies, allow_redirects=False,
            )
        except requests.RequestException:
            return None

        cookies = []
        for cookie in r.cookies:
            if not looks_like_f5(cookie.name, cookie.value):
                continue
            decoded = decode_cookie(cookie.value)
            cookies.append({
                "name": cookie.name,
                "pool": pool_name(cookie.name),
                "value": cookie.value,
                "kind": decoded["kind"] if decoded else "unknown",
                "member": decoded["address"] if decoded else None,
            })
        if not cookies:
            return None
        return {"url": url, "status": f"{r.status_code} {r.reason}".strip(), "cookies": cookies}


def show(result):
    print(f"{GREEN}[+]{RESET} {BOLD}{result['url']}{RESET} {DIM}{result['status']}{RESET}")
    for c in result["cookies"]:
        print(f"    {YELLOW}{c['name']}{RESET} = {c['value']}")
        if c["member"]:
            print(f"      {MAGENTA}->{RESET} {BOLD}{c['member']}{RESET} {DIM}[{c['kind']} · pool {c['pool']}]{RESET}")
        else:
            print(f"      {DIM}-> {c['kind']}, not decodable (cookie encryption may be enabled){RESET}")


def read_entries(args):
    entries = []
    if args.url:
        entries.append(args.url)
    if args.list:
        try:
            with open(args.list, encoding="utf-8") as fh:
                entries += [l.strip() for l in fh if l.strip() and not l.startswith("#")]
        except OSError as e:
            fail(f"can't read {args.list}: {e.strerror}")
    if not entries and not sys.stdin.isatty():
        entries += [l.strip() for l in sys.stdin if l.strip()]
    return entries


def parse_ports(value):
    ports = []
    for part in value.split(","):
        part = part.strip()
        if part.isdigit():
            ports.append(int(part))
    return ports or [443, 80]


def parse_args():
    p = argparse.ArgumentParser(
        prog="bigspill",
        description="Decode F5 BIG-IP persistence cookies to reveal internal pool members",
        formatter_class=lambda prog: argparse.HelpFormatter(prog, max_help_position=30),
    )
    p.add_argument("-u", "--url", help="single target: url, host or host:port")
    p.add_argument("-l", "--list", help="file with one target per line")
    p.add_argument("--ports", type=parse_ports, default=[443, 80], help="ports for bare hosts (default 443,80)")
    p.add_argument("--path", default="/", help="request path (default /)")
    p.add_argument("-T", "--threads", type=int, default=20, help="concurrent requests (default 20)")
    p.add_argument("--timeout", type=float, default=8, help="request timeout (default 8)")
    p.add_argument("-H", "--header", action="append", help="extra header, can be repeated")
    p.add_argument("-ua", "--user-agent", default=UA, help="custom user agent")
    p.add_argument("-p", "--proxy", help="http or socks5 proxy")
    p.add_argument("-k", "--insecure", action="store_true", help="skip tls verification")
    p.add_argument("-o", "--output", help="save decoded members to a text file")
    p.add_argument("--json", help="save full results to a json file")
    p.add_argument("-v", "--version", action="version", version=f"bigSpill {__version__}")
    return p, p.parse_args()


def main():
    parser, args = parse_args()
    banner()

    if args.insecure:
        urllib3.disable_warnings()

    entries = read_entries(args)
    if not entries:
        parser.print_usage(sys.stderr)
        fail("no target given, use -u, -l or pipe them through stdin")

    targets = []
    for entry in entries:
        targets.extend(build_targets(entry, args.ports, args.path))
    targets = list(dict.fromkeys(targets))

    info(f"scanning {len(targets)} target(s)")

    scanner = Scanner(args)
    results = []
    try:
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            futures = [pool.submit(scanner.probe, t) for t in targets]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    results.append(result)
                    show(result)
    except KeyboardInterrupt:
        warn("interrupted")

    members = sorted({c["member"] for r in results for c in r["cookies"] if c["member"]})
    pools = sum(1 for r in results for c in r["cookies"] if c["member"])
    print(file=sys.stderr)
    info(f"{len(results)} host(s) returned an F5 cookie, {pools} pool member(s) disclosed")

    if args.output and members:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write("\n".join(members) + "\n")
        info(f"members saved to {args.output}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2, ensure_ascii=False)
        info(f"results saved to {args.json}")


if __name__ == "__main__":
    main()
