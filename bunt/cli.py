import argparse
import json
import sys
from http.client import HTTPException
from .banner import BANNER
from .report import render
from .scanner import scan

def build_parser():
    parser = argparse.ArgumentParser(prog="bunt", description="Web security headers scanner")
    parser.add_argument("-f", metavar="SITE", required=True, help="target site")
    speed = parser.add_mutually_exclusive_group()
    speed.add_argument("-t", metavar="SEC", type=float, help="seconds to wait between requests")
    speed.add_argument("-a", action="store_true", help="fast mode: 10 parallel requests")
    parser.add_argument("-m", metavar="N", type=int, default=20, help="max pages (1-200)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    return parser

def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 1 <= args.m <= 200:
        parser.error("-m must be between 1 and 200")
    if args.t is not None and not 0 <= args.t <= 3600:
        parser.error("-t must be between 0 and 3600")
    delay = args.t if args.t is not None else (0 if args.a else 0.5)
    if not args.json:
        print(BANNER)
    try:
        result = scan(args.f, delay, 10 if args.a else 1, args.m)
    except (OSError, ValueError, HTTPException) as error:
        sys.exit(f"Error: {error}")
    except KeyboardInterrupt:
        sys.exit("\nStopped")
    print(json.dumps(result, indent=2) if args.json else render(result))
