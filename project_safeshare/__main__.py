"""Project SafeShare command-line entrypoint."""
import argparse
import json
import sys
from . import __version__
from .scanner import Policy, PolicyError, load_policy, scan


def main(argv=None):
    parser = argparse.ArgumentParser(description='Offline, read-only project release-hygiene check (not a security certification).')
    parser.add_argument('directory', help='local directory to inspect')
    parser.add_argument('--policy', help='optional JSON policy file')
    parser.add_argument('--json', action='store_true', help='machine-readable report')
    parser.add_argument('--show-paths', action='store_true', help='include relative paths except known secret-like matches; filenames may be sensitive')
    parser.add_argument('--version', action='version', version=__version__)
    args = parser.parse_args(argv)
    try:
        report = scan(args.directory, load_policy(args.policy) if args.policy else Policy(), show_paths=args.show_paths)
    except PolicyError as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        print(f"Status: {report['status']} (not a security certification)")
        print(f"Scanned: {report['scanned_count']} | Review: {report['review_count']} | Excluded: {report['excluded_count']} | Bytes: {report['bytes_read']}")
        for entry in report['entries']:
            codes = ', '.join(entry['codes']) or 'none'
            path = (' | ' + json.dumps(entry['path'], ensure_ascii=True)) if 'path' in entry else ''
            print(f"#{entry['id']} | {entry['status']} | {codes}{path}")
        for code in report['summary_codes']:
            print('Summary: ' + code)
    return 1 if report['status'] == 'review' else 0


if __name__ == '__main__':
    raise SystemExit(main())
