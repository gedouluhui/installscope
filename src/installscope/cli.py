import argparse
import json
import sys
from pathlib import Path

from .analysis import audit_wheels
from .examples import demo
from .pipreport import audit_pip_report
from .report import atomic_write, to_html, validate_outputs


class StructuredParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


_EXAMPLES = """examples:
  installscope demo --output demo
  installscope audit --pip-report report.json --wheelhouse wheels --json audit.json
"""


def unique_object(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError('duplicate scheme key')
        data[key] = value
    return data


def main(argv=None):
    p = StructuredParser(
        prog='installscope',
        description='Analyze wheel payload destination conflicts without installing packages.',
        epilog=_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='command', required=True)
    a = sub.add_parser('audit')
    a.add_argument('wheels', nargs='*')
    a.add_argument('--pip-report', help='pip install --report JSON describing the resolved selection')
    a.add_argument('--wheelhouse', help='local directory containing the selected wheel artifacts')
    a.add_argument('--target-python-version', help='caller-declared pip resolver Python version, e.g. 3.10')
    a.add_argument('--target-platform', help='caller-declared pip resolver platform tag, e.g. win_amd64')
    a.add_argument('--platform', choices=['posix', 'macos', 'windows'], default='posix')
    a.add_argument('--scheme')
    a.add_argument('--json')
    a.add_argument('--html')
    for key, default in [('archive-bytes', 268435456), ('uncompressed-bytes', 536870912), ('members', 20000), ('metadata-bytes', 2097152)]:
        a.add_argument('--max-' + key, type=int, default=default)
    sub.add_parser('demo').add_argument('--output', required=True)
    try:
        args = p.parse_args(argv)
        if args.command == 'demo':
            statuses = demo(args.output)
            print(json.dumps(statuses))
            return 0 if statuses == {'clear': 'CLEAR', 'collision': 'CONFLICT'} else 2
        if bool(args.pip_report) != bool(args.wheelhouse):
            raise ValueError('--pip-report and --wheelhouse must be supplied together')
        if args.pip_report and args.wheels:
            raise ValueError('positional wheels cannot be combined with --pip-report/--wheelhouse')
        if (args.target_python_version or args.target_platform) and not args.pip_report:
            raise ValueError('--target-python-version and --target-platform require --pip-report/--wheelhouse')
        if not args.pip_report and not args.wheels:
            raise ValueError('provide wheel paths or --pip-report with --wheelhouse')
        inputs = args.wheels + ([args.scheme] if args.scheme else [])
        if args.pip_report:
            inputs.append(args.pip_report)
            # Protect every potential input before any report output is written.
            from .pipreport import wheelhouse_paths
            inputs.extend(str(path) for path in wheelhouse_paths(args.wheelhouse))
        validate_outputs([args.json, args.html], inputs)
        scheme = None
        if args.scheme:
            with Path(args.scheme).open('rb') as stream:
                raw = stream.read(2097153)
            if len(raw) > 2097152:
                raise ValueError('scheme JSON size limit exceeded')
            scheme = json.loads(raw, object_pairs_hook=unique_object)
            if not isinstance(scheme, dict):
                raise ValueError('an explicitly supplied scheme must be a JSON object; omit --scheme for defaults')
        if args.pip_report:
            report = audit_pip_report(args.pip_report, args.wheelhouse, platform=args.platform, scheme=scheme,
                                      max_archive_bytes=args.max_archive_bytes,
                                      max_uncompressed_bytes=args.max_uncompressed_bytes,
                                      max_members=args.max_members, max_metadata_bytes=args.max_metadata_bytes,
                                      target_python_version=args.target_python_version,
                                      target_platform=args.target_platform)
        else:
            report = audit_wheels(args.wheels, platform=args.platform, scheme=scheme,
                                  max_archive_bytes=args.max_archive_bytes, max_uncompressed_bytes=args.max_uncompressed_bytes,
                                  max_members=args.max_members, max_metadata_bytes=args.max_metadata_bytes)
        text = json.dumps(report, indent=2, allow_nan=False, ensure_ascii=True)
        if args.json:
            atomic_write(args.json, text + '\n')
        if args.html:
            atomic_write(args.html, to_html(report))
        print(text)
        return {'CLEAR': 0, 'CONFLICT': 1, 'ERROR': 2, 'INCOMPLETE': 3}[report['status']]
    except (ValueError, OSError) as exc:
        print(json.dumps({'status': 'ERROR', 'error': str(exc) if isinstance(exc, ValueError) else type(exc).__name__}))
        return 2


if __name__ == '__main__':
    sys.exit(main())
