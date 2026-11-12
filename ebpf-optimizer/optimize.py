#!/usr/bin/env python3
"""Generate an optimized companion C file using Clang only as a parser."""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
from frontend import Source
from engine import optimize


def lines(pair):
    return str(pair[0]) if pair[0] == pair[1] else f'{pair[0]}–{pair[1]}'


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    flags = []
    if '--' in args:
        pos = args.index('--')
        args, flags = args[:pos], args[pos + 1:]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--output', '-o', type=Path)
    parser.add_argument('--report', type=Path, help='JSON report path (default: OUTPUT.report.json)')
    parser.add_argument('--clang', help='Clang executable used for AST parsing only')
    options = parser.parse_args(args)
    path = options.source.resolve()
    output = (options.output or path.with_name(path.stem + '.optimized' + path.suffix)).resolve()
    report = (options.report or Path(str(output) + '.report.json')).resolve()
    try:
        if len({path, output, report}) != 3:
            raise ValueError('input, output, and report must be distinct paths')
        # Exclusive output creation prevents accidental overwrites, including hard links.
        if output.exists() or report.exists():
            raise ValueError('output or report already exists; choose new output paths')
        source = Source(path, flags, options.clang)
        data, result = optimize(source)
        result.update(input=str(path), output=str(output), parser_command=source.command,
                      parser_diagnostics=source.diagnostics)
        with output.open('xb') as f:
            f.write(data)
        with report.open('x') as f:
            json.dump(result, f, indent=2)
            f.write('\n')
        print('Applied:')
        for item in result['applied']:
            print(f"  {path}:{lines(item['input_lines'])} → {output}:{lines(item['output_lines'])}")
            if len(item['conditional_lines']) > 1:
                print('    Original conditional lines: ' + ', '.join(map(str, item['conditional_lines'])))
        if not result['applied']:
            print('  None (an unchanged companion was written).')
        print('Skipped:')
        for item in result['skipped']:
            print(f"  {path}:{lines(item['input_lines'])}\n    Reason: {item['reason']}")
        if not result['skipped']:
            print('  None.')
        print(f'Report: {report}')
        return 0
    except (OSError, ValueError, KeyError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
