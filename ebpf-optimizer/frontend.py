"""Read-only Clang frontend. Never emits LLVM IR or an object file."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess


def walk(node):
    yield node
    for child in node.get('inner', []):
        yield from walk(child)


def unwrap(node):
    while node.get('kind') in {'ParenExpr', 'ImplicitCastExpr', 'ConstantExpr'} and len(node.get('inner', [])) == 1:
        node = node['inner'][0]
    return node


def identity(node):
    return unwrap(node).get('referencedDecl', {}).get('id')


class Source:
    def __init__(self, path, flags=(), clang=None):
        self.path = Path(path).resolve()
        self.data = self.path.read_bytes()
        self.clang = clang or os.environ.get('BPF_CLANG') or shutil.which('/opt/homebrew/opt/llvm/bin/clang') or shutil.which('clang')
        if not self.clang:
            raise ValueError('Clang is required for parsing; use --clang or BPF_CLANG')
        repo = Path(__file__).resolve().parent.parent
        defaults = ['-target', 'bpfel', '-D__TARGET_ARCH_x86', '-I', str(repo / 'runtime-testing/include'),
                    '-I', str(repo / 'c2rust_translation/c_bpf_programs/libbpf-tools')]
        # Only preprocessing/target flags are accepted; do not permit compiler actions.
        flags = list(flags)
        takes_value = {'-I', '-isystem', '-iquote', '-include', '-D', '-U', '-target', '--target', '-mcpu', '-std'}
        i = 0
        while i < len(flags):
            arg = flags[i]
            if arg in takes_value:
                if i + 1 >= len(flags):
                    raise ValueError(f'missing value for {arg}')
                i += 2
            elif any(arg.startswith(p) for p in ('-I', '-D', '-U', '--target=', '-mcpu=', '-std=')):
                i += 1
            else:
                raise ValueError(f'unsupported parser flag: {arg}')
        self.command = [self.clang, *defaults, *flags, '-x', 'c', '-fsyntax-only', '-Xclang', '-ast-dump=json', str(self.path)]
        proc = subprocess.run(self.command, capture_output=True)
        if proc.returncode:
            raise ValueError(proc.stderr.decode(errors='replace'))
        self.diagnostics = proc.stderr.decode(errors='replace')
        self.ast = json.loads(proc.stdout)
        self.decls = {n['id']: n for n in walk(self.ast) if n.get('kind') in {'VarDecl', 'ParmVarDecl', 'FunctionDecl', 'EnumConstantDecl'}}
        self.typedefs = {n['name']: n['type'].get('desugaredQualType', n['type']['qualType']) for n in walk(self.ast) if n.get('kind') == 'TypedefDecl'}

    def typ(self, node):
        t = node.get('type', {}).get('desugaredQualType', node.get('type', {}).get('qualType', ''))
        for _ in range(10):
            new = re.sub(r'\b\w+\b', lambda m: self.typedefs.get(m[0], m[0]), t)
            if new == t:
                break
            t = new
        return t

    def integer(self, node):
        t = self.typ(node)
        return not any(x in t for x in ('volatile', '_Atomic', '*', '[')) and bool(re.fullmatch(r'(?:const )?(?:(?:unsigned|signed) )?(?:char|short|int|long|long long|_Bool)(?: int)?', t))

    def bounds(self, node):
        points = [p.get('expansionLoc', p) for p in [node['range']['begin'], node['range']['end']]]
        for p in points:
            if any(k in p for k in ('expansionLoc', 'spellingLoc', 'includedFrom')) or 'offset' not in p:
                raise ValueError('macro expansion or included source')
            if 'file' in p and Path(p['file']).resolve() != self.path:
                raise ValueError('included source')
        a, b = points[0]['offset'], points[1]['offset'] + points[1]['tokLen']
        if not 0 <= a <= b <= len(self.data):
            raise ValueError('invalid source range')
        return a, b

    def text(self, node):
        a, b = self.bounds(node)
        return self.data[a:b].decode()

    def line(self, offset):
        return self.data.count(b'\n', 0, offset) + 1

    def functions(self):
        for n in self.ast.get('inner', []):
            if n.get('kind') != 'FunctionDecl':
                continue
            location = n.get('loc', {})
            location = location.get('expansionLoc', location)
            if 'includedFrom' in location or ('file' in location and Path(location['file']).resolve() != self.path):
                continue
            body = next((c for c in n.get('inner', []) if c.get('kind') == 'CompoundStmt'), None)
            if body:
                try:
                    self.bounds(body)
                except (KeyError, ValueError):
                    continue
                yield n, body
