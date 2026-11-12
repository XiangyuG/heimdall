"""Narrow whole-body recognition of the observed log2 algorithm, independent of names."""
import re
from frontend import identity, walk
from ir import Edit


def tokens(text):
    text = re.sub(r'/\*.*?\*/|//[^\n]*', '', text, flags=re.S)
    return re.findall(r'0[xX][0-9a-fA-F]+|\w+|>>=|<<|>>|\|=|[^\s]', text)


def canonical(source, body, names):
    return [names.get(t, t.lower() if t.startswith(('0x', '0X')) else t) for t in tokens(source.text(body))]


SMALL = tokens('''{ u32 shift, r;
 r = (v > 0xffff) << 4; v >>= r;
 shift = (v > 0xff) << 3; v >>= shift; r |= shift;
 shift = (v > 0xf) << 2; v >>= shift; r |= shift;
 shift = (v > 0x3) << 1; v >>= shift; r |= shift;
 r |= (v >> 1); return r; }''')
LARGE = tokens('''{ u32 hi = v >> 32;
 if (hi) return log2(hi) + 32; else return log2(v); }''')


def body64():
    return '''{
    unsigned long long __ebpf_log_v = v;
    unsigned long long __ebpf_log_s = (((__ebpf_log_v >> 32) + 0xffffffffULL) >> 32) << 5;
    unsigned long long __ebpf_log_r = __ebpf_log_s;
    __ebpf_log_v >>= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xffff0000ULL) >> 32) << 4;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xffffff00ULL) >> 32) << 3;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xfffffff0ULL) >> 32) << 2;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xfffffffcULL) >> 32) << 1;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    return __ebpf_log_r | (__ebpf_log_v >> 1);
}'''


def discover(source):
    edits, small = [], set()
    funcs = list(source.functions())
    for fn, body in funcs:
        if source.typ(fn).split('(')[0].strip() not in {'unsigned long', 'unsigned long long'}:
            continue
        params = [n for n in fn.get('inner', []) if n.get('kind') == 'ParmVarDecl']
        locals_ = [n for n in walk(body) if n.get('kind') == 'VarDecl']
        if len(params) != 1 or len(locals_) != 2:
            continue
        if any(source.typ(n) != 'unsigned int' for n in params + locals_):
            continue
        names = {params[0]['name']: 'v', locals_[0]['name']: 'shift', locals_[1]['name']: 'r'}
        # Typedef spelling may vary; normalize only known 32-bit unsigned aliases.
        names.update({k: 'u32' for k in source.typedefs if source.typ({'type': {'qualType': k}}) == 'unsigned int'})
        if canonical(source, body, names) == SMALL:
            small.add(fn['id'])
            text = body64().replace('= v;', '= ' + params[0]['name'] + ';')
            if not any(n.get('name', '').startswith('__ebpf_log_') for n in walk(fn)) and b'__ebpf_log_' not in source.data:
                edits.append(Edit(*source.bounds(body), text))
    for fn, body in funcs:
        if source.typ(fn).split('(')[0].strip() not in {'unsigned long', 'unsigned long long'}:
            continue
        params = [n for n in fn.get('inner', []) if n.get('kind') == 'ParmVarDecl']
        locals_ = [n for n in walk(body) if n.get('kind') == 'VarDecl']
        calls = [n for n in walk(body) if n.get('kind') == 'CallExpr']
        if len(params) != 1 or len(locals_) != 1 or len(calls) != 2:
            continue
        if source.typ(params[0]) not in {'unsigned long', 'unsigned long long'} or source.typ(locals_[0]) != 'unsigned int':
            continue
        if not all(identity(c['inner'][0]) in small for c in calls):
            continue
        callee = source.decls[identity(calls[0]['inner'][0])]['name']
        if identity(calls[0]['inner'][0]) != identity(calls[1]['inner'][0]):
            continue
        names = {params[0]['name']: 'v', locals_[0]['name']: 'hi', callee: 'log2'}
        names.update({k: 'u32' for k in source.typedefs if source.typ({'type': {'qualType': k}}) == 'unsigned int'})
        if canonical(source, body, names) == LARGE and b'__ebpf_log_' not in source.data:
            edits.append(Edit(*source.bounds(body), body64().replace('= v;', '= ' + params[0]['name'] + ';')))
    return edits
