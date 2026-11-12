"""Compose integer predicates and selections with unsigned 64-bit arithmetic."""
from frontend import unwrap
from ir import Expression


class Scalars:
    def __init__(self, source, analysis):
        self.s, self.a = source, analysis
        self.counter = 0

    def names(self, count):
        while True:
            self.counter += 1
            prefix = f'__ebpf_opt_{self.counter}_'
            if prefix.encode() not in self.s.data:
                return [prefix + str(i) for i in range(count)]

    def bit(self, text):
        x, = self.names(1)
        return f'({{ unsigned long long {x} = (unsigned long long)({text}); (int)(({x} | (0ULL - {x})) >> 63); }})'

    def select(self, pred, yes, no, typ):
        p, a, b, m = self.names(4)
        return (f'({{ unsigned long long {p} = ({pred}); unsigned long long {a} = ({yes}); '
                f'unsigned long long {b} = ({no}); unsigned long long {m} = 0ULL - {p}; '
                f'({typ})({b} ^ (({a} ^ {b}) & {m})); }})')

    def comparison(self, op, left, right, signed):
        x, y, z = self.names(3)
        bias = ' ^ 0x8000000000000000ULL' if signed and op not in {'==', '!='} else ''
        prefix = (f'({{ unsigned long long {x} = ((unsigned long long)({left})){bias}; '
                  f'unsigned long long {y} = ((unsigned long long)({right})){bias}; ')
        if op in {'==', '!='}:
            tail = f'unsigned long long {z} = {x} ^ {y}; (int)((({z} | (0ULL - {z})) >> 63)'
            return prefix + tail + (' ^ 1ULL' if op == '==' else '') + '); })'
        if op in {'>', '<='}:
            x, y = y, x
        # Borrow-out of unsigned subtraction; valid over the complete u64 domain.
        bit = f'(((~{x} & {y}) | (~({x} ^ {y}) & ({x} - {y}))) >> 63)'
        return prefix + f'(int)({bit}' + (' ^ 1ULL' if op in {'<=', '>='} else '') + '); })'

    def lower(self, node, initialized):
        n = unwrap(node)
        original = self.s.text(n)
        points = list(n.get('range', {}).values())
        if (len(points) == 2 and all('expansionLoc' in p for p in points)
                and points[0]['expansionLoc'].get('offset') == points[1]['expansionLoc'].get('offset')):
            return Expression(original)
        if not self.a.safe(node, initialized):
            return Expression(original)
        children = n.get('inner', [])
        kind, op = n.get('kind'), n.get('opcode')
        if kind == 'BinaryOperator' and op in {'==', '!=', '<', '<=', '>', '>='}:
            left, right = [f'({self.s.typ(c)})({self.lower(c, initialized).text})' for c in children]
            signed = 'unsigned' not in self.s.typ(children[0])
            return Expression(self.comparison(op, left, right, signed), True)
        if kind == 'BinaryOperator' and op in {'&&', '||'}:
            # Same-polarity equality chains need only one final zero test.
            leaves = []
            def flatten(x):
                x = unwrap(x)
                if x.get('kind') == 'BinaryOperator' and x.get('opcode') == op:
                    for c in x['inner']:
                        flatten(c)
                else:
                    leaves.append(x)
            flatten(n)
            wanted = '!=' if op == '||' else '=='
            if all(x.get('kind') == 'BinaryOperator' and x.get('opcode') == wanted for x in leaves):
                terms = []
                for leaf in leaves:
                    a, b = [f'((unsigned long long)(({self.s.typ(c)})({self.lower(c, initialized).text})))' for c in leaf['inner']]
                    terms.append(f'({a} ^ {b})')
                bit = self.bit(' | '.join(terms))
                return Expression(f'({bit} ^ 1)' if op == '&&' else bit, True)
            left, right = [self.bit(self.lower(c, initialized).text) for c in children]
            return Expression(f'({left} {"&" if op == "&&" else "|"} {right})', True)
        if kind == 'UnaryOperator' and op == '!':
            return Expression(f'({self.bit(self.lower(children[0], initialized).text)} ^ 1)', True)
        if kind == 'ConditionalOperator' and 'unsigned' in self.s.typ(n):
            p, a, b = [self.lower(c, initialized).text for c in children]
            return Expression(self.select(self.bit(p), a, b, self.s.typ(n)), True)
        # Preserve casts/promotions and arithmetic text while composing child rewrites.
        a, b = self.s.bounds(n)
        data = self.s.data[a:b]
        edits = []
        for c in children:
            result = self.lower(c, initialized)
            if result.changed:
                lo, hi = self.s.bounds(unwrap(c))
                edits.append((lo - a, hi - a, result.text.encode()))
        for lo, hi, text in sorted(edits, reverse=True):
            data = data[:lo] + text + data[hi:]
        return Expression(data.decode(), bool(edits))
