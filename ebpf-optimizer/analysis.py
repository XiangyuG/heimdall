"""Conservative scalar eligibility. Unknown memory/effects are barriers."""
import re
from frontend import identity, unwrap, walk


class Analysis:
    def __init__(self, source, function, body):
        self.source = source
        self.locals = {n['id'] for n in walk(body) if n.get('kind') == 'VarDecl'}
        self.params = {n['id'] for n in function.get('inner', []) if n.get('kind') == 'ParmVarDecl'}
        self.escaped = set()
        for n in walk(body):
            if n.get('kind') == 'UnaryOperator' and n.get('opcode') == '&':
                target = unwrap(n['inner'][0])
                # &array[index] escapes the array, not the scalar index. Likewise
                # &ptr->field does not take the address of the pointer variable.
                while target.get('kind') in {'ArraySubscriptExpr', 'MemberExpr'}:
                    if target.get('kind') == 'MemberExpr' and target.get('isArrow'):
                        target = {}
                        break
                    target = unwrap(target['inner'][0])
                if identity(target):
                    self.escaped.add(identity(target))

    def constant(self, node):
        """Evaluate a small integer constant subset, rejecting undefined operations."""
        s = self.source
        if not s.integer(node):
            return None
        kind = node.get('kind')
        typ = s.typ(node)
        width = 64 if 'long' in typ else 16 if 'short' in typ else 8 if 'char' in typ else 1 if '_Bool' in typ else 32
        unsigned = 'unsigned' in typ or '_Bool' in typ
        children = node.get('inner', [])
        if kind in {'IntegerLiteral', 'CharacterLiteral'}:
            value = int(node['value'])
        elif kind in {'ParenExpr', 'ConstantExpr', 'ImplicitCastExpr', 'CStyleCastExpr'} and len(children) == 1:
            value = self.constant(children[0])
            if value is None:
                return None
            if kind in {'ImplicitCastExpr', 'CStyleCastExpr'}:
                if '_Bool' in typ:
                    return int(value != 0)
                value &= (1 << width) - 1
                if not unsigned and value >= 1 << (width - 1):
                    value -= 1 << width
        elif kind == 'BinaryOperator' and len(children) == 2:
            a, b = [self.constant(c) for c in children]
            if a is None or b is None:
                return None
            op = node.get('opcode')
            if op in {'<<', '>>'}:
                if not 0 <= b < width or a < 0:
                    return None
                value = a << b if op == '<<' else a >> b
            elif op in {'+', '-', '*', '&', '|', '^'}:
                value = {'+': lambda: a+b, '-': lambda: a-b, '*': lambda: a*b,
                         '&': lambda: a&b, '|': lambda: a|b, '^': lambda: a^b}[op]()
            else:
                return None
        else:
            return None
        if unsigned:
            return value & ((1 << width) - 1)
        return value if -(1 << (width - 1)) <= value < 1 << (width - 1) else None

    def safe(self, node, initialized):
        s = self.source
        if not s.integer(node):
            return False
        if self.constant(node) is not None:
            return True
        n = unwrap(node)
        k = n.get('kind')
        if k in {'IntegerLiteral', 'CharacterLiteral'}:
            return True
        if k == 'DeclRefExpr':
            ident = identity(n)
            decl = s.decls.get(ident, {})
            if decl.get('kind') == 'EnumConstantDecl':
                return True
            return (ident in initialized and ident in self.locals | self.params
                    and ident not in self.escaped and s.integer(decl)
                    and decl.get('storageClass') not in {'static', 'extern'})
        if k == 'CStyleCastExpr':
            return self.safe(n['inner'][0], initialized)
        if k == 'ArraySubscriptExpr':
            base, index = n['inner']
            ident = identity(base)
            decl = s.decls.get(ident, {})
            match = re.fullmatch(r'(?:unsigned |signed )?char\[(\d+)\]', s.typ(decl))
            index = unwrap(index)
            return bool(match and ident in self.locals and ident in initialized
                        and index.get('kind') == 'IntegerLiteral'
                        and 0 <= int(index['value']) < int(match[1]))
        if k == 'UnaryOperator' and n.get('opcode') in {'!', '~', '+'}:
            return self.safe(n['inner'][0], initialized)
        if k == 'UnaryOperator' and n.get('opcode') == '-':
            return 'unsigned' in s.typ(n) and self.safe(n['inner'][0], initialized)
        if k == 'BinaryOperator':
            op = n.get('opcode')
            if op in {'==', '!=', '<', '<=', '>', '>=', '&', '|', '^', '&&', '||'}:
                return all(self.safe(c, initialized) for c in n['inner'])
            if op in {'+', '-', '*'} and 'unsigned' in s.typ(n):
                return all(self.safe(c, initialized) for c in n['inner'])
            # Division, shifts and signed arithmetic need stronger domain facts.
        if k == 'ConditionalOperator':
            return all(self.safe(c, initialized) for c in n['inner'])
        return False

    def reason(self, node):
        nodes = list(walk(node))
        if any(n.get('kind') == 'CallExpr' for n in nodes):
            return 'contains a call; evaluation order is preserved'
        if any('volatile' in self.source.typ(n) or '_Atomic' in self.source.typ(n) for n in nodes):
            return 'contains a volatile or atomic access'
        if any('*' in self.source.typ(n) or n.get('kind') in {'MemberExpr', 'ArraySubscriptExpr'} for n in nodes):
            return 'pointer or memory guard; access is preserved'
        return 'not a supported, definitely initialized, safe scalar region'
