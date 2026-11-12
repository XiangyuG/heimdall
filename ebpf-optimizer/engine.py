"""Discover edits on original source; recursive expression lowering composes rules."""
from frontend import identity, unwrap, walk
from analysis import Analysis
from ir import Edit
from rules.logarithm import discover
from rules.scalars import Scalars


COMPARISONS = {'==', '!=', '<', '<=', '>', '>='}


def conditional(n):
    return (n.get('kind') in {'IfStmt', 'ConditionalOperator', 'SwitchStmt', 'ForStmt', 'WhileStmt', 'DoStmt'}
            or n.get('kind') == 'BinaryOperator' and n.get('opcode') in COMPARISONS | {'&&', '||'}
            or n.get('kind') == 'UnaryOperator' and n.get('opcode') == '!')


def assignment(node):
    n = unwrap(node)
    if n.get('kind') == 'CompoundStmt' and len(n.get('inner', [])) == 1:
        n = unwrap(n['inner'][0])
    if n.get('kind') == 'BinaryOperator' and n.get('opcode') == '=':
        return n['inner']
    return None


def optimize(source):
    edits = discover(source)
    skipped = []
    conditions = []
    for fn, body in source.functions():
        analysis = Analysis(source, fn, body)
        scalar = Scalars(source, analysis)
        for n in walk(body):
            if conditional(n):
                try:
                    conditions.append((source.bounds(n), analysis.reason(n), n.get('kind')))
                except (ValueError, KeyError):
                    pass
        if any(e.start == source.bounds(body)[0] for e in edits):
            continue

        def expression(n, initialized):
            try:
                # Never replace an operator whose spelling belongs to a macro body.
                points = list(n.get('range', {}).values())
                if (len(points) == 2 and all('expansionLoc' in p for p in points)
                        and points[0]['expansionLoc'].get('offset') == points[1]['expansionLoc'].get('offset')):
                    return
                result = scalar.lower(n, initialized)
                if result.changed:
                    edits.append(Edit(*source.bounds(unwrap(n)), result.text))
                    return
            except (KeyError, ValueError):
                pass
            # Unsafe enclosing expressions may contain safe, independently evaluated predicates.
            for c in n.get('inner', []):
                expression(c, initialized)

        def statement(n, initialized):
            initialized = set(initialized)
            k = n.get('kind')
            children = n.get('inner', [])
            if k == 'CompoundStmt':
                for c in children:
                    initialized = statement(c, initialized)
                return initialized
            if k == 'DeclStmt':
                for decl in children:
                    for init in decl.get('inner', []):
                        expression(init, initialized)
                    if decl.get('init'):
                        initialized.add(decl['id'])
                return initialized
            if k == 'IfStmt' and len(children) in {2, 3}:
                cond, yes = children[:2]
                no = children[2] if len(children) == 3 else None
                ay, an = assignment(yes), assignment(no) if no else None
                if ay:
                    lhs, rhs = ay
                    ident = identity(lhs)
                    fallback = an[1] if an and identity(an[0]) == ident else lhs if no is None else None
                    if (fallback is not None and unwrap(lhs).get('kind') == 'DeclRefExpr'
                            and ident in analysis.locals | analysis.params and ident not in analysis.escaped
                            and 'unsigned' in source.typ(lhs) and source.integer(source.decls.get(ident, {}))
                            and source.decls.get(ident, {}).get('storageClass') not in {'static', 'extern'}
                            and all(analysis.safe(x, initialized) for x in (cond, rhs, fallback))):
                        try:
                            p = scalar.bit(scalar.lower(cond, initialized).text)
                            a = scalar.lower(rhs, initialized).text
                            b = scalar.lower(fallback, initialized).text
                            text = source.text(lhs) + ' = ' + scalar.select(p, a, b, source.typ(lhs)) + ';'
                            start, end = source.bounds(n)
                            # An expression-statement's AST range excludes its semicolon.
                            if source.data[end:end+1] == b';':
                                end += 1
                            edits.append(Edit(start, end, text))
                            initialized.add(ident)
                            return initialized
                        except (KeyError, ValueError):
                            pass
                expression(cond, initialized)
                left = statement(yes, initialized)
                right = statement(no, initialized) if no else initialized
                return left & right
            if k == 'LabelStmt':
                state = set(analysis.params) - analysis.escaped
                for c in children:
                    state = statement(c, state)
                return state
            if k in {'ForStmt', 'WhileStmt', 'DoStmt', 'SwitchStmt', 'GotoStmt'}:
                # Initial version does not infer initialization across loop/goto control flow.
                return set(analysis.params) - analysis.escaped
            if k == 'CallExpr':
                # Explicit BPF helper contract: helper 16 fills the whole comm buffer,
                # including zero-fill on failure (bpf_helper_defs.h).
                callee = source.decls.get(identity(children[0]), {}) if children else {}
                nums = [x.get('value') for x in walk(callee) if x.get('kind') == 'IntegerLiteral']
                if callee.get('name') == 'bpf_get_current_comm' and nums == ['16'] and len(children) == 3:
                    arg = unwrap(children[1])
                    if arg.get('opcode') == '&':
                        arg = unwrap(arg['inner'][0])
                    ident = identity(arg)
                    size = unwrap(children[2])
                    if (ident in analysis.locals and size.get('kind') == 'UnaryExprOrTypeTraitExpr'
                            and size.get('name') == 'sizeof' and size.get('inner')
                            and identity(size['inner'][0]) == ident):
                        initialized.add(ident)
                return initialized
            pair = assignment(n)
            if pair:
                expression(pair[1], initialized)
                if unwrap(pair[0]).get('kind') == 'DeclRefExpr':
                    initialized.add(identity(pair[0]))
                return initialized
            expression(n, initialized)
            return initialized

        # Forward gotos can only bypass initialization; reset facts at each label.
        # Back edges/indirect jumps require a CFG and are declined in this version.
        labels = {n.get('declId'): n for n in walk(body) if n.get('kind') == 'LabelStmt'}
        unsupported = False
        for n in walk(body):
            if n.get('kind') == 'IndirectGotoStmt':
                unsupported = True
            if n.get('kind') == 'GotoStmt':
                target = labels.get(n.get('targetLabelDeclId'))
                try:
                    if target is None or source.bounds(target)[0] <= source.bounds(n)[0]:
                        unsupported = True
                except (KeyError, ValueError):
                    unsupported = True
        if not unsupported:
            statement(body, analysis.params)

    edits.sort(key=lambda e: e.start)
    for left, right in zip(edits, edits[1:]):
        if left.end > right.start:
            raise ValueError('overlapping edits; no output written')
    applied = []
    data = source.data
    shift = 0
    for e in edits:
        replacement = e.text.encode()
        start, end = e.start + shift, e.end + shift
        data = data[:start] + replacement + data[end:]
        applied.append({'input_lines': [source.line(e.start), source.line(e.end - 1)],
                        '_output_start': start, '_output_end': start + len(replacement),
                        'conditional_lines': sorted({source.line(a) for (a, b), _, _ in conditions if e.start <= a and b <= e.end})})
        shift += len(replacement) - (e.end - e.start)
    for item in applied:
        a, b = item.pop('_output_start'), item.pop('_output_end')
        item['output_lines'] = [data.count(b'\n', 0, a) + 1, data.count(b'\n', 0, b - 1) + 1]
    seen = set()
    for (a, b), reason, kind in conditions:
        if any(e.start <= a and b <= e.end for e in edits):
            continue
        # Retained enclosing control still deserves a report even if its predicate changed.
        lines = (source.line(a), source.line(b - 1))
        if lines in seen:
            continue
        seen.add(lines)
        if any(a <= e.start and e.end <= b for e in edits):
            reason = 'control flow retained; a nested expression was rewritten'
        skipped.append({'input_lines': list(lines), 'reason': reason})
    return data, {'applied': applied, 'skipped': skipped,
                  'scope': 'source rewrites only; no BPF compilation or equivalence verification'}
