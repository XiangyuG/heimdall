#!/usr/bin/env python3
"""Run verify_equivalence.py unchanged, but save the SMT-LIB2 query it checks.

Usage: smt_dump.py OUTPUT.smt2 <verify_equivalence.py arguments...>

verify_equivalence.py is imported and its main() is called with the given
arguments, so the verification itself behaves exactly as in run.sh. The only
difference is that z3.Solver.check is wrapped: right before the equivalence
solver in verify_equivalence_ite runs (other checks pass through untouched),
the full set of assertions (both sides' path formulas, input constraints and
the mismatch condition) is written to OUTPUT.smt2, and the solver verdict is
appended as a trailing comment once the check returns.
"""
import os
import sys

script_dir = os.path.dirname(os.path.abspath(__file__))
verifier_dir = os.path.normpath(os.path.join(script_dir, "../../../c2rust_translation"))

if len(sys.argv) < 3:
    print(__doc__.strip(), file=sys.stderr)
    sys.exit(2)

out_path = os.path.abspath(sys.argv[1])
verifier_args = sys.argv[2:]
sys.path.insert(0, verifier_dir)

import z3  # noqa: E402

_orig_check = z3.Solver.check
_dumps = 0


def _dumping_check(self, *assumptions):
    global _dumps
    # angr/claripy also call z3.Solver.check for path feasibility during
    # symbolic execution; only dump the equivalence query itself.
    if sys._getframe(1).f_code is not _target_code:
        return _orig_check(self, *assumptions)
    _dumps += 1
    path = out_path if _dumps == 1 else f"{out_path}.{_dumps}"
    with open(path, "w") as f:
        f.write(f"; SMT query from verify_equivalence.py {' '.join(verifier_args)}\n")
        f.write(f"; assertions: {len(self.assertions())}\n")
        f.write(self.to_smt2())
    result = _orig_check(self, *assumptions)
    with open(path, "a") as f:
        f.write(f"; z3 result: {result}\n")
    print(f"[smt] wrote {path} (z3 result: {result})", file=sys.stderr, flush=True)
    return result


z3.Solver.check = _dumping_check

import verify_equivalence  # noqa: E402

_target_code = verify_equivalence.verify_equivalence_ite.__code__

try:
    verify_equivalence.main([os.path.join(verifier_dir, "verify_equivalence.py")] + verifier_args)
finally:
    if _dumps == 0:
        print("[smt] warning: verifier exited before reaching the equivalence check; "
              "no SMT file written", file=sys.stderr)
