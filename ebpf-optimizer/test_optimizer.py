"""Parser/source regression checks only: no object compilation or verifier."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
from frontend import Source
from engine import optimize


class ParserTests(unittest.TestCase):
    def transform(self, code):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'input.c'
            path.write_text(code)
            data, report = optimize(Source(path))
            output = Path(td) / 'output.c'
            output.write_bytes(data)
            Source(output)  # syntax/typing only
            self.assertEqual(path.read_text(), code)
            return data.decode(), report

    def test_composed_predicate_and_selection(self):
        text, report = self.transform('''unsigned long f(unsigned x, unsigned y) {
 unsigned long r = 3;
 if (x < y && x != 0) r = 8; else r = 9;
 return r;
}
''')
        self.assertNotIn('if (', text)
        self.assertEqual(report['applied'][0]['input_lines'], [3, 3])
        self.assertEqual(report['applied'][0]['output_lines'], [3, 3])
        self.assertFalse(report['skipped'])

    def test_pointer_call_and_volatile_guards(self):
        text, report = self.transform('''int helper(void);
int f(int *p, volatile int v) {
 if (!p) return 0;
 if (v && helper()) return *p;
 return 1;
}
''')
        self.assertIn('if (!p)', text)
        self.assertIn('v && helper()', text)
        self.assertFalse(report['applied'])
        self.assertTrue(report['skipped'])

    def test_uninitialized_alternative(self):
        text, report = self.transform('''unsigned f(unsigned p) {
 unsigned x;
 if (p) x = 1;
 return p ? x : 0;
}
''')
        self.assertIn('return p ? x : 0', text)
        self.assertIn('if (p)', text)

    def test_mixed_signedness_and_macros(self):
        text, report = self.transform('''#define MASK 255
unsigned f(int x, unsigned y) {
 return !!((x & MASK) == y);
}
''')
        self.assertTrue(report['applied'])
        self.assertIn('(unsigned int)', text)
        self.assertIn('MASK', text)

    def test_initializer_and_byte_chain(self):
        text, report = self.transform('''int f(void) {
 char a[4] = {1, 2, 3, 0};
 if (a[0] != 1 || a[1] != 2 || a[2] != 3) return 0;
 return 1;
}
''')
        self.assertNotIn('||', text)
        self.assertEqual(len(report['applied']), 1)

    def test_forward_goto(self):
        text, report = self.transform('''unsigned f(unsigned p) {
 unsigned x;
 if (p) goto cleanup;
 x = 4;
 x = (x == p);
 cleanup: return p;
}
''')
        self.assertTrue(report['applied'])
        self.assertIn('goto cleanup', text)

    def test_macro_clamp_and_address_index(self):
        text, report = self.transform('''#define SLOTS 32
void sink(unsigned *p);
void f(unsigned slot) {
 unsigned hist[SLOTS] = {0};
 if (slot >= SLOTS) slot = SLOTS - 1;
 sink(&hist[slot]);
}
''')
        self.assertNotIn('if (', text)
        self.assertEqual(report['applied'][0]['input_lines'], [5, 5])

    def test_shifted_mask_and_macro_predicate(self):
        text, report = self.transform('''#define MASK ((1 << 8) - 1)
#define P (x < y)
unsigned f(unsigned x, unsigned y) {
 unsigned a = !!((x & MASK) == 1);
 return a + !P;
}
''')
        self.assertIn('MASK', text)
        self.assertIn('(P)', text)
        self.assertTrue(report['applied'])

    def test_shadowing_and_output_protection(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'input.c'
            path.write_text('unsigned f(unsigned x) { return x == 1; }')
            cli = Path(__file__).with_name('optimize.py')
            out = Path(td) / 'output.c'
            args = [sys.executable, str(cli), str(path), '-o', str(out)]
            first = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            report = json.loads(Path(str(out) + '.report.json').read_text())
            self.assertIn('-fsyntax-only', report['parser_command'])
            second = subprocess.run(args, capture_output=True, text=True)
            self.assertNotEqual(second.returncode, 0)
            self.assertIn('already exists', second.stderr)


if __name__ == '__main__':
    unittest.main()
