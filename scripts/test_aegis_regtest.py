"""Run real payment policy functions under the existing stdlib-only CI test command."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'aegis_policy', ROOT / 'aegis/payments/experiments/regtest/policy.py')
policy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(policy)
WIRE_SPEC = importlib.util.spec_from_file_location(
    'aegis_wire', ROOT / 'aegis/payments/experiments/regtest/wire.py')
wire = importlib.util.module_from_spec(WIRE_SPEC)
WIRE_SPEC.loader.exec_module(wire)


class PaymentPolicy(unittest.TestCase):
    def test_no_bytes_on_refusal(self):
        for status in ('hold', 'reject'):
            with self.assertRaises(ValueError):
                policy.Decision(status, 'blocked', b'proposal')
            with self.assertRaises(ValueError):
                policy.Decision(status, 'blocked', None, 0, None)
            with self.assertRaises(ValueError):
                policy.Decision(status, 'blocked', None, None, 0)
            with self.assertRaises(ValueError):
                policy.Decision(status, 'blocked', None, 0, 0)
            with self.assertRaises(ValueError):
                policy.Decision(status, 'blocked').before_sign(b'proposal')
        with self.assertRaises(ValueError):
            policy.Decision('match', 'empty')
        with self.assertRaises(ValueError):
            policy.Decision('match', 'missing amounts', b'approved')
        with self.assertRaises(ValueError):
            policy.Decision('match', 'zero debit', b'approved', 0, 0)
        match = policy.Decision('match', 'checked', b'approved', 10, 47)
        self.assertEqual(match.before_sign(b'approved'), b'approved')
        with self.assertRaises(ValueError):
            match.before_sign(b'changed')

    def test_change_is_identified_by_script(self):
        intent = dict(amount=37)
        pay, back = (b'pay', 37), (b'own', 53)
        for outputs in [(pay,back), (back,pay)]:
            self.assertEqual(policy.check_outputs(intent, outputs, b'pay', b'own'), 53)
        for outs in [(pay,(b'other',53)), ((b'other',37),back), ((b'pay',38),back),
                     (pay,pay), (pay,back,back), (pay,(b'own',0))]:
            with self.assertRaises(ValueError):
                policy.check_outputs(intent, outs, b'pay', b'own')

    def test_independent_inclusive_caps(self):
        intent = dict(amount=37, fee_cap=10, debit_cap=47)
        self.assertEqual(policy.check_totals(intent, 100, 53), (10,47))
        for change in [dict(fee_cap=9), dict(debit_cap=46)]:
            with self.assertRaises(ValueError):
                policy.check_totals({**intent, **change}, 100, 53)
        with self.assertRaises(ValueError):
            policy.check_totals(intent, 89, 53)

    def test_amounts_and_caps_are_exact_money_ints(self):
        outputs = [(b'pay', 1), (b'own', 53)]
        for amount in (True, 0, 1.0, policy.MAX_MONEY + 1):
            with self.assertRaises(ValueError):
                policy.check_outputs(dict(amount=amount), outputs, b'pay', b'own')
        with self.assertRaises(ValueError):
            policy.check_outputs(dict(amount=1), [(b'pay', 1), (b'own', True)], b'pay', b'own')
        intent = dict(amount=37, fee_cap=10, debit_cap=47)
        for change in [dict(fee_cap=policy.MAX_MONEY + 1), dict(debit_cap=policy.MAX_MONEY + 1),
                       dict(fee_cap=True), dict(amount=0, debit_cap=0)]:
            with self.assertRaises(ValueError):
                policy.check_totals({**intent, **change}, 100, 53)
        with self.assertRaises(ValueError):
            policy.check_totals(intent, policy.MAX_MONEY + 1, 53)

    def test_aegis_lean_files_have_no_forbidden_constructs(self):
        import sys
        lint_spec = importlib.util.spec_from_file_location(
            'repo_lint_aegis_check', ROOT / 'scripts/repo_lint.py')
        repo_lint = importlib.util.module_from_spec(lint_spec)
        sys.modules[lint_spec.name] = repo_lint
        lint_spec.loader.exec_module(repo_lint)
        lean_files = sorted((ROOT / 'aegis').rglob('*.lean'))
        self.assertTrue(lean_files)
        for path in lean_files:
            rel = path.relative_to(ROOT).as_posix()
            self.assertEqual(
                repo_lint.run_rule_on_text('L005', rel, path.read_text(encoding='utf-8')),
                [],
                rel,
            )
        self.assertTrue(
            repo_lint.run_rule_on_text('L005', 'aegis/bad.lean', 'theorem t : True := by sorry')
        )

class WireCodec(unittest.TestCase):
    """Expected bytes are worked by hand from the protobuf and HIDv1 framing rules."""

    def test_fields_and_decode(self):
        # Protobuf documentation examples: field 1 = 150, field 2 = "testing".
        raw = bytes.fromhex('089601') + bytes.fromhex('120774657374696e67')
        self.assertEqual(wire.fields((1, 150), (2, b'testing')), raw)
        self.assertEqual(wire.decode(raw), {1: 150, 2: b'testing'})
        self.assertEqual(wire.path(1, [0x80000054, 0]), bytes.fromhex('08d4808080080800'))
        for bad in ['088000', '0801' + '0802', '0b00', '1205ab']:
            with self.assertRaises(ValueError):
                wire.decode(bytes.fromhex(bad))

    def test_packets_and_receive(self):
        empty = wire.packets(27)
        self.assertEqual(empty, [b'?##\x00\x1b' + bytes(4) + bytes(55)])
        payload = bytes(range(60))
        framed = wire.packets(22, payload)
        self.assertEqual(len(framed), 2)
        self.assertEqual(framed[0], b'?##\x00\x16\x00\x00\x00\x3c' + payload[:55])
        self.assertEqual(framed[1], b'?' + payload[55:] + bytes(58))
        self.assertEqual(wire.receive(iter(framed).__next__), (22, payload))
        # receive() ignores bytes after the declared size, so callers that
        # check host bytes must compare whole packets against packets().
        stale = framed[:1] + [framed[1][:-1] + b'\x01']
        self.assertEqual(wire.receive(iter(stale).__next__), (22, payload))
        self.assertNotEqual(stale, framed)
        for bad in ([b'?#' + bytes(62)], framed[:1], [framed[0], b'#' + framed[1][1:]]):
            with self.assertRaises(ValueError):
                wire.receive(iter(bad).__next__)

