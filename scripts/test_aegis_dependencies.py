"""G0 companion for the Aegis regtest harness. Runs without third-party imports."""
import ast
import re
from hashlib import sha256
import importlib.util
from pathlib import Path
import sys
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'aegis/payments/experiments/regtest'
SPEC = importlib.util.spec_from_file_location('dependency',HERE / 'dependency.py')
dep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(dep)


def imports(src):
    names = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node,ast.Import):
            names.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node,ast.ImportFrom) and node.module:
            names.add(node.module.split('.')[0])
    return names


class PythonDependencies(unittest.TestCase):
    def test_reviewed_manifest_and_imports(self):
        allow = tomllib.loads((ROOT/'deny.toml').read_text())['licenses']['allow']
        lock = (HERE/'requirements.txt').read_text()
        dep.check_manifest(lock,allow)
        self.assertEqual({HERE/'requirements.txt'},set(HERE.rglob('*requirements*.txt')))
        modules = {f.stem for f in HERE.glob('*.py')}
        allowed = sys.stdlib_module_names | modules | {'embit'}
        for file in HERE.rglob('*.py'):
            self.assertFalse(imports(file.read_text()) - allowed,file.name)
        for extra in ['trezor==0.20.2','python-bitcoinlib==0.12.2','-r other.txt']:
            with self.assertRaises(ValueError):
                dep.check_manifest(lock+extra+'\n',allow)
        with self.assertRaises(ValueError):
            dep.check_manifest(lock,[])
        self.assertEqual(imports('import trezorlib as x\nfrom bitcoin.core import y') - allowed,
                         {'trezorlib','bitcoin'})

    def test_unapproved_transitive_and_notice(self):
        from unittest.mock import patch
        meta = b'Name: embit\nVersion: 0.8.0\n'
        with patch.object(dep,'LICENSE',sha256(b'test').hexdigest()):
            dep.check_metadata(meta,b'test')
            with self.assertRaises(ValueError):
                dep.check_metadata(meta+b'Requires-Dist: another\n',b'test')
            with self.assertRaises(ValueError):
                dep.check_metadata(meta,b'changed')


WIRE_MODULES = {'wire','adapter','emulator'}
HARNESS = HERE.relative_to(ROOT)
PRUNE = {'.git','.venv','venv','target','.lake','node_modules','__pycache__'}
# The only files outside the harness allowed to load it: its own tests.
EXEMPT = {Path('scripts/test_aegis_dependencies.py'), Path('scripts/test_aegis_regtest.py')}
DYNAMIC = ('importlib', '__import__', 'runpy', 'spec_from_file_location', 'sys.path')


def import_targets(src, package):
    """Full dotted names a file imports, with relative imports resolved against its package."""
    names = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node,ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node,ast.ImportFrom):
            base = list(package[:len(package)-node.level+1]) if node.level else []
            if node.module:
                base += node.module.split('.')
            names.update('.'.join(base+[alias.name]) for alias in node.names)
            names.add('.'.join(base))
    return names


def outside_uses(root):
    """Python files outside the harness that import or name its Trezor wire code.

    Fails closed: an unparseable file, or Aegis code outside the harness that loads
    modules dynamically, is reported. Copied code is out of scope for this check."""
    found = []
    harness = root/HARNESS
    for file in root.rglob('*.py'):
        rel = file.relative_to(root)
        if PRUNE & set(rel.parts) or file.is_relative_to(harness) or rel in EXEMPT:
            continue
        src = file.read_text(errors='replace')
        try:
            targets = import_targets(src, rel.parent.parts)
        except SyntaxError:
            found.append(str(rel))
            continue
        if rel.parts[0] == 'aegis' and any(k in src for k in DYNAMIC):
            found.append(str(rel))
            continue
        parts = {p for t in targets for p in t.split('.')}
        named = any(k in src for k in ('experiments/regtest','experiments.regtest')) or \
            ('experiments' in src and 'regtest' in src)
        if parts & WIRE_MODULES or any('experiments.regtest' in t for t in targets) or named:
            found.append(str(rel))
    return found


class TrezorWireProvenance(unittest.TestCase):
    """PROVENANCE.md: the §3.1 determination is signed and the code stays in the harness."""

    def test_determination_signed(self):
        record = (HERE/'PROVENANCE.md').read_text()
        det = record.split('\n## Maintainer determination\n',1)[1]
        self.assertNotIn('draft', det.lower())
        sections = det.split('\n### ')[1:]
        self.assertGreaterEqual(len(sections), 1)
        signed = re.compile(r'(?m)^>\s*Signed:\s*@richardmentormatch,\s*\d{4}-\d{2}-\d{2}\s*$')
        for section in sections:
            self.assertRegex(section, signed, section.splitlines()[0])

    def test_wire_code_not_used_outside_harness(self):
        self.assertEqual(outside_uses(ROOT), [])

    def test_outside_use_detected(self):
        import tempfile
        cases = {
            'aegis/product/a.py': 'from wire import build_tx_table\n',
            'aegis/product/b.py': 'from aegis.payments.experiments.regtest.wire import build_tx_table\n',
            'aegis/product/c.py': 'import aegis.payments.experiments.regtest.wire as w\n',
            'aegis/product/d.py': 'from aegis.payments.experiments.regtest import wire\n',
            'aegis/payments/e.py': 'from .experiments.regtest import wire\n',
            'aegis/payments/experiments/f.py': 'from .regtest import table\n',
            'g.py': 'p = "aegis/payments/experiments/regtest/wire.py"\n',
            'h.py': "p = Path('aegis')/'payments'/'experiments'/'regtest'/'wire.py'\n",
            'scripts/test_aegis_evil.py': 'from wire import build_tx_table\n',
            'aegis/product/i.py': "import importlib\nimportlib.import_module('wire')\n",
            'aegis/product/j.py': "__import__('wire')\n",
            'k.py': 'def broken(:\n',
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, src in cases.items() | {
                    'clean.py': 'import json\n',
                    '.venv/lib/adapter.py': 'import wire\n',
                    str(HARNESS/'adapter.py'): 'from wire import fields\n'}.items():
                (root/name).parent.mkdir(parents=True, exist_ok=True)
                (root/name).write_text(src)
            self.assertEqual(sorted(outside_uses(root)), sorted(cases))
