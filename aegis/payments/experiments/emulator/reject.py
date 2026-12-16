"""Emit Lean compatibility tests against #229's Session module."""
from pathlib import Path
import json

print('import Session\nopen Aegis.Wire Aegis.Wire.Link')
for network in ('Regtest', 'Testnet'):
    for i in range(3):
        file = Path(__file__).with_name(f'{network}-{i}.json')
        frames = [list(bytes.fromhex(v)) for _, v in json.loads(file.read_text())['frames']]
        events = ',\n'.join(f'.exchange 7 {a} {b}' for a,b in zip(frames[1:-1:2],frames[2:-1:2]))
        name = f'capture{network}{i}'
        print(f'def {name} : Trace := ⟨7, {frames[0]}, [{events}], {frames[-1]}⟩')
        print(f'''example (t : Table) : audit 7 t {name} ≠ true := by
  intro h
  have invalid : {name}.finish ≠ [8,3] := by decide +kernel
  exact invalid (complete _ _ _ h).2.2.1''')
