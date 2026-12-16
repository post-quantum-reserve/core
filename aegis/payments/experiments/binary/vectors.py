"""Execute the extracted routine on public Bitcoin fixtures using the Unicorn CPU model."""
import json
import pathlib
import sys
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                UC_ARM64_REG_X3, UC_ARM64_REG_LR, UC_ARM64_REG_PC)

if not __debug__:
    raise RuntimeError("Keep assertions enabled")
code = pathlib.Path("recipient.bin").read_bytes()
cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
cpu.mem_map(4096, 16384)
cpu.mem_write(4096, code)
target = bytes([0, 20]) + bytes(range(1, 21))
cpu.mem_write(16384, target)
cases = []


def run(buf, off, length):
    cpu.mem_write(8192, buf)
    for reg, value in [(UC_ARM64_REG_X0, 8192), (UC_ARM64_REG_X1, length),
                       (UC_ARM64_REG_X2, off), (UC_ARM64_REG_X3, 16384),
                       (UC_ARM64_REG_LR, 6144)]:
        cpu.reg_write(reg, value)
    cpu.emu_start(4096, 6144, count=512)
    assert cpu.reg_read(UC_ARM64_REG_PC) == 6144
    return cpu.reg_read(UC_ARM64_REG_X0)


for path in sorted(pathlib.Path(sys.argv[1]).glob('*.json')):
    case = json.loads(path.read_text())
    raw = bytes.fromhex(case['unsigned'])
    off = 86 if case['case'] == 2 else 55
    assert raw[off:off+23] == bytes([22]) + target
    cases.append((raw, off, len(raw), 0))
    for i in range(23):
        b = bytearray(raw)
        b[off+i] ^= 1
        cases.append((bytes(b), off, len(raw), 2 if i < 3 else 1))
    for length in range(off, off+23):
        cases.append((raw, off, length, 2))
    cases += [(raw, off, 4097, 2), (raw, 2**64-1, len(raw), 2),
              (raw.ljust(4096, b'\0'), off, 4096, 0)]
assert len(cases) == 300
bad = [i for i,(b,o,n,want) in enumerate(cases) if run(b,o,n) != want]
print(len(cases), 'cases, mismatches', bad)
if sys.argv[2:] == ['--mutant']:
    assert bad == list(range(23,300,50))
else:
    assert not bad
