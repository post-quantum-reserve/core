import ast, pathlib, re, subprocess, sys

def inspect(flag):
    return subprocess.check_output(["readelf", flag, "guard.o"], text=True)

# Require a unique executable section, a whole-section symbol and no fixups.
sections = re.findall(r"^\s*\[\s*(\d+)\] \.text\.guard\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)\s+00\s+AX\s", inspect("-SW"), re.M)
(index, offset, size), = sections
symbol, = [line.split() for line in inspect("-sW").splitlines() if line.endswith(" guard")]
if symbol[1:-1] != ["0000000000000000", "56", "FUNC", "GLOBAL", "DEFAULT", index]:
    sys.exit("unexpected guard symbol")
if int(size, 16) != 56 or re.search(r"\.rela?\.text\.guard", inspect("-rW")):
    sys.exit("unexpected code length or relocation")
start = int(offset, 16)
code = pathlib.Path("guard.o").read_bytes()[start:start+56]
line, = [s for s in pathlib.Path(sys.argv[1]).read_text().splitlines() if s.startswith("def image :")]
expected = bytes(ast.literal_eval(line.split(":=", 1)[1].strip()))
if code != expected:
    sys.exit("Rust output differs from Lean image")
print("Matched guard:", code.hex())
