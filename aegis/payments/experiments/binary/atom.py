import hashlib, pathlib, re, subprocess

if not __debug__:
    raise RuntimeError("Keep assertions enabled")

obj = pathlib.Path('recipient.o')
def inspect(flag):
    return subprocess.check_output(['readelf',flag,str(obj)],text=True)

(index,offset,size), = re.findall(r'^\s*\[\s*(\d+)\] \.text\.recipient\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)\s+00\s+AX\s',inspect('-SW'),re.M)
sym, = [s.split() for s in inspect('-sW').splitlines() if s.endswith(' recipient')]
length = int(size,16)
assert sym[1:-1] == ['0000000000000000',str(length),'FUNC','GLOBAL','DEFAULT',index]
assert '.rela.text.recipient' not in inspect('-rW') and 'AArch64' in inspect('-h')
start = int(offset,16)
code = obj.read_bytes()[start:start+length]
pathlib.Path("recipient.bin").write_bytes(code)
print("Code",len(code),hashlib.sha256(code).hexdigest())
data = ', '.join(f'0x{v:02x}#8' for v in code)
pathlib.Path('RecipientAtoms.lean').write_text('''module
public import ProofLib.Object.Types
public section
namespace Payment

@[expose] def recipientAtomId : AtomSep.ObjLink.AtomId := ⟨"recipient", 0⟩
@[expose] def recipientAtom : AtomSep.ObjLink.CodeAtom :=
  { id := recipientAtomId,
    debugName := ".text.recipient",
    bytes := ['''+data+'''],
    relocs := []
  }
end Payment
''')
