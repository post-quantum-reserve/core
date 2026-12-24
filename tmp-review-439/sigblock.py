"""Craft APK signing blocks by hand (v2/v3/v3.1) and model which signer Android takes."""
import hashlib, struct
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.exceptions import InvalidSignature
V2,V3,V31,PAD=0x7109871A,0xF05368C0,0x1B93AD61,0x42726577
ALG=0x0201; MAX=0x7FFFFFFF
u32=lambda x: struct.pack("<L",x)
lp=lambda b: u32(len(b))+b
class Key:
    def __init__(s,path):
        k,c,_=pkcs12.load_key_and_certificates(open(path,"rb").read(),b"throwaway")
        s.k=k; s.cert=c.public_bytes(serialization.Encoding.DER)
        s.pub=k.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        s.fp=hashlib.sha256(s.cert).hexdigest()
    def sign(s,d): return s.k.sign(d,ec.ECDSA(hashes.SHA256()))
def digest(sections):
    ch=[]
    for x in sections:
        for i in range(0,len(x),1<<20):
            c=x[i:i+(1<<20)]; ch.append(hashlib.sha256(b"\xa5"+u32(len(c))+c).digest())
    return hashlib.sha256(b"\x5a"+u32(len(ch))+b"".join(ch)).digest()
class Apk:
    def __init__(s,own,pad=None):
        off=struct.unpack("<L",own[-6:-2])[0]
        s.body,s.cd,s.end=own[:off],own[off:-22],own[-22:]
        s.pad=bytes(-len(s.body)%4096) if pad is None else pad
        pre=s.body+s.pad
        s.pre=pre
        s.dig=digest([pre,s.cd,s.end[:-6]+u32(len(pre))+s.end[-2:]])
    def build(s,pairs,padto=True):
        b=b"".join(struct.pack("<QL",len(d)+4,i)+d for i,d in pairs)
        n=len(b)+32
        if padto and n%4096:
            r=(-n)%4096
            if r<12: r+=4096
            b+=struct.pack("<QL",r-8,PAD)+bytes(r-12)
        sz=struct.pack("<Q",len(b)+24)
        blk=sz+b+sz+b"APK Sig Block 42"
        return s.pre+blk+s.cd+s.end[:-6]+u32(len(s.pre)+len(blk))+s.end[-2:]
def v3signer(key,dig,lo=28,hi=MAX,outer=None,attrs=b"",badsig=False):
    sd=lp(lp(u32(ALG)+lp(dig)))+lp(lp(key.cert))+u32(lo)+u32(hi)+lp(attrs)
    olo,ohi=outer or (lo,hi)
    sig=key.sign(sd)
    if badsig: sig=key.sign(sd+b"x")
    return lp(sd)+u32(olo)+u32(ohi)+lp(lp(u32(ALG)+lp(sig)))+lp(key.pub)
def v2signer(key,dig,strip=True):
    at=lp(u32(0xBEEFF00D)+u32(3)) if strip else b""
    sd=lp(lp(u32(ALG)+lp(dig)))+lp(lp(key.cert))+lp(at)
    return lp(sd)+lp(lp(u32(ALG)+lp(key.sign(sd))))+lp(key.pub)
block=lambda signers: lp(b"".join(lp(x) for x in signers))
# ---- device model, written from the published v2/v3 format ----
class Refuse(Exception): pass
class R:
    def __init__(s,b): s.b,s.p=b,0
    def left(s): return len(s.b)-s.p
    def u32(s):
        if s.left()<4: raise Refuse("short")
        s.p+=4; return struct.unpack("<L",s.b[s.p-4:s.p])[0]
    def lp(s):
        n=s.u32()
        if n>s.left(): raise Refuse("short")
        s.p+=n; return s.b[s.p-n:s.p]
def pairs_of(apk):
    off=struct.unpack("<L",apk[-6:-2])[0]
    size=struct.unpack("<Q",apk[off-24:off-16])[0]; st=off-size-8
    p=apk[st+8:off-24]; pos=0; out={}
    while pos<len(p):
        l,i=struct.unpack("<QL",p[pos:pos+12]); out.setdefault(i,p[pos+12:pos+8+l]); pos+=8+l
    return st,off,out
def check(pub,sigs,sd):
    r=R(sigs); ok=False
    while r.left():
        q=R(r.lp()); a=q.u32(); sig=q.lp()
        if a==ALG:
            try: serialization.load_der_public_key(pub).verify(sig,sd,ec.ECDSA(hashes.SHA256())); ok=True
            except InvalidSignature: raise Refuse("bad signature")
    if not ok: raise Refuse("no supported signature")
def signed(sd,pub,dig):
    r=R(sd); d=R(r.lp()); got=None
    while d.left():
        q=R(d.lp()); a=q.u32(); x=q.lp()
        if a==ALG: got=x
    c=R(r.lp()); cert=c.lp()
    if got!=dig: raise Refuse("digest")
    if pub not in cert: raise Refuse("key is not the certificate's")
    return r,cert
def device(apk,sdk):
    """Fingerprints of the signer Android `sdk` would record; Refuse if it would not install."""
    st,off,ps=pairs_of(apk)
    dig=digest([apk[:st],apk[off:-22],apk[-22:-6]+u32(st)+apk[-2:]])
    for bid in ((V31,) if sdk>=33 else ())+(V3,):
        if bid not in ps: continue
        n=[]; s=R(R(ps[bid]).lp())
        while s.left():
            q=R(s.lp()); sd=q.lp(); lo,hi=q.u32(),q.u32()
            if not lo<=sdk<=hi: continue
            sigs=q.lp(); pub=q.lp(); check(pub,sigs,sd); r,cert=signed(sd,pub,dig)
            if (r.u32(),r.u32())!=(lo,hi): raise Refuse("sdk range")
            n.append(hashlib.sha256(cert).hexdigest())
        if not n and bid==V31: continue
        if len(n)!=1: raise Refuse(f"{len(n)} v3 signers")
        return n
    if V2 not in ps: raise Refuse("no signature")
    n=[]; s=R(R(ps[V2]).lp())
    while s.left():
        q=R(s.lp()); sd=q.lp(); sigs=q.lp(); pub=q.lp(); check(pub,sigs,sd); r,cert=signed(sd,pub,dig)
        at=R(r.lp())
        while at.left():
            x=R(at.lp())
            if x.u32()==0xBEEFF00D and x.u32()==3: raise Refuse("v3 stripped")
        n.append(hashlib.sha256(cert).hexdigest())
    if not n: raise Refuse("no v2 signer")
    return n
