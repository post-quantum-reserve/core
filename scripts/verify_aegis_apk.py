#!/usr/bin/env python3
"""Check a published (signed) Aegis APK against your own unsigned build of it.

    python3 scripts/verify_aegis_apk.py PUBLISHED.apk OWN-app-release-unsigned.apk
    python3 scripts/verify_aegis_apk.py --entries ANY.apk

Signing an APK adds one block of bytes before the zip's central directory (APK
Signature Scheme v2 and later) and moves the offset that points at that
directory. This script allows exactly that and compares every other byte. A
pass means the two APKs are the same but for the signature. It says nothing
about who signed: `apksigner verify --print-certs` must print exactly one
certificate, the one whose fingerprint the project publishes. It also does not
check that the signature is valid, which apksigner does. In the v2 and v3
signature blocks it checks only that each holds one signer. Extra data inside
that signer goes unnoticed; no app code reads it.

Standard library only; reads the files and runs nothing from them.
"""
import hashlib
import io
import struct
import sys
import zipfile

EOCD = struct.Struct("<4s4H2LH")
MAGIC = b"APK Sig Block 42"
PADDING_ID = 0x42726577
# What the signing block may hold. Anything else is content the source does
# not explain, such as 0x504b4453, a dependency list encrypted to Google, or
# 0x1b93ad61, a v3.1 block: it names another signer for Android 13 and later,
# and anyone can add one without our key. Allow it only if the key is rotated.
BLOCK_IDS = {0x7109871A: "v2 signature", 0xF05368C0: "v3 signature",
             PADDING_ID: "padding"}
# apksigner pads the entries, and the block, to a multiple of this.
PAGE = 4096


class Mismatch(Exception):
    pass


def split(apk: bytes) -> tuple[bytes, bytes, bytes, tuple]:
    """(everything before the central directory, directory, end record, its fields)."""
    if len(apk) < EOCD.size:
        raise Mismatch("not a zip file")
    end = apk[-EOCD.size:]
    sig, disk, cd_disk, here, total, size, offset, comment = fields = EOCD.unpack(end)
    if sig != b"PK\5\6" or comment:
        raise Mismatch("no zip end record in the last 22 bytes (a zip comment is not allowed)")
    if disk or cd_disk or here != total or offset + size != len(apk) - EOCD.size:
        raise Mismatch("the zip end record does not describe this file")
    return apk[:offset], apk[offset:-EOCD.size], end, fields


def signing_block(body: bytes) -> tuple[bytes, list[int]]:
    """Take the APK Signing Block off the end of body: (the rest, block IDs)."""
    if len(body) < 32 or body[-16:] != MAGIC:
        return body, []
    size = struct.unpack("<Q", body[-24:-16])[0]
    start = len(body) - size - 8
    if size < 24 or start < 0 or struct.unpack("<Q", body[start:start + 8])[0] != size:
        raise Mismatch("malformed APK Signing Block")
    pairs, pos, ids = body[start + 8:-24], 0, []
    while pos < len(pairs):
        if len(pairs) - pos < 12:
            raise Mismatch("malformed APK Signing Block")
        length, block_id = struct.unpack("<QL", pairs[pos:pos + 12])
        if length < 4 or length > len(pairs) - pos - 8:
            raise Mismatch("malformed APK Signing Block")
        if block_id not in BLOCK_IDS or block_id in ids:
            raise Mismatch(f"unexpected or repeated block 0x{block_id:08x} in the APK Signing Block")
        data = pairs[pos + 12:pos + 8 + length]
        if block_id == PADDING_ID and any(data):
            raise Mismatch("the APK Signing Block's padding is not zero")
        # Two lengths, then one signer that fills the block. With a second signer
        # in it, apksigner can still print only our certificate.
        if block_id != PADDING_ID and data[:8] != struct.pack("<LL", max(len(data) - 4, 0), max(len(data) - 8, 0)):
            raise Mismatch(f"block 0x{block_id:08x} does not hold exactly one signer")
        ids.append(block_id)
        pos += 8 + length
    if not set(ids) - {PADDING_ID}:
        raise Mismatch("the APK Signing Block holds no signature")
    return body[:start], ids


def compare(published: bytes, own: bytes) -> list[int]:
    """Raise Mismatch unless published is own plus a signature; the block IDs if so."""
    pub_body, pub_dir, pub_end, pub_fields = split(published)
    own_body, own_dir, own_end, own_fields = split(own)
    if signing_block(own_body)[1]:
        raise Mismatch("your own build is signed; pass app-release-unsigned.apk")
    pub_body, ids = signing_block(pub_body)
    if not ids:
        raise Mismatch("the published APK has no v2 or later signature")
    padding = pub_body[len(own_body):]
    if pub_body[:len(own_body)] != own_body or len(padding) >= PAGE or any(padding):
        raise Mismatch("the files inside differ")
    if pub_dir != own_dir:
        raise Mismatch("the zip directories differ")
    # The offset of the central directory is the only field signing moves.
    if pub_fields[:6] + pub_fields[7:] != own_fields[:6] + own_fields[7:]:
        raise Mismatch("the zip end records differ")
    return ids


def entries(apk: bytes) -> list[str]:
    """One line per zip entry: hash, position, compression and name."""
    with zipfile.ZipFile(io.BytesIO(apk)) as z:
        return [f"{hashlib.sha256(z.read(i)).hexdigest()} {i.header_offset} {i.compress_type} "
                f"{i.external_attr:#x} {i.date_time} {i.filename!r}" for i in z.infolist()]


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    if argv[0] == "--entries":
        with open(argv[1], "rb") as f:
            print("\n".join(entries(f.read())))
        return 0
    with open(argv[0], "rb") as f, open(argv[1], "rb") as g:
        published, own = f.read(), g.read()
    try:
        ids = compare(published, own)
    except Mismatch as e:
        print(f"DIFFERENT: {e}")
        try:
            a, b = entries(published), entries(own)
            for line in sorted(set(a) ^ set(b), key=lambda s: s.split(" ", 1)[1]):
                print(("published " if line in a else "own build ") + line)
        except Exception as error:  # a hostile zip may break the listing only
            print(f"(no list of differing files: {error})")
        return 1
    print("SAME: the published APK is your build plus a signature "
          f"({', '.join(BLOCK_IDS[i] for i in ids)}).")
    print(f"published sha256 {hashlib.sha256(published).hexdigest()}")
    print(f"own build sha256 {hashlib.sha256(own).hexdigest()}")
    print("Now check the signer: apksigner verify --print-certs must print one certificate, with the published fingerprint.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
