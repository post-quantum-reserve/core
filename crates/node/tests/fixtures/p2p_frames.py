"""Writes p2p_frames.txt: one frame of every version 1 message, from docs/p2p-wire.md alone.

It shares no code with crates/node. Standard library only. Run it with no arguments; the output
goes to standard output.
"""
import hashlib
import struct

GENESIS = bytes.fromhex("1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3")


def u16(v):
    return struct.pack("<H", v)


def u32(v):
    return struct.pack("<I", v)


def u64(v):
    return struct.pack("<Q", v)


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def fill(byte):
    return bytes([byte]) * 32


def header(nonce, prev):
    """Wave 2 section 2.1, with n_bits 0x20100000."""
    return nonce + prev + fill(0xA1) + fill(0xA2) + u64(1_800_000_000) + u32(0x20100000) + u32(1)


def block_id(head):
    return hashlib.sha3_256(b"\x06" + head).digest()


def coinbase(height, tag):
    """Wave 2 section 4.1: no outputs, and an empty witness list."""
    return b"\x00" + u64(height) + bytes([len(tag)]) + tag + b"\x00" + b"\x00"


H1 = header(fill(0x01), GENESIS)
H2 = header(fill(0x02), block_id(H1))
ID1, ID2 = fill(0xB1), fill(0xB2)
TX1, TX2 = coinbase(5, b"ab"), coinbase(6, b"")

hello = (
    u16(7) + u16(1) + GENESIS + u64(3) + u64(0x1122334455667788) + u64(1234) + b"\x01"
    + bytes([5]) + b"/x:1/"
)
addr = (
    u16(2)
    + u64(1_700_000_001) + u64(1) + bytes([1, 4, 192, 0, 2, 7]) + u16(8333)
    + u64(1_700_000_002) + u64(2) + bytes([2, 16]) + bytes.fromhex("20010db8" + "00" * 11 + "09")
    + u16(65535)
)

FRAMES = [
    ("hello", 0x01, hello),
    # Fields a later version appended.
    ("hello-longer", 0x01, hello + b"\xff\x00later"),
    ("feature", 0x02, u16(0x0102) + b"\x09\x08\x07"),
    ("ready", 0x03, b""),
    ("ping", 0x04, u64(0x0807060504030201)),
    ("pong", 0x05, u64(0x0807060504030201)),
    ("getaddr", 0x10, b""),
    ("addr", 0x11, addr),
    # The same with an entry of an unknown network in front.
    ("addr-unknown-net", 0x11, u16(3) + u64(9) + u64(9) + bytes([77, 3, 1, 2, 3]) + u16(9) + addr[2:]),
    ("getheaders", 0x20, u32(0x0A0B0C0D) + b"\x02" + ID1 + GENESIS + ID2),
    ("headers-answer", 0x21, u32(0x0A0B0C0D) + u16(2) + H1 + H2),
    ("headers-empty", 0x21, u32(0x0A0B0C0D) + u16(0)),
    ("headers-announcement", 0x21, u32(0) + u16(1) + H1),
    ("getblock-full", 0x22, b"\x00\x02" + ID1 + ID2),
    ("getblock-compact", 0x22, b"\x01\x01" + ID1),
    ("block", 0x23, H1 + b"\x02" + TX1 + TX2),
    (
        "cmpctblock", 0x24,
        H1 + u64(77) + u16(4) + u16(2) + u16(0) + TX1 + u16(2) + TX2
        + bytes(range(1, 7)) + bytes(range(11, 17)),
    ),
    ("getblocktxn", 0x25, ID1 + u16(2) + u16(1) + u16(0x0203)),
    ("blocktxn", 0x26, ID1 + u16(2) + TX2 + TX1),
    ("setrelay-on", 0x27, b"\x01"),
    ("setrelay-off", 0x27, b"\x00"),
    ("txinv", 0x30, u16(2) + ID2 + ID1),
    ("gettx", 0x31, b"\x01" + ID2),
    ("tx", 0x32, TX1),
    ("feefilter", 0x33, u64(12_345)),
    ("notfound-blocks", 0x3F, b"\x00\x02" + ID1 + ID2),
    ("notfound-transactions", 0x3F, b"\x01\x01" + ID1),
    ("notfound-blocktxn", 0x3F, b"\x02\x01" + ID2),
]

if __name__ == "__main__":
    for name, code, payload in FRAMES:
        head = u16(code) + u32(len(payload))
        frame = GENESIS[:4] + head + u32(crc32c(head + payload)) + payload
        print(name, frame.hex())
