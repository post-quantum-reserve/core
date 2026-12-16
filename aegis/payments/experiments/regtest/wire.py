"""Trezor v1 HID packet framing and narrow canonical protobuf codec.

Regtest harness tooling only, Python 3.12 standard library. Not a clean-room
implementation: see PROVENANCE.md for where this code came from and the
maintainer determination (draft until signed). Product code must not import or
copy it.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

__all__ = ["build_tx_table", "decode", "fields", "packets", "path", "receive"]

_MAX_FIELD_NUMBER = (1 << 29) - 1
_UINT32_LIMIT = 1 << 32
_UINT64_LIMIT = 1 << 64
_MAX_MSG_TYPE = 0xFFFF
_MAX_PAYLOAD_SIZE = 4096
_PACKET_SIZE = 64
_CONTINUATION_DATA_SIZE = 63


def _encode_varint(value: int) -> bytes:
    """Encode an unsigned 64-bit integer as a minimal base-128 varint."""
    if type(value) is not int or not (0 <= value < _UINT64_LIMIT):
        raise ValueError("varint value must be an exact int in [0, 2^64)")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _decode_varint(raw: bytes, offset: int) -> tuple[int, int]:
    """Decode a canonical minimal unsigned 64-bit varint starting at offset."""
    value = 0
    shift = 0
    start = offset
    while True:
        if offset >= len(raw):
            raise ValueError("truncated varint at EOF")
        byte = raw[offset]
        offset += 1
        if byte & 0x80:
            if offset - start >= 10:
                raise ValueError("varint exceeds 64 bits")
            value |= (byte & 0x7F) << shift
            shift += 7
        else:
            if offset - start > 1 and byte == 0:
                raise ValueError("non-canonical overlong varint")
            value |= byte << shift
            if value >= _UINT64_LIMIT:
                raise ValueError("varint exceeds 64 bits")
            return value, offset


def fields(*items: tuple[int, int | bytes]) -> bytes:
    """Encode ordered (field_number, value) pairs into canonical protobuf bytes."""
    out = bytearray()
    for item in items:
        if not isinstance(item, tuple) or len(item) != 2:
            raise ValueError("each item in fields() must be a (field_number, value) 2-tuple")
        field_number, value = item
        if type(field_number) is not int or not (1 <= field_number <= _MAX_FIELD_NUMBER):
            raise ValueError("field_number must be an exact int in [1, 2^29 - 1]")
        if type(value) is int:
            if not (0 <= value < _UINT64_LIMIT):
                raise ValueError("int field value must be in [0, 2^64)")
            out.extend(_encode_varint((field_number << 3) | 0))
            out.extend(_encode_varint(value))
        elif type(value) is bytes:
            out.extend(_encode_varint((field_number << 3) | 2))
            out.extend(_encode_varint(len(value)))
            out.extend(value)
        else:
            raise ValueError("field value must be an exact int or exact bytes")
    return bytes(out)


def path(field_number: int, indices: list[int] | tuple[int, ...]) -> bytes:
    """Encode a BIP-32 derivation path as an unpacked repeated uint32 field."""
    if type(field_number) is not int or not (1 <= field_number <= _MAX_FIELD_NUMBER):
        raise ValueError("field_number must be an exact int in [1, 2^29 - 1]")
    if isinstance(indices, (bytes, bytearray, memoryview, str, dict, set, frozenset)):
        raise ValueError("indices must be a sequence of uint32 ints")
    try:
        iterator = iter(indices)
    except TypeError as exc:
        raise ValueError("indices must be an iterable of uint32 ints") from exc

    out = bytearray()
    for idx in iterator:
        if type(idx) is not int or not (0 <= idx < _UINT32_LIMIT):
            raise ValueError("path index must be an exact int in [0, 2^32)")
        out.extend(fields((field_number, idx)))
    return bytes(out)


def decode(raw: bytes, skip: tuple[int, ...] = ()) -> dict[int, int | bytes]:
    """Strictly decode canonical protobuf bytes containing wire types 0 and 2."""
    if type(raw) is not bytes:
        raise ValueError("raw must be exact bytes")
    if not isinstance(skip, (tuple, list, set, frozenset)):
        raise ValueError("skip must be a collection of field numbers")

    result: dict[int, int | bytes] = {}
    offset = 0
    total = len(raw)
    while offset < total:
        key, offset = _decode_varint(raw, offset)
        field_number = key >> 3
        wire_type = key & 0x07
        if not (1 <= field_number <= _MAX_FIELD_NUMBER) or wire_type not in (0, 2):
            raise ValueError("invalid protobuf field number or unsupported wire type")

        if wire_type == 0:
            val: int | bytes
            val, offset = _decode_varint(raw, offset)
        else:
            length, offset = _decode_varint(raw, offset)
            if offset + length > total:
                raise ValueError("truncated length-delimited field")
            val = raw[offset : offset + length]
            offset += length

        if field_number in skip:
            continue
        if field_number in result:
            raise ValueError(f"duplicate non-skipped field number: {field_number}")
        result[field_number] = val

    return result


def packets(msg_type: int, payload: bytes = b"") -> list[bytes]:
    """Frame a logical message into 64-byte HIDv1 transport packets."""
    if type(msg_type) is not int or not (0 <= msg_type <= _MAX_MSG_TYPE):
        raise ValueError("msg_type must be an exact int in [0, 0xFFFF]")
    if type(payload) is not bytes or len(payload) > _MAX_PAYLOAD_SIZE:
        raise ValueError("payload must be exact bytes of length <= 4096")

    stream = (
        b"##"
        + msg_type.to_bytes(2, "big")
        + len(payload).to_bytes(4, "big")
        + payload
    )
    out: list[bytes] = []
    for i in range(0, len(stream), _CONTINUATION_DATA_SIZE):
        chunk = stream[i : i + _CONTINUATION_DATA_SIZE]
        pkt = b"?" + chunk + bytes(_CONTINUATION_DATA_SIZE - len(chunk))
        out.append(pkt)
    return out


def receive(read_packet: Callable[[], bytes]) -> tuple[int, bytes]:
    """Reassemble one logical (msg_type, payload) message from 64-byte HIDv1 packets."""
    if not callable(read_packet):
        raise ValueError("read_packet must be callable")
    try:
        first = read_packet()
    except StopIteration as exc:
        raise ValueError("unexpected EOF reading initial HID packet") from exc

    if type(first) is not bytes or len(first) != _PACKET_SIZE or first[:3] != b"?##":
        raise ValueError("invalid initial HIDv1 packet")

    msg_type = int.from_bytes(first[3:5], "big")
    size = int.from_bytes(first[5:9], "big")
    if size > _MAX_PAYLOAD_SIZE:
        raise ValueError("HIDv1 message size exceeds 4096 bytes")

    buffer = bytearray(first[9:])
    while len(buffer) < size:
        try:
            chunk = read_packet()
        except StopIteration as exc:
            raise ValueError("unexpected EOF reading continuation HID packet") from exc
        if type(chunk) is not bytes or len(chunk) != _PACKET_SIZE or chunk[:1] != b"?":
            raise ValueError("invalid continuation HIDv1 packet")
        buffer.extend(chunk[1:])

    return msg_type, bytes(buffer[:size])


def _wrap_tx_ack(tx_submsg: bytes) -> bytes:
    """Wrap a TransactionType submessage inside TxAck field 1."""
    return fields((1, tx_submsg))


def build_tx_table(
    tx: Any,
    prev: Any,
    intent: dict[str, Any],
    base_path: Sequence[int],
    network_name: str,
    recipient_address_fn: Callable[[Any], str],
) -> tuple[bytes, dict[tuple[int, bytes], bytes]]:
    """Build SignTx header payload and precomputed TxAck lookup dictionary."""
    if not isinstance(network_name, str):
        raise ValueError("network_name must be a str")
    coin_name = network_name.capitalize().encode("ascii")

    header = fields(
        (1, len(tx.vout)),
        (2, len(tx.vin)),
        (3, coin_name),
        (4, tx.version),
        (5, tx.locktime),
        (11, 0),
        (12, 0),
        (13, 1),
    )

    prev_txid = prev.txid()
    recipient_script = bytes.fromhex(intent["recipient_script"])
    rows: dict[tuple[int, bytes], bytes] = {}

    meta_submsg = fields(
        (1, prev.version),
        (4, prev.locktime),
        (6, len(prev.vin)),
        (7, len(prev.vout)),
        (9, 0),
    )
    rows[(2, fields((2, prev_txid)))] = _wrap_tx_ack(meta_submsg)

    for i, v in enumerate(prev.vin):
        details = fields((1, i)) + fields((2, prev_txid))
        in_msg = fields(
            (2, v.txid),
            (3, v.vout),
            (4, v.script_sig.data),
            (5, v.sequence),
            (6, 0),
            (20, 0),
        )
        rows[(0, details)] = _wrap_tx_ack(fields((2, in_msg)))

    for i, o in enumerate(prev.vout):
        details = fields((1, i)) + fields((2, prev_txid))
        bin_out = fields(
            (1, o.value),
            (2, o.script_pubkey.data),
        )
        rows[(1, details)] = _wrap_tx_ack(fields((3, bin_out)))

    input_intents = intent["inputs"]
    if len(input_intents) < len(tx.vin):
        raise ValueError("intent['inputs'] shorter than tx.vin")
    for i, v in enumerate(tx.vin):
        if v.txid != prev_txid:
            raise ValueError("fixture funding")
        if type(v.vout) is not int or not (0 <= v.vout < len(prev.vout)):
            raise ValueError("spending input vout out of range for funding tx")
        details = fields((1, i))
        in_msg = path(1, input_intents[i]["path"]) + fields(
            (2, v.txid),
            (3, v.vout),
            (5, v.sequence),
            (6, 3),
            (8, prev.vout[v.vout].value),
            (20, 0),
        )
        rows[(0, details)] = _wrap_tx_ack(fields((2, in_msg)))

    change_path = [*base_path, 1, intent["change_index"]]
    for i, o in enumerate(tx.vout):
        details = fields((1, i))
        if o.script_pubkey.data == recipient_script:
            addr_bytes = recipient_address_fn(o.script_pubkey).encode("ascii")
            out_msg = fields(
                (1, addr_bytes),
                (3, o.value),
                (4, 0),
            )
        else:
            out_msg = path(2, change_path) + fields(
                (3, o.value),
                (4, 4),
            )
        rows[(1, details)] = _wrap_tx_ack(fields((5, out_msg)))

    return header, rows
