"""Illustrative sync traffic for #157. No protocol encoding or proof generation."""

import argparse
import csv
import sys
from typing import NamedTuple


class Case(NamedTuple):
    name: str
    wire: int
    signatures: int


# Wave 2 v5.3 sections 4.2 and 4.5. W-2 exceeds the weight limit.
# In both derived cases tx_count < 253 and the coinbase matches W-1.
SIGNATURE_BYTES = 7856
FIXED = 1972987 - 247 * 7987
CASES = (
    Case("sparse", FIXED + 7987, 1),
    Case("W-1", 1972987, 247),
    Case("payment-change-mixed", FIXED + 233 * 8028, 233),
    Case("W-3", 190012, 3),
)


class Traffic(NamedTuple):
    case: str
    raw_bytes: int
    signature_bytes: int
    receipt_path_bytes: int
    initial_saving_bytes: int
    total_after_signature_fetch: int
    total_after_block_refetch: int


def traffic(case: Case, receipt_bytes: int) -> Traffic:
    """Count all extra payload in receipt_bytes. Negative savings mean overhead."""
    if receipt_bytes < 0:
        raise ValueError("receipt size must be nonnegative")
    omitted = case.signatures * SIGNATURE_BYTES
    initial = case.wire - omitted + receipt_bytes
    return Traffic(case.name, case.wire, omitted, initial, case.wire - initial,
                   initial + omitted, initial + case.wire)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt-bytes", type=int, required=True,
                        help="hypothetical all-in bytes per block including metadata")
    args = parser.parse_args()
    if args.receipt_bytes < 0:
        parser.error("receipt size must be nonnegative")
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(Traffic._fields)
    out.writerows(traffic(case, args.receipt_bytes) for case in CASES)


if __name__ == "__main__":
    main()
