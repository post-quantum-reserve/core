#!/usr/bin/env python3
"""Off-node drand quicknet BLS12-381 signature verifier for genesis beacon checks.

Implements BLS12-381 verification for drand's `bls-unchained-g1-rfc9380` scheme
(`rfcs/specs/wave2-tier1-consensus.md` Section 6.1, Step 4) from published
specifications using only the Python 3 standard library:

- RFC 9380 (Hashing to Elliptic Curves, August 2023): `BLS12381G1_XMD:SHA-256_SSWU_RO_`
- draft-irtf-cfrg-bls-signature-05 (BLS Signatures, June 2022): `CoreVerify` / `KeyValidate`
  for `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_`
- draft-irtf-cfrg-pairing-friendly-curves-11 (Pairing-Friendly Curves, November 2022):
  BLS12-381 parameters, Optimal Ate Pairing (Appendix A.2), and ZCash compressed
  point deserialization (Appendix C.2) with strict canonical field bounds
- drand Protocol Specification (Root of trust `Info.Hash()` and unchained round digest)

Verification only: contains no signing, key generation, or network code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from typing import NoReturn


class DrandVerificationError(ValueError):
    """Raised when CLI input, point encoding, key validation, or signature verification fails."""


# ---------------------------------------------------------------------------
# Pinned League of Entropy `quicknet` parameters
# Sources:
#   - rfcs/specs/wave2-tier1-consensus.md, Section 6.1, Step 4
#   - drand mainnet quicknet launch announcement:
#     https://docs.drand.love/blog/2023/10/16/quicknet-is-live/
#   - drand HTTP relays (/52db9ba7.../info):
#     https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/info
#     https://drand.cloudflare.com/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/info
# ---------------------------------------------------------------------------

QUICKNET_CHAIN_HASH_HEX = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
QUICKNET_PUBLIC_KEY_HEX = (
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c"
    "8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb"
    "5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"
)
QUICKNET_GROUP_HASH_HEX = "f477d5c89f21a17c863a7f937c6a6d15859414d2be09cd448d4279af331c5d3e"
QUICKNET_PERIOD_SECS = 3
QUICKNET_GENESIS_TIME = 1692803367
QUICKNET_SCHEME_ID = "bls-unchained-g1-rfc9380"
QUICKNET_BEACON_ID = "quicknet"

# draft-irtf-cfrg-bls-signature-05, Section 4.2.1:
# Basic minimal-signature-size ciphersuite domain separation tag used by drand
# `bls-unchained-g1-rfc9380`.
BLS_SIG_G1_DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"


# ---------------------------------------------------------------------------
# BLS12-381 Curve Parameters
# Source: draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1
# ---------------------------------------------------------------------------

# Seed parameter t = -2^63 - 2^62 - 2^60 - 2^57 - 2^48 - 2^16
BLS_T = -0xD201000000010000

# Base field prime p (381 bits, p == 3 mod 4)
FIELD_PRIME_P = (
    0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
)

# Prime subgroup order r (255 bits)
SUBGROUP_ORDER_R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001

# Curve E(GF(p)): y^2 = x^3 + 4
CURVE_B_G1 = 4

# Base point BP = (x, y) generating G1
G1_GENERATOR: tuple[int, int] = (
    0x17F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB,
    0x08B3F481E3AAA0F1A09E30ED741D8AE4FCF5E095D5D00AF600DB18CB2C04B3EDD03CC744A2888AE40CAA232946C5E7E1,
)

# Twist curve E'(GF(p^2)): y'^2 = x'^3 + 4 * (u + 1), where GF(p^2) = GF(p)[u] / (u^2 + 1)
Fp2 = tuple[int, int]
CURVE_B_G2: Fp2 = (4, 4)

# Base point BP' = (x'_0 + x'_1 * u, y'_0 + y'_1 * u) generating G2
G2_GENERATOR: tuple[Fp2, Fp2] = (
    (
        0x024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8,
        0x13E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E,
    ),
    (
        0x0CE5D527727D6E118CC9CDC6DA2E351AADFD9BAA8CBDD3A76D429A695160D12C923AC9CC3BACA289E193548608B82801,
        0x0606C4A02EA734CC32ACD2B02BC28B99CB3E287E85A763AF267492AB572E99AB3F370D275CEC1DA1AAA9075FF05F79BE,
    ),
)


# ---------------------------------------------------------------------------
# Hash-to-Curve Suite Parameters: BLS12381G1_XMD:SHA-256_SSWU_RO_
# Source: RFC 9380, Section 8.8.1 and Appendix E.2
# ---------------------------------------------------------------------------

H2C_L_BYTES = 64
SSWU_Z = 11
E_PRIME_A = (
    0x144698A3B8E9433D693A02C96D4982B0EA985383EE66A8D8E8981AEFD881AC98936F8DA0E0F97F5CF428082D584C1D
)
E_PRIME_B = (
    0x12E2908D11688030018B12E8753EEE3B2016C1F0F24F4070A0B9C14FCEF35EF55A23215A316CEAA5D1CC48E98E172BE0
)
G1_H_EFF = 0xD201000000010001

# RFC 9380, Appendix E.2: 11-isogeny rational map polynomials from E' to E
# Coefficients are ordered ascending by power of x': [k_{*,0}, k_{*,1}, ...].
# x_den and y_den are monic of degree 10 and 15 respectively.
ISO_X_NUM: tuple[int, ...] = (
    0x11A05F2B1E833340B809101DD99815856B303E88A2D7005FF2627B56CDB4E2C85610C2D5F2E62D6EAEAC1662734649B7,
    0x17294ED3E943AB2F0588BAB22147A81C7C17E75B2F6A8417F565E33C70D1E86B4838F2A6F318C356E834EEF1B3CB83BB,
    0xD54005DB97678EC1D1048C5D10A9A1BCE032473295983E56878E501EC68E25C958C3E3D2A09729FE0179F9DAC9EDCB0,
    0x1778E7166FCC6DB74E0609D307E55412D7F5E4656A8DBF25F1B33289F1B330835336E25CE3107193C5B388641D9B6861,
    0xE99726A3199F4436642B4B3E4118E5499DB995A1257FB3F086EEB65982FAC18985A286F301E77C451154CE9AC8895D9,
    0x1630C3250D7313FF01D1201BF7A74AB5DB3CB17DD952799B9ED3AB9097E68F90A0870D2DCAE73D19CD13C1C66F652983,
    0xD6ED6553FE44D296A3726C38AE652BFB11586264F0F8CE19008E218F9C86B2A8DA25128C1052ECADDD7F225A139ED84,
    0x17B81E7701ABDBE2E8743884D1117E53356DE5AB275B4DB1A682C62EF0F2753339B7C8F8C8F475AF9CCB5618E3F0C88E,
    0x80D3CF1F9A78FC47B90B33563BE990DC43B756CE79F5574A2C596C928C5D1DE4FA295F296B74E956D71986A8497E317,
    0x169B1F8E1BCFA7C42E0C37515D138F22DD2ECB803A0C5C99676314BAF4BB1B7FA3190B2EDC0327797F241067BE390C9E,
    0x10321DA079CE07E272D8EC09D2565B0DFA7DCCDDE6787F96D50AF36003B14866F69B771F8C285DECCA67DF3F1605FB7B,
    0x6E08C248E260E70BD1E962381EDEE3D31D79D7E22C837BC23C0BF1BC24C6B68C24B1B80B64D391FA9C8BA2E8BA2D229,
)
ISO_X_DEN: tuple[int, ...] = (
    0x8CA8D548CFF19AE18B2E62F4BD3FA6F01D5EF4BA35B48BA9C9588617FC8AC62B558D681BE343DF8993CF9FA40D21B1C,
    0x12561A5DEB559C4348B4711298E536367041E8CA0CF0800C0126C2588C48BF5713DAA8846CB026E9E5C8276EC82B3BFF,
    0xB2962FE57A3225E8137E629BFF2991F6F89416F5A718CD1FCA64E00B11ACEACD6A3D0967C94FEDCFCC239BA5CB83E19,
    0x3425581A58AE2FEC83AAFEF7C40EB545B08243F16B1655154CCA8ABC28D6FD04976D5243EECF5C4130DE8938DC62CD8,
    0x13A8E162022914A80A6F1D5F43E7A07DFFDFC759A12062BB8D6B44E833B306DA9BD29BA81F35781D539D395B3532A21E,
    0xE7355F8E4E667B955390F7F0506C6E9395735E9CE9CAD4D0A43BCEF24B8982F7400D24BC4228F11C02DF9A29F6304A5,
    0x772CAACF16936190F3E0C63E0596721570F5799AF53A1894E2E073062AEDE9CEA73B3538F0DE06CEC2574496EE84A3A,
    0x14A7AC2A9D64A8B230B3F5B074CF01996E7F63C21BCA68A81996E1CDF9822C580FA5B9489D11E2D311F7D99BBDCC5A5E,
    0xA10ECF6ADA54F825E920B3DAFC7A3CCE07F8D1D7161366B74100DA67F39883503826692ABBA43704776EC3A79A1D641,
    0x95FC13AB9E92AD4476D6E3EB3A56680F682B4EE96F7D03776DF533978F31C1593174E4B4B7865002D6384D168ECDD0A,
    1,
)
ISO_Y_NUM: tuple[int, ...] = (
    0x90D97C81BA24EE0259D1F094980DCFA11AD138E48A869522B52AF6C956543D3CD0C7AEE9B3BA3C2BE9845719707BB33,
    0x134996A104EE5811D51036D776FB46831223E96C254F383D0F906343EB67AD34D6C56711962FA8BFE097E75A2E41C696,
    0xCC786BAA966E66F4A384C86A3B49942552E2D658A31CE2C344BE4B91400DA7D26D521628B00523B8DFE240C72DE1F6,
    0x1F86376E8981C217898751AD8746757D42AA7B90EEB791C09E4A3EC03251CF9DE405ABA9EC61DECA6355C77B0E5F4CB,
    0x8CC03FDEFE0FF135CAF4FE2A21529C4195536FBE3CE50B879833FD221351ADC2EE7F8DC099040A841B6DAECF2E8FEDB,
    0x16603FCA40634B6A2211E11DB8F0A6A074A7D0D4AFADB7BD76505C3D3AD5544E203F6326C95A807299B23AB13633A5F0,
    0x4AB0B9BCFAC1BBCB2C977D027796B3CE75BB8CA2BE184CB5231413C4D634F3747A87AC2460F415EC961F8855FE9D6F2,
    0x987C8D5333AB86FDE9926BD2CA6C674170A05BFE3BDD81FFD038DA6C26C842642F64550FEDFE935A15E4CA31870FB29,
    0x9FC4018BD96684BE88C9E221E4DA1BB8F3ABD16679DC26C1E8B6E6A1F20CABE69D65201C78607A360370E577BDBA587,
    0xE1BBA7A1186BDB5223ABDE7ADA14A23C42A0CA7915AF6FE06985E7ED1E4D43B9B3F7055DD4EBA6F2BAFAAEBCA731C30,
    0x19713E47937CD1BE0DFD0B8F1D43FB93CD2FCBCB6CAF493FD1183E416389E61031BF3A5CCE3FBAFCE813711AD011C132,
    0x18B46A908F36F6DEB918C143FED2EDCC523559B8AAF0C2462E6BFE7F911F643249D9CDF41B44D606CE07C8A4D0074D8E,
    0xB182CAC101B9399D155096004F53F447AA7B12A3426B08EC02710E807B4633F06C851C1919211F20D4C04F00B971EF8,
    0x245A394AD1ECA9B72FC00AE7BE315DC757B3B080D4C158013E6632D3C40659CC6CF90AD1C232A6442D9D3F5DB980133,
    0x5C129645E44CF1102A159F748C4A3FC5E673D81D7E86568D9AB0F5D396A7CE46BA1049B6579AFB7866B1E715475224B,
    0x15E6BE4E990F03CE4EA50B3B42DF2EB5CB181D8F84965A3957ADD4FA95AF01B2B665027EFEC01C7704B456BE69C8B604,
)
ISO_Y_DEN: tuple[int, ...] = (
    0x16112C4C3A9C98B252181140FAD0EAE9601A6DE578980BE6EEC3232B5BE72E7A07F3688EF60C206D01479253B03663C1,
    0x1962D75C2381201E1A0CBD6C43C348B885C84FF731C4D59CA4A10356F453E01F78A4260763529E3532F6102C2E49A03D,
    0x58DF3306640DA276FAAAE7D6E8EB15778C4855551AE7F310C35A5DD279CD2ECA6757CD636F96F891E2538B53DBF67F2,
    0x16B7D288798E5395F20D23BF89EDB4D1D115C5DBDDBCD30E123DA489E726AF41727364F2C28297ADA8D26D98445F5416,
    0xBE0E079545F43E4B00CC912F8228DDCC6D19C9F0F69BBB0542EDA0FC9DEC916A20B15DC0FD2EDEDDA39142311A5001D,
    0x8D9E5297186DB2D9FB266EAAC783182B70152C65550D881C5ECD87B6F0F5A6449F38DB9DFA9CCE202C6477FAAF9B7AC,
    0x166007C08A99DB2FC3BA8734ACE9824B5EECFDFA8D0CF8EF5DD365BC400A0051D5FA9C01A58B1FB93D1A1399126A775C,
    0x16A3EF08BE3EA7EA03BCDDFABBA6FF6EE5A4375EFA1F4FD7FEB34FD206357132B920F5B00801DEE460EE415A15812ED9,
    0x1866C8ED336C61231A1BE54FD1D74CC4F9FB0CE4C6AF5920ABC5750C4BF39B4852CFE2F7BB9248836B233D9D55535D4A,
    0x167A55CDA70A6E1CEA820597D94A84903216F763E13D87BB5308592E7EA7D4FBC7385EA3D529B35E346EF48BB8913F55,
    0x4D2F259EEA405BD48F010A01AD2911D9C6DD039BB61A6290E591B36E636A5C871A5C29F4F83060400F8B49CBA8F6AA8,
    0xACCBB67481D033FF5852C1E48C50C477F94FF8AEFCE42D28C0F9A88CEA7913516F968986F7EBBEA9684B529E2561092,
    0xAD6B9514C767FE3C3613144B45F1496543346D98ADF02267D5CEEF9A00D9B8693000763E3B90AC11E99B138573345CC,
    0x2660400EB2E4F3B628BDD0D53CD76F2BF565B94E72927C1CB748DF27942480E420517BD8714CC80D1FADC1326ED06F7,
    0xE0FA1D816DDC03E6B24255E0D7819C171C40F65E273B853324EFCD6356CAA205CA2F570F13497804415473A1D634B8F,
    1,
)


# drand Protocol Specification, Section "Root of trust" (`Info.Hash()`):
def compute_drand_chain_hash(
    period_secs: int,
    genesis_time: int,
    public_key_bytes: bytes,
    group_hash_bytes: bytes,
    beacon_id: str = QUICKNET_BEACON_ID,
) -> str:
    """Recompute drand's canonical chain hash from its public `Info` parameters.

    Per drand's `Info.Hash()` specification:
      SHA-256(uint32_be(period_secs) || int64_be(genesis_time) || public_key || group_hash [|| beacon_id])
    where `beacon_id` UTF-8 bytes are appended iff `beacon_id` is not a default
    beacon identifier (`""` or `"default"`).
    """
    if not (0 <= period_secs <= 0xFFFFFFFF):
        raise DrandVerificationError("period_secs must fit in unsigned 32-bit integer")
    if not (-(1 << 63) <= genesis_time <= (1 << 63) - 1):
        raise DrandVerificationError("genesis_time must fit in signed 64-bit integer")
    h = hashlib.sha256()
    h.update(struct.pack(">Iq", period_secs, genesis_time))
    h.update(public_key_bytes)
    h.update(group_hash_bytes)
    if beacon_id not in ("", "default"):
        h.update(beacon_id.encode("utf-8"))
    return h.hexdigest()


# RFC 8017, Section 4.1 (referenced by RFC 9380, Section 4):
def i2osp(x: int, x_len: int) -> bytes:
    """Convert non-negative integer `x` to a big-endian byte string of length `x_len`."""
    if x < 0 or x >= (1 << (8 * x_len)):
        raise DrandVerificationError(f"integer out of range for I2OSP length {x_len}")
    return x.to_bytes(x_len, "big")


# RFC 8017, Section 4.2 (referenced by RFC 9380, Section 4):
def os2ip(octets: bytes) -> int:
    """Convert a big-endian byte string to a non-negative integer."""
    return int.from_bytes(octets, "big")


# RFC 9380, Section 4 (`inv0`):
def inv0_fp(x: int) -> int:
    """Compute `inv0(x) := x^(p - 2) mod p` (maps 0 to 0)."""
    x_mod = x % FIELD_PRIME_P
    if x_mod == 0:
        return 0
    return pow(x_mod, FIELD_PRIME_P - 2, FIELD_PRIME_P)


# RFC 9380, Section 4 (`is_square`):
def is_square_fp(x: int) -> bool:
    """Euler's criterion `x^((p - 1) / 2) in {0, 1}` in GF(p)."""
    e = pow(x % FIELD_PRIME_P, (FIELD_PRIME_P - 1) // 2, FIELD_PRIME_P)
    return e in (0, 1)


# RFC 9380, Section 4.1 (`sgn0_m_eq_1`):
def sgn0_fp(x: int) -> int:
    """Return `x mod 2` for `x` in `[0, p - 1]`."""
    return (x % FIELD_PRIME_P) & 1


# RFC 9380, Appendix I.1 (`sqrt_3mod4`):
def sqrt_fp(x: int) -> int | None:
    """Square root in GF(p) where `p == 3 (mod 4)`: `z = x^((p + 1) / 4) mod p`."""
    x_mod = x % FIELD_PRIME_P
    z = pow(x_mod, (FIELD_PRIME_P + 1) // 4, FIELD_PRIME_P)
    if (z * z) % FIELD_PRIME_P != x_mod:
        return None
    return z


FP2_ZERO: Fp2 = (0, 0)
FP2_ONE: Fp2 = (1, 0)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^2) = GF(p)[u] / (u^2 + 1)`):
def fp2_add(a: Fp2, b: Fp2) -> Fp2:
    """Addition in GF(p^2)."""
    return ((a[0] + b[0]) % FIELD_PRIME_P, (a[1] + b[1]) % FIELD_PRIME_P)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^2) = GF(p)[u] / (u^2 + 1)`):
def fp2_sub(a: Fp2, b: Fp2) -> Fp2:
    """Subtraction in GF(p^2)."""
    return ((a[0] - b[0]) % FIELD_PRIME_P, (a[1] - b[1]) % FIELD_PRIME_P)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^2) = GF(p)[u] / (u^2 + 1)`):
def fp2_neg(a: Fp2) -> Fp2:
    """Negation in GF(p^2)."""
    return ((-a[0]) % FIELD_PRIME_P, (-a[1]) % FIELD_PRIME_P)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^2) = GF(p)[u] / (u^2 + 1)`):
def fp2_mul(a: Fp2, b: Fp2) -> Fp2:
    """Multiplication in GF(p^2) with `u^2 = -1`."""
    a0, a1 = a
    b0, b1 = b
    return (
        (a0 * b0 - a1 * b1) % FIELD_PRIME_P,
        (a0 * b1 + a1 * b0) % FIELD_PRIME_P,
    )


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^2) = GF(p)[u] / (u^2 + 1)`):
def fp2_sqr(a: Fp2) -> Fp2:
    """Squaring in GF(p^2) with `u^2 = -1`."""
    a0, a1 = a
    return (
        ((a0 - a1) * (a0 + a1)) % FIELD_PRIME_P,
        (2 * a0 * a1) % FIELD_PRIME_P,
    )


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^2) = GF(p)[u] / (u^2 + 1)`):
def fp2_inv(a: Fp2) -> Fp2:
    """Multiplicative inverse in GF(p^2): `(a0 - a1*u) / (a0^2 + a1^2)`."""
    if a == FP2_ZERO:
        raise DrandVerificationError("division by zero in GF(p^2)")
    a0, a1 = a
    norm_inv = pow((a0 * a0 + a1 * a1) % FIELD_PRIME_P, FIELD_PRIME_P - 2, FIELD_PRIME_P)
    return ((a0 * norm_inv) % FIELD_PRIME_P, (-a1 * norm_inv) % FIELD_PRIME_P)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^2) = GF(p)[u] / (u^2 + 1)`):
def fp2_pow(base: Fp2, exp: int) -> Fp2:
    """Square-and-multiply exponentiation in GF(p^2)."""
    result = FP2_ONE
    cur = base
    n = exp
    while n > 0:
        if n & 1:
            result = fp2_mul(result, cur)
        n >>= 1
        if n:
            cur = fp2_sqr(cur)
    return result


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`v^3 = u + 1` non-residue in GF(p^2)):
def fp2_mul_u_plus_1(a: Fp2) -> Fp2:
    """Multiply by `u + 1` in GF(p^2): `(a0 + a1*u)(1 + u) = (a0 - a1) + (a0 + a1)*u`."""
    return ((a[0] - a[1]) % FIELD_PRIME_P, (a[0] + a[1]) % FIELD_PRIME_P)


# Constants for RFC 9380 Appendix I.3 (`sqrt_9mod16`) in GF(p^2), where `p^2 == 9 (mod 16)`
_INV_SQRT_MINUS_2 = inv0_fp(pow(FIELD_PRIME_P - 2, (FIELD_PRIME_P + 1) // 4, FIELD_PRIME_P))
_SQRT_FP2_C1: Fp2 = (0, 1)
_SQRT_FP2_C2: Fp2 = (_INV_SQRT_MINUS_2, (-_INV_SQRT_MINUS_2) % FIELD_PRIME_P)
_SQRT_FP2_C3: Fp2 = (_INV_SQRT_MINUS_2, _INV_SQRT_MINUS_2)
_SQRT_FP2_C4: int = (FIELD_PRIME_P * FIELD_PRIME_P + 7) // 16


# RFC 9380, Appendix I.3 (`sqrt_9mod16`):
def sqrt_fp2(x: Fp2) -> Fp2 | None:
    """Square root in GF(p^2) where `q = p^2 == 9 (mod 16)`."""
    tv1 = fp2_pow(x, _SQRT_FP2_C4)
    tv2 = fp2_mul(_SQRT_FP2_C1, tv1)
    tv3 = fp2_mul(_SQRT_FP2_C2, tv1)
    tv4 = fp2_mul(_SQRT_FP2_C3, tv1)
    e1 = fp2_sqr(tv2) == x
    e2 = fp2_sqr(tv3) == x
    tv1 = tv2 if e1 else tv1
    tv2 = tv3 if e2 else tv4
    e3 = fp2_sqr(tv2) == x
    z = tv2 if e3 else tv1
    if fp2_sqr(z) != x:
        return None
    return z


Fp6 = tuple[Fp2, Fp2, Fp2]
FP6_ZERO: Fp6 = (FP2_ZERO, FP2_ZERO, FP2_ZERO)
FP6_ONE: Fp6 = (FP2_ONE, FP2_ZERO, FP2_ZERO)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^6) = GF(p^2)[v] / (v^3 - u - 1)`):
def fp6_add(a: Fp6, b: Fp6) -> Fp6:
    """Addition in GF(p^6)."""
    return (fp2_add(a[0], b[0]), fp2_add(a[1], b[1]), fp2_add(a[2], b[2]))


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^6) = GF(p^2)[v] / (v^3 - u - 1)`):
def fp6_sub(a: Fp6, b: Fp6) -> Fp6:
    """Subtraction in GF(p^6)."""
    return (fp2_sub(a[0], b[0]), fp2_sub(a[1], b[1]), fp2_sub(a[2], b[2]))


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^6) = GF(p^2)[v] / (v^3 - u - 1)`):
def fp6_neg(a: Fp6) -> Fp6:
    """Negation in GF(p^6)."""
    return (fp2_neg(a[0]), fp2_neg(a[1]), fp2_neg(a[2]))


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^6) = GF(p^2)[v] / (v^3 - u - 1)`):
def fp6_mul_v(a: Fp6) -> Fp6:
    """Multiply by `v` in GF(p^6) using `v^3 = u + 1`."""
    return (fp2_mul_u_plus_1(a[2]), a[0], a[1])


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^6) = GF(p^2)[v] / (v^3 - u - 1)`):
def fp6_mul(a: Fp6, b: Fp6) -> Fp6:
    """Multiplication in GF(p^6)."""
    t0 = fp2_mul(a[0], b[0])
    t1 = fp2_mul(a[1], b[1])
    t2 = fp2_mul(a[2], b[2])
    c0 = fp2_add(
        t0,
        fp2_mul_u_plus_1(
            fp2_sub(fp2_mul(fp2_add(a[1], a[2]), fp2_add(b[1], b[2])), fp2_add(t1, t2))
        ),
    )
    c1 = fp2_add(
        fp2_sub(fp2_mul(fp2_add(a[0], a[1]), fp2_add(b[0], b[1])), fp2_add(t0, t1)),
        fp2_mul_u_plus_1(t2),
    )
    c2 = fp2_add(
        fp2_sub(fp2_mul(fp2_add(a[0], a[2]), fp2_add(b[0], b[2])), fp2_add(t0, t2)),
        t1,
    )
    return (c0, c1, c2)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^6) = GF(p^2)[v] / (v^3 - u - 1)`):
def fp6_inv(a: Fp6) -> Fp6:
    """Multiplicative inverse in GF(p^6)."""
    a0, a1, a2 = a
    c0 = fp2_sub(fp2_sqr(a0), fp2_mul_u_plus_1(fp2_mul(a1, a2)))
    c1 = fp2_sub(fp2_mul_u_plus_1(fp2_sqr(a2)), fp2_mul(a0, a1))
    c2 = fp2_sub(fp2_sqr(a1), fp2_mul(a0, a2))
    det = fp2_add(
        fp2_mul(a0, c0),
        fp2_mul_u_plus_1(fp2_add(fp2_mul(a2, c1), fp2_mul(a1, c2))),
    )
    det_inv = fp2_inv(det)
    return (fp2_mul(c0, det_inv), fp2_mul(c1, det_inv), fp2_mul(c2, det_inv))


Fp12 = tuple[Fp6, Fp6]
FP12_ZERO: Fp12 = (FP6_ZERO, FP6_ZERO)
FP12_ONE: Fp12 = (FP6_ONE, FP6_ZERO)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^12) = GF(p^6)[w] / (w^2 - v)`):
def fp12_add(a: Fp12, b: Fp12) -> Fp12:
    """Addition in GF(p^12)."""
    return (fp6_add(a[0], b[0]), fp6_add(a[1], b[1]))


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^12) = GF(p^6)[w] / (w^2 - v)`):
def fp12_sub(a: Fp12, b: Fp12) -> Fp12:
    """Subtraction in GF(p^12)."""
    return (fp6_sub(a[0], b[0]), fp6_sub(a[1], b[1]))


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^12) = GF(p^6)[w] / (w^2 - v)`):
def fp12_neg(a: Fp12) -> Fp12:
    """Negation in GF(p^12)."""
    return (fp6_neg(a[0]), fp6_neg(a[1]))


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^12) = GF(p^6)[w] / (w^2 - v)`):
def fp12_mul(a: Fp12, b: Fp12) -> Fp12:
    """Multiplication in GF(p^12)."""
    t0 = fp6_mul(a[0], b[0])
    t1 = fp6_mul(a[1], b[1])
    c0 = fp6_add(t0, fp6_mul_v(t1))
    c1 = fp6_sub(fp6_mul(fp6_add(a[0], a[1]), fp6_add(b[0], b[1])), fp6_add(t0, t1))
    return (c0, c1)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^12) = GF(p^6)[w] / (w^2 - v)`):
def fp12_sqr(a: Fp12) -> Fp12:
    """Squaring in GF(p^12)."""
    ab = fp6_mul(a[0], a[1])
    c0 = fp6_sub(
        fp6_mul(fp6_add(a[0], a[1]), fp6_add(a[0], fp6_mul_v(a[1]))),
        fp6_add(ab, fp6_mul_v(ab)),
    )
    return (c0, fp6_add(ab, ab))


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^12) = GF(p^6)[w] / (w^2 - v)`):
def fp12_inv(a: Fp12) -> Fp12:
    """Multiplicative inverse in GF(p^12): `(a0 - a1*w) / (a0^2 - v*a1^2)`."""
    if a == FP12_ZERO:
        raise DrandVerificationError("division by zero in GF(p^12)")
    norm = fp6_sub(fp6_mul(a[0], a[0]), fp6_mul_v(fp6_mul(a[1], a[1])))
    norm_inv = fp6_inv(norm)
    return (fp6_mul(a[0], norm_inv), fp6_mul(fp6_neg(a[1]), norm_inv))


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 4.2.1 (`GF(p^12) = GF(p^6)[w] / (w^2 - v)`):
def fp12_pow(base: Fp12, exp: int) -> Fp12:
    """Square-and-multiply exponentiation in GF(p^12)."""
    result = FP12_ONE
    cur = base
    n = exp
    while n > 0:
        if n & 1:
            result = fp12_mul(result, cur)
        n >>= 1
        if n:
            cur = fp12_sqr(cur)
    return result


G1Point = tuple[int, int] | None
G2Point = tuple[Fp2, Fp2] | None


# draft-irtf-cfrg-pairing-friendly-curves-11, Sections 2.1 and 4.2.1 (`E: y^2 = x^3 + 4`):
def g1_on_curve(point: G1Point) -> bool:
    """Check whether `point` lies on `E(GF(p)): y^2 = x^3 + 4` (including `None` as O_E)."""
    if point is None:
        return True
    x, y = point
    return (y * y - (x * x * x + CURVE_B_G1)) % FIELD_PRIME_P == 0


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 2.1:
def g1_neg(point: G1Point) -> G1Point:
    """Negate an affine point on E(GF(p))."""
    if point is None:
        return None
    return (point[0], (-point[1]) % FIELD_PRIME_P)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 2.1:
def g1_add(p1: G1Point, p2: G1Point) -> G1Point:
    """Weierstrass group law on `E(GF(p)): y^2 = x^3 + 4`."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % FIELD_PRIME_P == 0:
            return None
        lam = (3 * x1 * x1 * inv0_fp(2 * y1)) % FIELD_PRIME_P
    else:
        lam = ((y2 - y1) * inv0_fp(x2 - x1)) % FIELD_PRIME_P
    x3 = (lam * lam - x1 - x2) % FIELD_PRIME_P
    y3 = (lam * (x1 - x3) - y1) % FIELD_PRIME_P
    return (x3, y3)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 2.1:
def g1_mul(point: G1Point, scalar: int) -> G1Point:
    """Scalar multiplication `[scalar]point` on E(GF(p))."""
    if scalar < 0:
        return g1_mul(g1_neg(point), -scalar)
    result: G1Point = None
    addend = point
    n = scalar
    while n > 0:
        if n & 1:
            result = g1_add(result, addend)
        n >>= 1
        if n:
            addend = g1_add(addend, addend)
    return result


# draft-irtf-cfrg-bls-signature-05, Section 1.3 (`subgroup_check_E1`) and Appendix A:
def g1_subgroup_check(point: G1Point) -> bool:
    """Verify prime-order subgroup membership via `[r]P == O_E`."""
    return g1_mul(point, SUBGROUP_ORDER_R) is None


# draft-irtf-cfrg-pairing-friendly-curves-11, Sections 2.1 and 4.2.1 (`E': y'^2 = x'^3 + 4(u + 1)`):
def g2_on_curve(point: G2Point) -> bool:
    """Check whether `point` lies on `E'(GF(p^2)): y'^2 = x'^3 + 4(u + 1)`."""
    if point is None:
        return True
    x, y = point
    rhs = fp2_add(fp2_mul(fp2_sqr(x), x), CURVE_B_G2)
    return fp2_sqr(y) == rhs


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 2.1:
def g2_neg(point: G2Point) -> G2Point:
    """Negate an affine point on E'(GF(p^2))."""
    if point is None:
        return None
    return (point[0], fp2_neg(point[1]))


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 2.1:
def g2_add(q1: G2Point, q2: G2Point) -> G2Point:
    """Weierstrass group law on `E'(GF(p^2)): y'^2 = x'^3 + 4(u + 1)`."""
    if q1 is None:
        return q2
    if q2 is None:
        return q1
    x1, y1 = q1
    x2, y2 = q2
    if x1 == x2:
        if fp2_add(y1, y2) == FP2_ZERO:
            return None
        lam = fp2_mul(fp2_mul((3, 0), fp2_sqr(x1)), fp2_inv(fp2_add(y1, y1)))
    else:
        lam = fp2_mul(fp2_sub(y2, y1), fp2_inv(fp2_sub(x2, x1)))
    x3 = fp2_sub(fp2_sub(fp2_sqr(lam), x1), x2)
    y3 = fp2_sub(fp2_mul(lam, fp2_sub(x1, x3)), y1)
    return (x3, y3)


# draft-irtf-cfrg-pairing-friendly-curves-11, Section 2.1:
def g2_mul(point: G2Point, scalar: int) -> G2Point:
    """Scalar multiplication `[scalar]point` on E'(GF(p^2))."""
    if scalar < 0:
        return g2_mul(g2_neg(point), -scalar)
    result: G2Point = None
    addend = point
    n = scalar
    while n > 0:
        if n & 1:
            result = g2_add(result, addend)
        n >>= 1
        if n:
            addend = g2_add(addend, addend)
    return result


# draft-irtf-cfrg-bls-signature-05, Section 1.3 (`subgroup_check_E2`) and Appendix A:
def g2_subgroup_check(point: G2Point) -> bool:
    """Verify prime-order subgroup membership via `[r]Q == O_E'`."""
    return g2_mul(point, SUBGROUP_ORDER_R) is None


# draft-irtf-cfrg-pairing-friendly-curves-11, Appendix C (`sign_GF_p`):
def sign_gf_p(y: int) -> int:
    """Return `1` if `y > (p - 1) / 2`, else `0`."""
    return 1 if y > (FIELD_PRIME_P - 1) // 2 else 0


# draft-irtf-cfrg-pairing-friendly-curves-11, Appendix C (`sign_GF_p^2`):
def sign_gf_p2(y: Fp2) -> int:
    """Return lexicographic sign bit of `y = y_0 + y_1 * u` (`y_1` first, else `y_0`)."""
    y0, y1 = y
    if y1 == 0:
        return sign_gf_p(y0)
    return 1 if y1 > (FIELD_PRIME_P - 1) // 2 else 0


# draft-irtf-cfrg-pairing-friendly-curves-11, Appendix C.2 & draft-irtf-cfrg-bls-signature-05, Section 2.7:
def decompress_g1(s_string: bytes) -> tuple[int, int]:
    """Deserialize and validate a non-identity ZCash compressed 48-byte G1 point."""
    if len(s_string) != 48:
        raise DrandVerificationError(f"G1 point must be 48 bytes, got {len(s_string)}")

    # Appendix C.2 Step 1: Extract and validate metadata bits (C_bit, I_bit, S_bit).
    m_byte = s_string[0] & 0xE0
    if m_byte in (0x20, 0x60, 0xE0):
        raise DrandVerificationError(f"invalid ZCash G1 metadata flag bits 0x{m_byte:02x}")
    c_bit = (m_byte >> 7) & 1
    i_bit = (m_byte >> 6) & 1
    s_bit = (m_byte >> 5) & 1

    # Appendix C.2 Step 2: Require compressed format (`C_bit == 1`).
    if c_bit != 1:
        raise DrandVerificationError("G1 point compression flag bit (0x80) is not set")

    # Appendix C.2 Step 3: Clear top three metadata bits.
    masked = bytearray(s_string)
    masked[0] &= 0x1F

    # Appendix C.2 Step 4: Check infinity flag; reject non-zero payload and point at infinity.
    if i_bit == 1:
        if any(b != 0 for b in masked):
            raise DrandVerificationError("non-zero coordinate bits with G1 infinity flag set")
        raise DrandVerificationError("G1 point at infinity is not allowed")

    # Appendix C.2 Step 6 + ZCash canonical field element requirement (`x < p`).
    x = os2ip(bytes(masked))
    if x >= FIELD_PRIME_P:
        raise DrandVerificationError("G1 x-coordinate is not below field prime p")

    # Appendix C.2 Step 7: Solve y^2 = x^3 + 4 in GF(p).
    y2 = (pow(x, 3, FIELD_PRIME_P) + CURVE_B_G1) % FIELD_PRIME_P
    y = sqrt_fp(y2)
    if y is None:
        raise DrandVerificationError("G1 point is not on curve y^2 = x^3 + 4")

    # Appendix C.2 Step 8 + BLS CoreVerify subgroup check.
    if sign_gf_p(y) != s_bit:
        y = (-y) % FIELD_PRIME_P

    point = (x, y)
    if not g1_subgroup_check(point):
        raise DrandVerificationError("G1 point is outside the prime-order subgroup")
    return point


# draft-irtf-cfrg-pairing-friendly-curves-11, Appendix C.2 & draft-irtf-cfrg-bls-signature-05, Section 2.5:
def decompress_g2(s_string: bytes) -> tuple[Fp2, Fp2]:
    """Deserialize and validate a non-identity ZCash compressed 96-byte G2 point."""
    if len(s_string) != 96:
        raise DrandVerificationError(f"G2 point must be 96 bytes, got {len(s_string)}")

    # Appendix C.2 Step 1: Extract and validate metadata bits (C_bit, I_bit, S_bit).
    m_byte = s_string[0] & 0xE0
    if m_byte in (0x20, 0x60, 0xE0):
        raise DrandVerificationError(f"invalid ZCash G2 metadata flag bits 0x{m_byte:02x}")
    c_bit = (m_byte >> 7) & 1
    i_bit = (m_byte >> 6) & 1
    s_bit = (m_byte >> 5) & 1

    # Appendix C.2 Step 2: Require compressed format (`C_bit == 1`).
    if c_bit != 1:
        raise DrandVerificationError("G2 point compression flag bit (0x80) is not set")

    # Appendix C.2 Step 3: Clear top three metadata bits.
    masked = bytearray(s_string)
    masked[0] &= 0x1F

    # Appendix C.2 Step 4: Check infinity flag; reject non-zero payload and point at infinity.
    if i_bit == 1:
        if any(b != 0 for b in masked):
            raise DrandVerificationError("non-zero coordinate bits with G2 infinity flag set")
        raise DrandVerificationError("G2 point at infinity is not allowed")

    # Appendix C.1 / C.2 Step 6: `x_string = I2OSP(x_1, 48) || I2OSP(x_0, 48)` with `x_1, x_0 < p`.
    x1 = os2ip(bytes(masked[:48]))
    x0 = os2ip(bytes(masked[48:]))
    if x1 >= FIELD_PRIME_P or x0 >= FIELD_PRIME_P:
        raise DrandVerificationError("G2 x-coordinate component is not below field prime p")
    x: Fp2 = (x0, x1)

    # Appendix C.2 Step 7: Solve y^2 = x^3 + 4 * (u + 1) in GF(p^2).
    y2 = fp2_add(fp2_mul(fp2_sqr(x), x), CURVE_B_G2)
    y = sqrt_fp2(y2)
    if y is None:
        raise DrandVerificationError("G2 point is not on curve y^2 = x^3 + 4(u + 1)")

    # Appendix C.2 Step 8 + BLS KeyValidate subgroup check.
    if sign_gf_p2(y) != s_bit:
        y = fp2_neg(y)

    point = (x, y)
    if not g2_subgroup_check(point):
        raise DrandVerificationError("G2 point is outside the prime-order subgroup")
    return point


# RFC 9380, Section 5.3.1 (`expand_message_xmd` with SHA-256):
def expand_message_xmd(msg: bytes, dst: bytes, len_in_bytes: int) -> bytes:
    """Expand `msg` and `dst` to `len_in_bytes` uniform bytes using SHA-256 (`b=256, s=64`)."""
    b_in_bytes = 32
    s_in_bytes = 64
    ell = (len_in_bytes + b_in_bytes - 1) // b_in_bytes
    if ell > 255 or len_in_bytes > 65535 or len(dst) > 255:
        raise DrandVerificationError("expand_message_xmd parameter out of range")
    if len(dst) == 0:
        raise DrandVerificationError("expand_message_xmd requires non-empty DST (Section 3.1)")

    dst_prime = dst + i2osp(len(dst), 1)
    z_pad = i2osp(0, s_in_bytes)
    l_i_b_str = i2osp(len_in_bytes, 2)
    msg_prime = z_pad + msg + l_i_b_str + i2osp(0, 1) + dst_prime

    b_0 = hashlib.sha256(msg_prime).digest()
    b_1 = hashlib.sha256(b_0 + i2osp(1, 1) + dst_prime).digest()
    blocks = [b_1]
    for i in range(2, ell + 1):
        strxor = bytes(x ^ y for x, y in zip(b_0, blocks[-1]))
        b_i = hashlib.sha256(strxor + i2osp(i, 1) + dst_prime).digest()
        blocks.append(b_i)
    uniform_bytes = b"".join(blocks)
    return uniform_bytes[:len_in_bytes]


# RFC 9380, Section 5.2 (`hash_to_field`) and Section 8.8.1 (`m = 1, L = 64`):
def hash_to_field_fp(msg: bytes, dst: bytes, count: int) -> list[int]:
    """Hash `msg` into `count` elements of GF(p)."""
    len_in_bytes = count * H2C_L_BYTES
    uniform_bytes = expand_message_xmd(msg, dst, len_in_bytes)
    elements: list[int] = []
    for i in range(count):
        elm_offset = H2C_L_BYTES * i
        tv = uniform_bytes[elm_offset : elm_offset + H2C_L_BYTES]
        e_0 = os2ip(tv) % FIELD_PRIME_P
        elements.append(e_0)
    return elements


# RFC 9380, Section 6.6.2 (Simplified SWU Operations 1-10) and Section 8.8.1 (`E'`):
def map_to_curve_simple_swu(u: int) -> tuple[int, int]:
    """Map field element `u in GF(p)` onto isogenous curve `E': y'^2 = x'^3 + A'*x' + B'`."""
    u_mod = u % FIELD_PRIME_P
    u2 = (u_mod * u_mod) % FIELD_PRIME_P
    u4 = (u2 * u2) % FIELD_PRIME_P

    # 1. tv1 = inv0(Z^2 * u^4 + Z * u^2)
    tv1 = inv0_fp(SSWU_Z * SSWU_Z * u4 + SSWU_Z * u2)
    # 2. x1 = (-B' / A') * (1 + tv1)
    x1 = ((-E_PRIME_B * inv0_fp(E_PRIME_A)) * (1 + tv1)) % FIELD_PRIME_P
    # 3. If tv1 == 0, set x1 = B' / (Z * A')
    if tv1 == 0:
        x1 = (E_PRIME_B * inv0_fp(SSWU_Z * E_PRIME_A)) % FIELD_PRIME_P
    # 4. gx1 = x1^3 + A' * x1 + B'
    gx1 = (pow(x1, 3, FIELD_PRIME_P) + E_PRIME_A * x1 + E_PRIME_B) % FIELD_PRIME_P
    # 5. x2 = Z * u^2 * x1
    x2 = (SSWU_Z * u2 * x1) % FIELD_PRIME_P
    # 6. gx2 = x2^3 + A' * x2 + B'
    gx2 = (pow(x2, 3, FIELD_PRIME_P) + E_PRIME_A * x2 + E_PRIME_B) % FIELD_PRIME_P
    # 7-8. Select square candidate and take square root.
    if is_square_fp(gx1):
        x = x1
        y = sqrt_fp(gx1)
    else:
        x = x2
        y = sqrt_fp(gx2)
    if y is None:
        raise DrandVerificationError("internal error: neither SSWU candidate was square")
    # 9. If sgn0(u) != sgn0(y), set y = -y
    if sgn0_fp(u_mod) != sgn0_fp(y):
        y = (-y) % FIELD_PRIME_P
    # 10. return (x, y)
    return (x, y)


# RFC 9380, Appendix E.2 (polynomial evaluation helper for 11-isogeny rational map):
def _eval_poly_fp(coeffs_asc: tuple[int, ...], x: int) -> int:
    """Evaluate `sum(coeffs_asc[i] * x^i)` in GF(p) via Horner's rule."""
    acc = 0
    for coeff in reversed(coeffs_asc):
        acc = (acc * x + coeff) % FIELD_PRIME_P
    return acc


# RFC 9380, Section 6.6.3 and Appendix E.2 (`11-Isogeny Map for BLS12-381 G1`):
def iso_map_g1(x_prime: int, y_prime: int) -> G1Point:
    """Evaluate the 11-isogeny map from `(x', y')` on `E'` to `(x, y)` on `E`."""
    x_num = _eval_poly_fp(ISO_X_NUM, x_prime)
    x_den = _eval_poly_fp(ISO_X_DEN, x_prime)
    y_num = _eval_poly_fp(ISO_Y_NUM, x_prime)
    y_den = _eval_poly_fp(ISO_Y_DEN, x_prime)
    if x_den == 0 or y_den == 0:
        return None
    x = (x_num * inv0_fp(x_den)) % FIELD_PRIME_P
    y = (y_prime * y_num * inv0_fp(y_den)) % FIELD_PRIME_P
    return (x, y)


# RFC 9380, Section 6.6.3 (`Simplified SWU for AB == 0`) and Section 8.8.1:
def map_to_curve_g1(u: int) -> G1Point:
    """Compose `map_to_curve_simple_swu` on `E'` with `iso_map_g1` to `E`."""
    x_prime, y_prime = map_to_curve_simple_swu(u)
    return iso_map_g1(x_prime, y_prime)


# RFC 9380, Section 7 (`clear_cofactor`) and Section 8.8.1 (`h_eff = 0xd201000000010001`):
def clear_cofactor_g1(point: G1Point) -> G1Point:
    """Clear cofactor on BLS12-381 G1 via `h_eff * point`."""
    return g1_mul(point, G1_H_EFF)


# RFC 9380, Section 3 (`hash_to_curve`) and Section 8.8.1 (`BLS12381G1_XMD:SHA-256_SSWU_RO_`):
def hash_to_curve_g1(msg: bytes, dst: bytes = BLS_SIG_G1_DST) -> G1Point:
    """Uniform random-oracle encoding `hash_to_curve(msg)` into BLS12-381 G1."""
    u = hash_to_field_fp(msg, dst, 2)
    q0 = map_to_curve_g1(u[0])
    q1 = map_to_curve_g1(u[1])
    r_pt = g1_add(q0, q1)
    return clear_cofactor_g1(r_pt)


_U_PLUS_1_INV: Fp2 = fp2_inv((1, 1))
_FINAL_EXP_HARD: int = (FIELD_PRIME_P**4 - FIELD_PRIME_P**2 + 1) // SUBGROUP_ORDER_R
_MILLER_BITS: str = bin(-BLS_T)[3:]

EcFp12Point = tuple[Fp12, Fp12] | None


# draft-irtf-cfrg-pairing-friendly-curves-11, Sections 2.5 and 4.2.1 (`GF(p) -> GF(p^12)`):
def _embed_fp_in_fp12(x: int) -> Fp12:
    """Embed a base-field element `x in GF(p)` into `GF(p^12)`."""
    return (((x % FIELD_PRIME_P, 0), FP2_ZERO, FP2_ZERO), FP6_ZERO)


# draft-irtf-cfrg-pairing-friendly-curves-11, Sections 2.2, 2.4, and 4.2.1 (M-type sextic twist):
def untwist_g2(q_prime: tuple[Fp2, Fp2]) -> tuple[Fp12, Fp12]:
    """Map `(x', y')` on M-type twist `E'(GF(p^2))` to `(x'*w^-2, y'*w^-3)` on `E(GF(p^12))`."""
    xq, yq = q_prime
    x_fp12: Fp12 = ((FP2_ZERO, FP2_ZERO, fp2_mul(xq, _U_PLUS_1_INV)), FP6_ZERO)
    y_fp12: Fp12 = (FP6_ZERO, (FP2_ZERO, fp2_mul(yq, _U_PLUS_1_INV), FP2_ZERO))
    return (x_fp12, y_fp12)


# draft-irtf-cfrg-pairing-friendly-curves-11, Appendix A (`Line_function`):
def line_function_and_add(
    q1: tuple[Fp12, Fp12],
    q2: tuple[Fp12, Fp12],
    p_pt: tuple[int, int],
) -> tuple[Fp12, EcFp12Point]:
    """Evaluate `Line_function(Q_1, Q_2, P)` in GF(p^12) and return `(line_val, Q_1 + Q_2)`."""
    x1, y1 = q1
    x2, y2 = q2
    xp = _embed_fp_in_fp12(p_pt[0])
    yp = _embed_fp_in_fp12(p_pt[1])

    if x1 == x2 and y1 == y2:
        if y1 == FP12_ZERO:
            return fp12_sub(xp, x1), None
        three = _embed_fp_in_fp12(3)
        lam = fp12_mul(fp12_mul(three, fp12_sqr(x1)), fp12_inv(fp12_add(y1, y1)))
        x3 = fp12_sub(fp12_sqr(lam), fp12_add(x1, x2))
        y3 = fp12_sub(fp12_mul(lam, fp12_sub(x1, x3)), y1)
        line_val = fp12_sub(fp12_add(fp12_mul(lam, fp12_sub(xp, x1)), y1), yp)
        return line_val, (x3, y3)

    if x1 == x2:
        return fp12_sub(xp, x1), None

    lam = fp12_mul(fp12_sub(y2, y1), fp12_inv(fp12_sub(x2, x1)))
    x3 = fp12_sub(fp12_sub(fp12_sqr(lam), x1), x2)
    y3 = fp12_sub(fp12_mul(lam, fp12_sub(x1, x3)), y1)
    line_val = fp12_sub(fp12_add(fp12_mul(lam, fp12_sub(xp, x1)), y1), yp)
    return line_val, (x3, y3)


# draft-irtf-cfrg-pairing-friendly-curves-11, Appendix A.2 (`Optimal Ate Pairings over BLS Curves`):
def optimal_ate_pairing(p_pt: G1Point, q_pt: G2Point) -> Fp12:
    """Compute the Optimal Ate pairing `e(P, Q)` in `G_T` for `P in G_1, Q in G_2`."""
    if p_pt is None or q_pt is None:
        return FP12_ONE

    xq, yq = untwist_g2(q_pt)
    neg_q = (xq, fp12_neg(yq))
    f = FP12_ONE
    t_acc: EcFp12Point = neg_q

    for bit in _MILLER_BITS:
        if t_acc is None:
            raise DrandVerificationError("unexpected identity accumulator during Miller loop")
        line_tt, t_acc = line_function_and_add(t_acc, t_acc, p_pt)
        f = fp12_mul(fp12_sqr(f), line_tt)
        if bit == "1":
            if t_acc is None:
                raise DrandVerificationError("unexpected identity accumulator during Miller add step")
            line_tq, t_acc = line_function_and_add(t_acc, neg_q, p_pt)
            f = fp12_mul(f, line_tq)

    # Final exponentiation `f^((p^12 - 1) / r)` factored as `(p^6 - 1) * (p^2 + 1) * ((p^4 - p^2 + 1) / r)`:
    f_p6: Fp12 = (f[0], fp6_neg(f[1]))
    f1 = fp12_mul(f_p6, fp12_inv(f))
    f2 = fp12_mul(fp12_pow(f1, FIELD_PRIME_P * FIELD_PRIME_P), f1)
    return fp12_pow(f2, _FINAL_EXP_HARD)


# draft-irtf-cfrg-bls-signature-05, Section 2.5 (`KeyValidate`):
def key_validate_g2(pk_bytes: bytes) -> tuple[Fp2, Fp2]:
    """Validate a 96-byte compressed G2 public key (non-identity, on curve, in subgroup)."""
    return decompress_g2(pk_bytes)


# draft-irtf-cfrg-bls-signature-05, Sections 2.7 (`CoreVerify`) and 4.2.1 (`BLS_SIG_BLS12381G1...`):
def core_verify_min_sig(
    pk_bytes: bytes,
    message: bytes,
    signature_bytes: bytes,
    dst: bytes = BLS_SIG_G1_DST,
) -> bool:
    """Verify a minimal-signature-size BLS12-381 G1 signature over `message` under `pk_bytes`."""
    r_sig = decompress_g1(signature_bytes)
    xp_pk = key_validate_g2(pk_bytes)
    q_msg = hash_to_curve_g1(message, dst)
    c1 = optimal_ate_pairing(q_msg, xp_pk)
    c2 = optimal_ate_pairing(r_sig, G2_GENERATOR)
    return c1 == c2


# 2^64 - 1 has 20 digits. The bound also keeps `int()` below its own digit limit.
_STRICT_UINT_RE = re.compile(r"^[0-9]{1,20}$")
_STRICT_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


# rfcs/specs/wave2-tier1-consensus.md, Section 6.1, Step 4 (`R_launch` 64-bit round index):
def _parse_round_number(raw_round: str | int) -> int:
    """Parse and validate a drand round number (`1 <= N <= 2^64 - 1`)."""
    if isinstance(raw_round, bool):
        raise DrandVerificationError("round must be an integer between 1 and 2^64 - 1")
    if isinstance(raw_round, int):
        round_num = raw_round
    elif isinstance(raw_round, str):
        if not _STRICT_UINT_RE.fullmatch(raw_round):
            raise DrandVerificationError(f"invalid round number {raw_round!r}: expected 1 to 20 base-10 digits")
        round_num = int(raw_round, 10)
    else:
        raise DrandVerificationError("round must be an integer or base-10 digit string")

    if not (1 <= round_num <= 0xFFFFFFFFFFFFFFFF):
        raise DrandVerificationError(
            f"round number {round_num} out of range (must satisfy 1 <= round <= 18446744073709551615)"
        )
    return round_num


# rfcs/specs/wave2-tier1-consensus.md, Section 6.1, Step 4 (`48 B` compressed G1 signature):
def _parse_signature_hex(sig_hex: str) -> bytes:
    """Parse and validate a strict 96-hex-character (48-byte) compressed G1 signature."""
    if not isinstance(sig_hex, str) or len(sig_hex) == 0:
        raise DrandVerificationError("signature hex string must not be empty")
    if not _STRICT_HEX_RE.fullmatch(sig_hex):
        raise DrandVerificationError("signature must contain only hexadecimal characters (0-9, a-f, A-F)")
    if len(sig_hex) % 2 != 0:
        raise DrandVerificationError("signature hex string has odd length")
    sig_bytes = bytes.fromhex(sig_hex)
    if len(sig_bytes) != 48:
        raise DrandVerificationError(f"signature must be 48 bytes (96 hex characters), got {len(sig_bytes)} bytes")
    return sig_bytes


# rfcs/specs/wave2-tier1-consensus.md, Section 6.1, Step 4 (drand `quicknet` verification):
def verify_quicknet_round(round_value: str | int, signature_hex: str) -> dict[str, object]:
    """Verify a drand `quicknet` round signature over `SHA-256(round.to_bytes(8, 'big'))`."""
    pk_bytes = bytes.fromhex(QUICKNET_PUBLIC_KEY_HEX)
    group_hash_bytes = bytes.fromhex(QUICKNET_GROUP_HASH_HEX)
    computed_chain_hash = compute_drand_chain_hash(
        period_secs=QUICKNET_PERIOD_SECS,
        genesis_time=QUICKNET_GENESIS_TIME,
        public_key_bytes=pk_bytes,
        group_hash_bytes=group_hash_bytes,
        beacon_id=QUICKNET_BEACON_ID,
    )
    if computed_chain_hash != QUICKNET_CHAIN_HASH_HEX:
        raise DrandVerificationError("pinned quicknet parameters do not match expected chain hash")

    round_num = _parse_round_number(round_value)
    sig_bytes = _parse_signature_hex(signature_hex)
    round_digest = hashlib.sha256(round_num.to_bytes(8, "big")).digest()

    if not core_verify_min_sig(pk_bytes, round_digest, sig_bytes, BLS_SIG_G1_DST):
        raise DrandVerificationError(
            f"BLS signature verification failed for quicknet round {round_num}"
        )

    randomness_hex = hashlib.sha256(sig_bytes).hexdigest()
    return {
        "round": round_num,
        "signature_verified": True,
        "randomness": randomness_hex,
    }


class _CleanArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises DrandVerificationError instead of exiting directly."""

    def error(self, message: str) -> NoReturn:
        raise DrandVerificationError(message)


# rfcs/specs/wave2-tier1-consensus.md, Section 6.1, Step 4 (CLI entry point):
def main(argv: list[str] | None = None) -> int:
    """CLI entry point: `drand.py --round N --signature HEX`."""
    parser = _CleanArgumentParser(
        prog="drand.py",
        description="Verify a drand quicknet BLS12-381 G1 round signature offline (stdlib only).",
    )
    parser.add_argument(
        "--round",
        required=True,
        dest="round_str",
        metavar="N",
        help="drand quicknet round number (1 <= N <= 2^64 - 1)",
    )
    parser.add_argument(
        "--signature",
        required=True,
        dest="signature_hex",
        metavar="HEX",
        help="48-byte compressed G1 signature as 96 hex characters",
    )

    try:
        args = parser.parse_args(argv)
        result = verify_quicknet_round(args.round_str, args.signature_hex)
    except DrandVerificationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
