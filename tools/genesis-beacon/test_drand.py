#!/usr/bin/env python3
"""Unit tests for tools/genesis-beacon/drand.py (stdlib unittest, offline, deterministic)."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, str(Path(__file__).resolve().parent))

import drand  # noqa: E402


def _compress_g1_for_test(point: drand.G1Point) -> bytes:
    """ZCash Appendix C.1 compressed 48-byte G1 encoder used strictly to build test inputs."""
    if point is None:
        out = bytearray(48)
        out[0] = 0xC0
        return bytes(out)
    x, y = point
    raw = bytearray(x.to_bytes(48, "big"))
    s_bit = drand.sign_gf_p(y)
    raw[0] |= 0x80 | (s_bit << 5)
    return bytes(raw)


def _compress_g2_for_test(point: drand.G2Point) -> bytes:
    """ZCash Appendix C.1 compressed 96-byte G2 encoder used strictly to build test inputs."""
    if point is None:
        out = bytearray(96)
        out[0] = 0xC0
        return bytes(out)
    (x0, x1), y = point
    raw = bytearray(x1.to_bytes(48, "big") + x0.to_bytes(48, "big"))
    s_bit = drand.sign_gf_p2(y)
    raw[0] |= 0x80 | (s_bit << 5)
    return bytes(raw)


def _flatten_fp12(val: drand.Fp12) -> tuple[int, ...]:
    """Flatten GF(p^12) tower element to `(e_0, ..., e_11)` per pairing-friendly-curves-11 §2.5."""
    coeffs: list[int] = []
    for w_part in val:
        for v_part in w_part:
            coeffs.append(v_part[0])
            coeffs.append(v_part[1])
    return tuple(coeffs)


# ---------------------------------------------------------------------------
# Published test vectors: RFC 9380 Appendix J.9.1 (`BLS12381G1_XMD:SHA-256_SSWU_RO_`)
# Source: https://www.rfc-editor.org/rfc/rfc9380.txt (Appendix J.9.1)
# ---------------------------------------------------------------------------

RFC9380_J91_DST = b"QUUX-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_"

RFC9380_J91_VECTORS = (
    {
        "msg": b"",
        "u0": 0x0BA14BD907AD64A016293EE7C2D276B8EAE71F25A4B941EECE7B0D89F17F75CB3AE5438A614FB61D6835AD59F29C564F,
        "u1": 0x019B9BD7979F12657976DE2884C7CCE192B82C177C80E0EC604436A7F538D231552F0D96D9F7BABE5FA3B19B3FF25AC9,
        "Q0": (
            0x11A3CCE7E1D90975990066B2F2643B9540FA40D6137780DF4E753A8054D07580DB3B7F1F03396333D4A359D1FE3766FE,
            0x0EEAF6D794E479E270DA10FDAF768DB4C96B650A74518FC67B04B03927754BAC66F3AC720404F339ECDCC028AFA091B7,
        ),
        "Q1": (
            0x160003AAF1632B13396DBAD518EFFA00FFF532F604DE1A7FC2082FF4CB0AFA2D63B2C32DA1BEF2BF6C5CA62DC6B72F9C,
            0x0D8BB2D14E20CF9F6036152ED386D79189415B6D015A20133ACB4E019139B94E9C146AAAD5817F866C95D609A361735E,
        ),
        "P": (
            0x052926ADD2207B76CA4FA57A8734416C8DC95E24501772C814278700EED6D1E4E8CF62D9C09DB0FAC349612B759E79A1,
            0x08BA738453BFED09CB546DBB0783DBB3A5F1F566ED67BB6BE0E8C67E2E81A4CC68EE29813BB7994998F3EAE0C9C6A265,
        ),
    },
    {
        "msg": b"abc",
        "u0": 0x0D921C33F2BAD966478A03CA35D05719BDF92D347557EA166E5BBA579EEA9B83E9AFA5C088573C2281410369FBD32951,
        "u1": 0x003574A00B109ADA2F26A37A91F9D1E740DFFD8D69EC0C35E1E9F4652C7DBA61123E9DD2E76C655D956E2B3462611139,
        "Q0": (
            0x125435ADCE8E1CBD1C803E7123F45392DC6E326D292499C2C45C5865985FD74FE8F042ECDEEEC5ECAC80680D04317D80,
            0x0E8828948C989126595EE30E4F7C931CBD6F4570735624FD25AEF2FA41D3F79CFB4B4EE7B7E55A8CE013AF2A5BA20BF2,
        ),
        "Q1": (
            0x11DEF93719829ECDA3B46AA8C31FC3AC9C34B428982B898369608E4F042BABEE6C77AB9218AAD5C87BA785481EFF8AE4,
            0x0007C9CEF122CCF2EFD233D6EB9BFC680AA276652B0661F4F820A653CEC1DB7FF69899F8E52B8E92B025A12C822A6CE6,
        ),
        "P": (
            0x03567BC5EF9C690C2AB2ECDF6A96EF1C139CC0B2F284DCA0A9A7943388A49A3AEE664BA5379A7655D3C68900BE2F6903,
            0x0B9C15F3FE6E5CF4211F346271D7B01C8F3B28BE689C8429C85B67AF215533311F0B8DFAAA154FA6B88176C229F2885D,
        ),
    },
    {
        "msg": b"abcdef0123456789",
        "u0": 0x062D1865EB80EBFA73DCFC45DB1AD4266B9F3A93219976A3790AB8D52D3E5F1E62F3B01795E36834B17B70E7B76246D4,
        "u1": 0x0CDC3E2F271F29C4FF75020857CE6C5D36008C9B48385EA2F2BF6F96F428A3DEB798AA033CD482D1CDC8B30178B08E3A,
        "Q0": (
            0x08834484878C217682F6D09A4B51444802FDBA3D7F2DF9903A0DDADB92130EBBFA807FFFA0EABF257D7B48272410AFFF,
            0x0B318F7ECF77F45A0F038E62D7098221D2DBBCA2A394164E2E3FE953DC714AC2CDE412D8F2D7F0C03B259E6795A2508E,
        ),
        "Q1": (
            0x158418ED6B27E2549F05531A8281B5822B31C3BF3144277FBB977F8D6E2694FEDCEB7011B3C2B192F23E2A44B2BD106E,
            0x1879074F344471FAC5F839E2B4920789643C075792BEC5AF4282C73F7941CDA5AA77B00085EB10E206171B9787C4169F,
        ),
        "P": (
            0x11E0B079DEA29A68F0383EE94FED1B940995272407E3BB916BBF268C263DDD57A6A27200A784CBC248E84F357CE82D98,
            0x03A87AE2CAF14E8EE52E51FA2ED8EEFE80F02457004BA4D486D6AA1F517C0889501DC7413753F9599B099EBCBBD2D709,
        ),
    },
    {
        "msg": b"q128_" + b"q" * 128,
        "u0": 0x010476F6A060453C0B1AD0B628F3E57C23039EE16EEA5E71BB87C3B5419B1255DC0E5883322E563B84A29543823C0E86,
        "u1": 0x0B1A912064FB0554B180E07AF7E787F1F883A0470759C03C1B6509EB8CE980D1670305AE7B928226BB58FDC0A419F46E,
        "Q0": (
            0x0CBD7F84AD2C99643FEA7A7AC8F52D63D66CEFA06D9A56148E58B984B3DD25E1F41FF47154543343949C64F88D48A710,
            0x052C00E4ED52D000D94881A5638AE9274D3EFC8BC77BC0E5C650DE04A000B2C334A9E80B85282A00F3148DFDFACE0865,
        ),
        "Q1": (
            0x06493FB68F0D513AF08BE0372F849436A787E7B701AE31CB964D968021D6BA6BD7D26A38AAA5A68E8C21A6B17DC8B579,
            0x02E98F2CCF5802B05FFAAC7C20018BC0C0B2FD580216C4AA2275D2909DC0C92D0D0BDC979226ADEB57A29933536B6BB4,
        ),
        "P": (
            0x15F68EAA693B95CCB85215DC65FA81038D69629F70AEEE0D0F677CF22285E7BF58D7CB86EEFE8F2E9BC3F8CB84FAC488,
            0x1807A1D50C29F430B8CAFC4F8638DFEEADF51211E1602A5F184443076715F91BB90A48BA1E370EDCE6AE1062F5E6DD38,
        ),
    },
    {
        "msg": b"a512_" + b"a" * 512,
        "u0": 0x0A8FFA7447F6BE1C5A2EA4B959C9454B431E29CCC0802BC052413A9C5B4F9AAC67A93431BD480D15BE1E057C8A08E8C6,
        "u1": 0x05D487032F602C90FA7625DBAFE0F4A49EF4A6B0B33D7BB349FF4CF5410D297FD6241876E3E77B651CFC8191E40A68B7,
        "Q0": (
            0x0CF97E6DBD0947857F3E578231D07B309C622ADE08F2C08B32FF372BD90DB19467B2563CC997D4407968D4AC80E154F8,
            0x127F0CDDF2613058101A5701F4CB9D0861FD6C2A1B8E0AFE194FCCF586A3201A53874A2761A9AB6D7220C68661A35AB3,
        ),
        "Q1": (
            0x092F1ACFA62B05F95884C6791FBA989BBE58044EE6355D100973BF9553ADE52B47929264E6AE770FB264582D8DCE512A,
            0x028E6D0169A72CFEDB737BE45DB6C401D3ADFB12C58C619C82B93A5DFCCCEF12290DE530B0480575DDC8397CDA0BBEBF,
        ),
        "P": (
            0x082AABAE8B7DEDB0E78AEB619AD3BFD9277A2F77BA7FAD20EF6AABDC6C31D19BA5A6D12283553294C1825C4B3CA2DCFE,
            0x05B84AE5A942248EEA39E1D91030458C40153F3B654AB7872D779AD1E942856A20C438E8D99BC8ABFBF74729CE1F7AC8,
        ),
    },
)

# ---------------------------------------------------------------------------
# Published test vector: Optimal Ate Pairing e(BP, BP') on BLS12_381
# Source: draft-irtf-cfrg-pairing-friendly-curves-11, Appendix B ("BLS12_381")
#   https://www.ietf.org/archive/id/draft-irtf-cfrg-pairing-friendly-curves-11.txt
# ---------------------------------------------------------------------------

PAIRING_APPENDIX_B_E: tuple[int, ...] = (
    0x11619B45F61EDFE3B47A15FAC19442526FF489DCDA25E59121D9931438907DFD448299A87DDE3A649BDBA96E84D54558,
    0x153CE14A76A53E205BA8F275EF1137C56A566F638B52D34BA3BF3BF22F277D70F76316218C0DFD583A394B8448D2BE7F,
    0x095668FB4A02FE930ED44767834C915B283B1C6CA98C047BD4C272E9AC3F3BA6FF0B05A93E59C71FBA77BCE995F04692,
    0x16DEEDAA683124FE7260085184D88F7D036B86F53BB5B7F1FC5E248814782065413E7D958D17960109EA006B2AFDEB5F,
    0x09C92CF02F3CD3D2F9D34BC44EEE0DD50314ED44CA5D30CE6A9EC0539BE7A86B121EDC61839CCC908C4BDDE256CD6048,
    0x111061F398EFC2A97FF825B04D21089E24FD8B93A47E41E60EAE7E9B2A38D54FA4DEDCED0811C34CE528781AB9E929C7,
    0x01ECFCF31C86257AB00B4709C33F1C9C4E007659DD5FFC4A735192167CE197058CFB4C94225E7F1B6C26AD9BA68F63BC,
    0x08890726743A1F94A8193A166800B7787744A8AD8E2F9365DB76863E894B7A11D83F90D873567E9D645CCF725B32D26F,
    0x0E61C752414CA5DFD258E9606BAC08DAEC29B3E2C57062669556954FB227D3F1260EEDF25446A086B0844BCD43646C10,
    0x0FE63F185F56DD29150FC498BBEEA78969E7E783043620DB33F75A05A0A2CE5C442BEAFF9DA195FF15164C00AB66BDDE,
    0x10900338A92ED0B47AF211636F7CFDEC717B7EE43900EEE9B5FC24F0000C5874D4801372DB478987691C566A8C474978,
    0x1454814F3085F0E6602247671BC408BBCE2007201536818C901DBD4D2095DD86C1EC8B888E59611F60A301AF7776BE3D,
)

# ---------------------------------------------------------------------------
# Six real League of Entropy `quicknet` rounds
# Sources (cross-checked identically across two independent public relays):
#   - https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/<round>
#   - https://drand.cloudflare.com/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/<round>
# Round 1000 also appears in published drand client documentation (`drand-rs` / `dee`).
# ---------------------------------------------------------------------------

REAL_QUICKNET_ROUNDS: tuple[tuple[int, str, str], ...] = (
    (
        1,
        "b55e7cb2d5c613ee0b2e28d6750aabbb78c39dcc96bd9d38c2c2e12198df95571de8e8e402a0cc48871c7089a2b3af4b",
        "1466a6cd24e327188770752f6134001c64d6efcc590ccc26b721611ad96f165a",
    ),
    (
        2,
        "b6b6a585449b66eb12e875b64fcbab3799861a00e4dbf092d99e969a5eac57dd3f798acf61e705fe4f093db926626807",
        "5782d6987841c654515a0e72b2d1ebb4e741234042c37cb19608ae50d93fb60c",
    ),
    (
        1000,
        "b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125e342b73a8dd2bacbe47e4b6b63ed5e39",
        "fe290beca10872ef2fb164d2aa4442de4566183ec51c56ff3cd603d930e54fdd",
    ),
    (
        100000,
        "b389ee950d02e062419be63c5c71aecc7b2751edb81743927488bc74738af69e84d9d13b4b87e09e39ec97ec35f98968",
        "81e264f1ef3f8bb9ffacffa8c28ec64b59717e3c127998934b08a3883d95813b",
    ),
    (
        1000000,
        "83ad29e4c409f9470fc2ef02f90214df49e02b441a1a241a82d622d9f608ef98fd8b11a029f1bee9d9e83b45088abe72",
        "b22aad4794f7451896f7a371aa46106fd84d919f3f569acd5b2fddf1d1440af3",
    ),
    (
        10000000,
        "a187c9f5800521e986b5658924696682071ce7ae965486e8fd08bc2c4758bdbb9ed9ecb7beee392a38214e321ecd434f",
        "5e6508f1a1f689accfc8b027dec7eb999b20b4f66582b2621231cabf9601bf57",
    ),
)


class TestDrandChainHashAndKey(unittest.TestCase):
    """Step 2: Pinned 96-byte group key and chain hash recomputation tests."""

    def test_quicknet_chain_hash_matches_wave2_spec(self) -> None:
        # Expected chain_hash from rfcs/specs/wave2-tier1-consensus.md Section 6.1, Step 4:
        expected_spec_chain_hash = (
            "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
        )
        pk_bytes = bytes.fromhex(drand.QUICKNET_PUBLIC_KEY_HEX)
        self.assertEqual(len(pk_bytes), 96)
        group_hash_bytes = bytes.fromhex(drand.QUICKNET_GROUP_HASH_HEX)
        self.assertEqual(len(group_hash_bytes), 32)

        recomputed = drand.compute_drand_chain_hash(
            period_secs=drand.QUICKNET_PERIOD_SECS,
            genesis_time=drand.QUICKNET_GENESIS_TIME,
            public_key_bytes=pk_bytes,
            group_hash_bytes=group_hash_bytes,
            beacon_id=drand.QUICKNET_BEACON_ID,
        )
        self.assertEqual(recomputed, expected_spec_chain_hash)
        self.assertEqual(drand.QUICKNET_CHAIN_HASH_HEX, expected_spec_chain_hash)

    def test_chain_hash_against_other_published_drand_networks(self) -> None:
        # 1. `quicknet-t` testnet parameters from drand's official announcement:
        #    https://docs.drand.love/blog/2023/10/16/quicknet-is-live/
        pk_quicknet_t = bytes.fromhex(
            "b15b65b46fb29104f6a4b5d1e11a8da6344463973d423661bb0804846a0ecd1e"
            "f93c25057f1c0baab2ac53e56c662b66072f6d84ee791a3382bfb055afab1e6a"
            "375538d8ffc451104ac971d2dc9b168e2d3246b0be2015969cbaac298f6502da"
        )
        gh_quicknet_t = bytes.fromhex(
            "40d49d910472d4adb1d67f65db8332f11b4284eecf05c05c5eacd5eef7d40e2d"
        )
        self.assertEqual(
            drand.compute_drand_chain_hash(3, 1689232296, pk_quicknet_t, gh_quicknet_t, "quicknet-t"),
            "cc9c398442737cbd141526600919edd69f1d6f9b4adb67e4d912fbc64341a9a5",
        )

        # 2. League of Entropy `default` mainnet chain (`/8990e7a9.../info`), exercising
        #    the backward-compatible `IsDefaultBeaconID` branch (`"default"` and `""` omit beaconID).
        pk_default = bytes.fromhex(
            "868f005eb8e6e4ca0a47c8a77ceaa5309a47978a7c71bc5cce96366b5d7a5699"
            "37c529eeda66c7293784a9402801af31"
        )
        gh_default = bytes.fromhex(
            "176f93498eac9ca337150b46d21dd58673ea4e3581185f869672e59fa4cb390a"
        )
        expected_default_hash = "8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce"
        self.assertEqual(
            drand.compute_drand_chain_hash(30, 1595431050, pk_default, gh_default, "default"),
            expected_default_hash,
        )
        self.assertEqual(
            drand.compute_drand_chain_hash(30, 1595431050, pk_default, gh_default, ""),
            expected_default_hash,
        )

    def test_chain_hash_binds_every_parameter_and_pinned_key_validates(self) -> None:
        pk = bytes.fromhex(drand.QUICKNET_PUBLIC_KEY_HEX)
        gh = bytes.fromhex(drand.QUICKNET_GROUP_HASH_HEX)
        point = drand.key_validate_g2(pk)
        self.assertTrue(drand.g2_on_curve(point))
        self.assertTrue(drand.g2_subgroup_check(point))

        flipped_pk = bytes([pk[0] ^ 0x01]) + pk[1:]
        flipped_gh = bytes([gh[0] ^ 0x01]) + gh[1:]
        self.assertNotEqual(
            drand.compute_drand_chain_hash(3, 1692803367, flipped_pk, gh, "quicknet"),
            drand.QUICKNET_CHAIN_HASH_HEX,
        )
        self.assertNotEqual(
            drand.compute_drand_chain_hash(6, 1692803367, pk, gh, "quicknet"),
            drand.QUICKNET_CHAIN_HASH_HEX,
        )
        self.assertNotEqual(
            drand.compute_drand_chain_hash(3, 1692803368, pk, gh, "quicknet"),
            drand.QUICKNET_CHAIN_HASH_HEX,
        )
        self.assertNotEqual(
            drand.compute_drand_chain_hash(3, 1692803367, pk, flipped_gh, "quicknet"),
            drand.QUICKNET_CHAIN_HASH_HEX,
        )
        self.assertNotEqual(
            drand.compute_drand_chain_hash(3, 1692803367, pk, gh, "other-beacon"),
            drand.QUICKNET_CHAIN_HASH_HEX,
        )


class TestRfc9380HashToG1(unittest.TestCase):
    """RFC 9380 Appendix J.9.1 test vectors for `BLS12381G1_XMD:SHA-256_SSWU_RO_`."""

    def test_rfc9380_appendix_j9_1_vectors(self) -> None:
        for idx, vec in enumerate(RFC9380_J91_VECTORS):
            with self.subTest(vector_index=idx, msg_len=len(vec["msg"])):
                u = drand.hash_to_field_fp(vec["msg"], RFC9380_J91_DST, 2)
                self.assertEqual(u[0], vec["u0"])
                self.assertEqual(u[1], vec["u1"])

                q0 = drand.map_to_curve_g1(u[0])
                q1 = drand.map_to_curve_g1(u[1])
                self.assertEqual(q0, vec["Q0"])
                self.assertEqual(q1, vec["Q1"])
                self.assertTrue(drand.g1_on_curve(q0))
                self.assertTrue(drand.g1_on_curve(q1))

                p_out = drand.hash_to_curve_g1(vec["msg"], RFC9380_J91_DST)
                self.assertEqual(p_out, vec["P"])
                self.assertTrue(drand.g1_on_curve(p_out))
                self.assertTrue(drand.g1_subgroup_check(p_out))

    def test_expand_message_xmd_limits(self) -> None:
        # RFC 9380 Section 3.1 & Section 5.3.1 Step 2 bounds:
        # non-empty DST <= 255 bytes, ell <= 255 (len_in_bytes <= 8160 for SHA-256).
        with self.assertRaises(drand.DrandVerificationError):
            drand.expand_message_xmd(b"abc", b"", 32)
        with self.assertRaises(drand.DrandVerificationError):
            drand.expand_message_xmd(b"abc", b"D" * 256, 32)
        self.assertEqual(len(drand.expand_message_xmd(b"abc", b"D" * 255, 255 * 32)), 255 * 32)
        with self.assertRaises(drand.DrandVerificationError):
            drand.expand_message_xmd(b"abc", b"DST", 255 * 32 + 1)


class TestOptimalAtePairingAndBilinearity(unittest.TestCase):
    """IETF pairing-friendly-curves-11 Appendix B vector and bilinearity checks."""

    def test_ietf_appendix_b_bls12_381_base_point_vector(self) -> None:
        gt = drand.optimal_ate_pairing(drand.G1_GENERATOR, drand.G2_GENERATOR)
        self.assertEqual(_flatten_fp12(gt), PAIRING_APPENDIX_B_E)
        # Non-degeneracy and subgroup order r in G_T (Section 2.2):
        self.assertNotEqual(gt, drand.FP12_ONE)
        self.assertEqual(drand.fp12_pow(gt, drand.SUBGROUP_ORDER_R), drand.FP12_ONE)

    def test_pairing_bilinearity_on_small_multiples(self) -> None:
        p1 = drand.G1_GENERATOR
        q2 = drand.G2_GENERATOR
        base_gt = drand.optimal_ate_pairing(p1, q2)

        for a, b in ((1, 1), (2, 3), (3, 5), (7, 11), (-2, 3), (0, 5), (4, 0)):
            with self.subTest(a=a, b=b):
                pa = drand.g1_mul(p1, a)
                qb = drand.g2_mul(q2, b)
                lhs = drand.optimal_ate_pairing(pa, qb)

                prod = a * b
                if prod >= 0:
                    expected = drand.fp12_pow(base_gt, prod)
                else:
                    expected = drand.fp12_inv(drand.fp12_pow(base_gt, -prod))

                self.assertEqual(lhs, expected)
                self.assertEqual(drand.optimal_ate_pairing(drand.g1_mul(p1, prod), q2), expected)
                self.assertEqual(drand.optimal_ate_pairing(p1, drand.g2_mul(q2, prod)), expected)

        # Bilinear additivity in each argument:
        # e([2]P + [3]P, Q) == e([2]P, Q) * e([3]P, Q)
        p2 = drand.g1_mul(p1, 2)
        p3 = drand.g1_mul(p1, 3)
        self.assertEqual(
            drand.optimal_ate_pairing(drand.g1_add(p2, p3), q2),
            drand.fp12_mul(drand.optimal_ate_pairing(p2, q2), drand.optimal_ate_pairing(p3, q2)),
        )
        # e(P, [2]Q + [4]Q) == e(P, [2]Q) * e(P, [4]Q)
        q_two = drand.g2_mul(q2, 2)
        q_four = drand.g2_mul(q2, 4)
        self.assertEqual(
            drand.optimal_ate_pairing(p1, drand.g2_add(q_two, q_four)),
            drand.fp12_mul(
                drand.optimal_ate_pairing(p1, q_two),
                drand.optimal_ate_pairing(p1, q_four),
            ),
        )


class TestQuicknetVerificationAndRejections(unittest.TestCase):
    """Real quicknet round verification, negative signature checks, and Step 4 bad encodings."""

    def _run_cli(self, args: list[str]) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            code = drand.main(args)
        return code, out_buf.getvalue(), err_buf.getvalue()

    def test_six_real_quicknet_rounds_verify(self) -> None:
        self.assertGreaterEqual(len(REAL_QUICKNET_ROUNDS), 5)
        for round_num, sig_hex, expected_randomness in REAL_QUICKNET_ROUNDS:
            with self.subTest(round=round_num):
                # Independent check from wave2 §6.1 step 4: randomness == SHA-256(signature_48B).
                self.assertEqual(
                    hashlib.sha256(bytes.fromhex(sig_hex)).hexdigest(),
                    expected_randomness,
                )
                code, stdout, stderr = self._run_cli(
                    ["--round", str(round_num), "--signature", sig_hex]
                )
                self.assertEqual(code, 0, msg=stderr)
                self.assertEqual(stderr, "")
                parsed = json.loads(stdout)
                self.assertEqual(
                    parsed,
                    {
                        "round": round_num,
                        "signature_verified": True,
                        "randomness": expected_randomness,
                    },
                )

        # Also exercise the script directly as a subprocess once.
        script_path = Path(__file__).resolve().parent / "drand.py"
        round_num, sig_hex, expected_randomness = REAL_QUICKNET_ROUNDS[2]
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [sys.executable, str(script_path), "--round", str(round_num), "--signature", sig_hex],
            text=True,
            capture_output=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["randomness"], expected_randomness)

        # A launch script sees only the exit code, so check it on a failure too.
        proc = subprocess.run(
            [sys.executable, str(script_path), "--round", str(round_num + 1), "--signature", sig_hex],
            text=True,
            capture_output=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")

    def test_flipped_bits_in_signature_fail(self) -> None:
        round_num, sig_hex, _ = REAL_QUICKNET_ROUNDS[2]  # round 1000
        sig_bytes = bytes.fromhex(sig_hex)
        # Flip low coordinate bit of byte 0, middle bits of bytes 1, 24, and last bit of byte 47.
        for byte_idx, mask in ((0, 0x01), (1, 0x80), (24, 0x10), (47, 0x01)):
            with self.subTest(byte_idx=byte_idx, mask=mask):
                mutated = bytearray(sig_bytes)
                mutated[byte_idx] ^= mask
                code, stdout, stderr = self._run_cli(
                    ["--round", str(round_num), "--signature", mutated.hex()]
                )
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, "")
                self.assertIn("Error:", stderr)
                self.assertNotIn("Traceback", stderr)

    def test_neighbouring_round_numbers_fail(self) -> None:
        for round_num, sig_hex, _ in (
            REAL_QUICKNET_ROUNDS[0],  # round 1 -> test 0 and 2
            REAL_QUICKNET_ROUNDS[1],  # round 2 -> test 1 and 3
            REAL_QUICKNET_ROUNDS[2],  # round 1000 -> test 999 and 1001
        ):
            for neighbour in (round_num - 1, round_num + 1):
                with self.subTest(signed_round=round_num, checked_round=neighbour):
                    code, stdout, stderr = self._run_cli(
                        ["--round", str(neighbour), "--signature", sig_hex]
                    )
                    self.assertNotEqual(code, 0)
                    self.assertEqual(stdout, "")
                    self.assertIn("Error:", stderr)
                    self.assertNotIn("Traceback", stderr)

    def test_negated_signature_fails(self) -> None:
        for round_num, sig_hex, _ in (REAL_QUICKNET_ROUNDS[0], REAL_QUICKNET_ROUNDS[2]):
            with self.subTest(round=round_num):
                sig_bytes = bytes.fromhex(sig_hex)
                r_pt = drand.decompress_g1(sig_bytes)
                neg_pt = drand.g1_neg(r_pt)
                self.assertIsNotNone(neg_pt)
                self.assertNotEqual(neg_pt, r_pt)
                self.assertTrue(drand.g1_on_curve(neg_pt))
                self.assertTrue(drand.g1_subgroup_check(neg_pt))

                neg_hex = _compress_g1_for_test(neg_pt).hex()
                # Confirm negated point decodes cleanly as a valid G1 subgroup element,
                # then fails the BLS pairing equation e(-R, G2) != e(H(m), PK).
                self.assertEqual(drand.decompress_g1(bytes.fromhex(neg_hex)), neg_pt)
                code, stdout, stderr = self._run_cli(
                    ["--round", str(round_num), "--signature", neg_hex]
                )
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, "")
                self.assertIn("BLS signature verification failed", stderr)

    def test_points_on_curve_outside_prime_order_subgroup_fail(self) -> None:
        # 1. Hand arithmetic on E(GF(p)): y^2 = x^3 + 4 at x = 0 gives y^2 = 4 => y = 2.
        #    Tangent slope at (0, 2) is (3 * 0^2) / (2 * 2) = 0, so [2](0, 2) = (0, p - 2)
        #    and [3](0, 2) = O_E. Because gcd(3, r) = 1, (0, 2) has exact order 3 and lies
        #    on E(GF(p)) strictly outside the prime-order subgroup G1.
        order_3_pt = (0, 2)
        self.assertTrue(drand.g1_on_curve(order_3_pt))
        self.assertIsNone(drand.g1_mul(order_3_pt, 3))
        self.assertFalse(drand.g1_subgroup_check(order_3_pt))

        order_3_hex = _compress_g1_for_test(order_3_pt).hex()
        self.assertEqual(order_3_hex, "80" + "00" * 47)
        code, _, stderr = self._run_cli(["--round", "1", "--signature", order_3_hex])
        self.assertNotEqual(code, 0)
        self.assertIn("outside the prime-order subgroup", stderr)

        # 2. Mixed-torsion point R + (0, 2) of order 3*r: adding the order-3 point to
        #    round 1's valid signature stays on E(GF(p)) but leaves G1.
        r_valid = drand.decompress_g1(bytes.fromhex(REAL_QUICKNET_ROUNDS[0][1]))
        mixed_pt = drand.g1_add(r_valid, order_3_pt)
        self.assertTrue(drand.g1_on_curve(mixed_pt))
        self.assertFalse(drand.g1_subgroup_check(mixed_pt))
        mixed_hex = _compress_g1_for_test(mixed_pt).hex()
        code, _, stderr = self._run_cli(["--round", "1", "--signature", mixed_hex])
        self.assertNotEqual(code, 0)
        self.assertIn("outside the prime-order subgroup", stderr)

        # 3. G2 point on E'(GF(p^2)): y'^2 = x'^3 + 4(u + 1) at x' = 2 + 0*u gives
        #    y'^2 = 12 + 4u (Fp-norm 12^2 + 4^2 = 160, which is a square mod p).
        x_g2_small: drand.Fp2 = (2, 0)
        y_g2_small = drand.sqrt_fp2(drand.fp2_add((8, 0), drand.CURVE_B_G2))
        self.assertIsNotNone(y_g2_small)
        assert y_g2_small is not None
        q_outside = (x_g2_small, y_g2_small)
        self.assertTrue(drand.g2_on_curve(q_outside))
        self.assertFalse(drand.g2_subgroup_check(q_outside))
        with self.assertRaisesRegex(drand.DrandVerificationError, "outside the prime-order subgroup"):
            drand.key_validate_g2(_compress_g2_for_test(q_outside))

    def test_step4_bad_encodings_wrong_length_and_hex(self) -> None:
        valid_sig = REAL_QUICKNET_ROUNDS[0][1]
        bad_sig_inputs = [
            "",
            valid_sig[:-2],  # 47 bytes
            valid_sig + "00",  # 49 bytes
            "00" * 96,  # 96-byte uncompressed length
            valid_sig[:-1],  # odd hex length (95 chars)
            "0x" + valid_sig,  # 0x prefix
            valid_sig[:4] + " " + valid_sig[5:],  # embedded whitespace
            "zz" + valid_sig[2:],  # non-hex letters
        ]
        for bad_sig in bad_sig_inputs:
            with self.subTest(bad_sig=bad_sig[:20]):
                code, stdout, stderr = self._run_cli(["--round", "1", "--signature", bad_sig])
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, "")
                self.assertIn("Error:", stderr)
                self.assertNotIn("Traceback", stderr)

        for bad_g2_len in (0, 48, 95, 97, 192):
            with self.assertRaises(drand.DrandVerificationError):
                drand.decompress_g2(b"\x80" + b"\x00" * max(0, bad_g2_len - 1) if bad_g2_len else b"")

    def test_step4_bad_encodings_wrong_flag_bits(self) -> None:
        valid_sig_bytes = bytes.fromhex(REAL_QUICKNET_ROUNDS[0][1])
        coord_low = valid_sig_bytes[0] & 0x1F

        # C_bit == 0 (`0x00`, `0x20`, `0x40`, `0x60`) and invalid compressed `0xE0` (`I=1, S=1`):
        for bad_flags in (0x00, 0x20, 0x40, 0x60, 0xE0):
            with self.subTest(group="G1", bad_flags=hex(bad_flags)):
                crafted = bytes([bad_flags | coord_low]) + valid_sig_bytes[1:]
                code, _, stderr = self._run_cli(["--round", "1", "--signature", crafted.hex()])
                self.assertNotEqual(code, 0)
                self.assertIn("Error:", stderr)

        # Round 1,000,000 has S_bit == 0, so clearing C_bit leaves the same point. Accepting it
        # would give one signature a second encoding, and so a second randomness.
        r1m_round, r1m_sig_hex, _ = REAL_QUICKNET_ROUNDS[4]
        r1m_bytes = bytes.fromhex(r1m_sig_hex)
        self.assertEqual(r1m_bytes[0] & 0xE0, 0x80)
        no_c_bit = bytes([r1m_bytes[0] & 0x1F]) + r1m_bytes[1:]
        code, stdout, stderr = self._run_cli(
            ["--round", str(r1m_round), "--signature", no_c_bit.hex()]
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertIn("compression flag", stderr)

        # `0xE0` with all-zero body and `0xC0` (infinity flag) with non-zero coordinate bits:
        for bad_inf_g1 in (
            bytes([0xE0]) + b"\x00" * 47,
            bytes([0xC0]) + b"\x00" * 46 + b"\x01",
            bytes([0xC1]) + b"\x00" * 47,
        ):
            with self.subTest(group="G1-inf-flags", first_byte=hex(bad_inf_g1[0])):
                code, _, stderr = self._run_cli(["--round", "1", "--signature", bad_inf_g1.hex()])
                self.assertNotEqual(code, 0)
                self.assertIn("Error:", stderr)

        # Same flag rejections on G2:
        valid_pk = bytes.fromhex(drand.QUICKNET_PUBLIC_KEY_HEX)
        pk_low = valid_pk[0] & 0x1F
        for bad_flags in (0x00, 0x20, 0x40, 0x60, 0xE0):
            with self.subTest(group="G2", bad_flags=hex(bad_flags)):
                with self.assertRaises(drand.DrandVerificationError):
                    drand.decompress_g2(bytes([bad_flags | pk_low]) + valid_pk[1:])
        for bad_inf_g2 in (
            bytes([0xE0]) + b"\x00" * 95,
            bytes([0xC0]) + b"\x00" * 94 + b"\x01",
            bytes([0xC1]) + b"\x00" * 95,
        ):
            with self.assertRaises(drand.DrandVerificationError):
                drand.decompress_g2(bad_inf_g2)

    def test_step4_bad_encodings_coordinate_not_below_prime(self) -> None:
        p = drand.FIELD_PRIME_P
        max_381 = (1 << 381) - 1

        # Round 1,000,000 has x_sig < 2^381 - p, so x_sig + p fits inside 381 bits and
        # would alias the valid signature modulo p if `x < p` were not checked before reduction!
        r1m_round, r1m_sig_hex, _ = REAL_QUICKNET_ROUNDS[4]
        r1m_bytes = bytes.fromhex(r1m_sig_hex)
        r1m_flags = r1m_bytes[0] & 0xE0
        r1m_x = int.from_bytes(bytes([r1m_bytes[0] & 0x1F]) + r1m_bytes[1:], "big")
        aliased_x = r1m_x + p
        self.assertLess(aliased_x, 1 << 381)
        aliased_raw = bytearray(aliased_x.to_bytes(48, "big"))
        aliased_raw[0] |= r1m_flags

        for label, bad_x, flags, round_num in (
            ("x == p", p, 0x80, 1),
            ("x == p + 1", p + 1, 0x80, 1),
            ("x == 2^381 - 1", max_381, 0x80, 1),
            ("x == x_valid + p", aliased_x, r1m_flags, r1m_round),
        ):
            with self.subTest(case=label):
                buf = bytearray(bad_x.to_bytes(48, "big"))
                buf[0] |= flags
                code, _, stderr = self._run_cli(
                    ["--round", str(round_num), "--signature", bytes(buf).hex()]
                )
                self.assertNotEqual(code, 0)
                self.assertIn("not below field prime p", stderr)

        # G2: reject x1 >= p and x0 >= p independently.
        p_bytes = p.to_bytes(48, "big")
        zero_48 = b"\x00" * 48
        g2_bad_x1 = bytearray(p_bytes + zero_48)
        g2_bad_x1[0] |= 0x80
        g2_bad_x0 = bytearray(zero_48 + p_bytes)
        g2_bad_x0[0] |= 0x80
        with self.assertRaisesRegex(drand.DrandVerificationError, "not below field prime p"):
            drand.decompress_g2(bytes(g2_bad_x1))
        with self.assertRaisesRegex(drand.DrandVerificationError, "not below field prime p"):
            drand.decompress_g2(bytes(g2_bad_x0))

    def test_step4_bad_encodings_point_off_curve(self) -> None:
        # Hand arithmetic on E(GF(p)): for x in {1, 2, 3}, x^3 + 4 in {5, 12, 31},
        # all quadratic non-residues mod p.
        for x_off in (1, 2, 3):
            self.assertFalse(drand.is_square_fp(x_off**3 + 4))
            for s_flag in (0x80, 0xA0):
                with self.subTest(x=x_off, flags=hex(s_flag)):
                    buf = bytearray(x_off.to_bytes(48, "big"))
                    buf[0] |= s_flag
                    code, _, stderr = self._run_cli(
                        ["--round", "1", "--signature", bytes(buf).hex()]
                    )
                    self.assertNotEqual(code, 0)
                    self.assertIn("not on curve", stderr)

        # Hand arithmetic on E'(GF(p^2)): x' = 0 gives y'^2 = 4 + 4u (Fp-norm 32, non-square mod p);
        # x' = 1 gives y'^2 = 5 + 4u (Fp-norm 41, non-square mod p).
        for x0_off in (0, 1):
            buf_g2 = bytearray((0).to_bytes(48, "big") + x0_off.to_bytes(48, "big"))
            buf_g2[0] |= 0x80
            with self.assertRaisesRegex(drand.DrandVerificationError, "not on curve"):
                drand.decompress_g2(bytes(buf_g2))

    def test_step4_bad_encodings_point_at_infinity(self) -> None:
        # Canonical ZCash compressed G1 infinity: 0xc0 followed by 47 zero bytes.
        g1_inf_hex = _compress_g1_for_test(None).hex()
        self.assertEqual(g1_inf_hex, "c0" + "00" * 47)
        code, stdout, stderr = self._run_cli(["--round", "1", "--signature", g1_inf_hex])
        self.assertNotEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertIn("infinity", stderr)

        # Canonical ZCash compressed G2 infinity: 0xc0 followed by 95 zero bytes.
        g2_inf = _compress_g2_for_test(None)
        self.assertEqual(g2_inf.hex(), "c0" + "00" * 95)
        with self.assertRaisesRegex(drand.DrandVerificationError, "infinity"):
            drand.key_validate_g2(g2_inf)

    def test_bad_cli_arguments_and_offline_verify_only_boundary(self) -> None:
        valid_sig = REAL_QUICKNET_ROUNDS[0][1]
        for bad_args in (
            [],
            ["--round", "1"],
            ["--signature", valid_sig],
            ["--round", "0", "--signature", valid_sig],
            ["--round", "-1", "--signature", valid_sig],
            ["--round", str(1 << 64), "--signature", valid_sig],
            ["--round", "1.0", "--signature", valid_sig],
            ["--round", "1_000", "--signature", valid_sig],
            ["--round", "1", "--signature", valid_sig, "--unknown-flag"],
        ):
            with self.subTest(args=bad_args):
                code, stdout, stderr = self._run_cli(bad_args)
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, "")
                self.assertIn("Error:", stderr)
                self.assertNotIn("Traceback", stderr)

        # Spellings of 1000 with round 1000's own signature: only the round parser can refuse them.
        sig_1000 = REAL_QUICKNET_ROUNDS[2][1]
        for bad_round in ("1_000", "+1000", " 1000", "1000\n", "0" * 5000 + "1000", "9" * 5000):
            with self.subTest(bad_round=bad_round[:10]):
                code, stdout, stderr = self._run_cli(
                    ["--round", bad_round, "--signature", sig_1000]
                )
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, "")
                self.assertIn("invalid round number", stderr)

        # 2^64 - 1 has 20 digits and is a valid round; a 21st digit is refused.
        self.assertEqual(drand._parse_round_number("18446744073709551615"), 2**64 - 1)
        with self.assertRaisesRegex(drand.DrandVerificationError, "1 to 20 base-10 digits"):
            drand._parse_round_number("0" * 17 + "1000")

        # Confirm drand.py contains no network imports and no signing/keygen functions.
        src = (Path(__file__).resolve().parent / "drand.py").read_text(encoding="utf-8")
        for forbidden_mod in ("import socket", "import urllib", "import http", "import ssl"):
            self.assertNotIn(forbidden_mod, src)
        for forbidden_api in ("core_sign", "key_gen", "keygen", "sk_to_pk"):
            self.assertFalse(hasattr(drand, forbidden_api))


if __name__ == "__main__":
    unittest.main()
