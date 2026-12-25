#!/usr/bin/env python3
"""Deterministic offline unit tests for tools/genesis-beacon/launch.py."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import launch  # noqa: E402
import node_vectors  # noqa: E402

CRATES = Path(__file__).resolve().parents[2] / "crates"


# ---------------------------------------------------------------------------
# Real Bitcoin mainnet 80-byte headers and public `mediantime` values.
#
# Independent public sources (cross-checked identically across both):
#   1. https://mempool.space/api/block/<block_hash> & /header
#   2. https://blockstream.info/api/block/<block_hash> & /header
# Both report Bitcoin Core's `getblockheader` raw 80-byte hex, display `hash`,
# `timestamp`, and `mediantime` fields.
#
# Stretch A: heights 839,965..839,985 (21 blocks, 2024-04-19, right before the
# fourth Bitcoin halving). Includes real out-of-order mainnet timestamps at
# heights 839,971 (1713558153) and 839,972 (1713558054), so at heights
# 839,976..839,978 the unsorted middle timestamp differs from the true sorted
# 11-block median (`mediantime`).
# ---------------------------------------------------------------------------

MAINNET_839965_839985: tuple[dict[str, int | str], ...] = (
    {
        "height": 839965,
        "hash": "00000000000000000001ef4a3142be8fa119cbd3c08e2923d52caad75a2f6f8a",
        "header": "00000038d8c56b0e3a8ee77ccc4e5345590ccff1c64f971644b50100000000000000000052577264b235f5021e3af0311a0f0947ce0bfda5f69266800ac86e9a9c08db9180c622661942031763b4ac22",
        "timestamp": 1713555072,
        "mediantime": 1713550895,
    },
    {
        "height": 839966,
        "hash": "00000000000000000000fdcee33af2302a9c4dea32d398466637874d795ea9d3",
        "header": "0040bb238a6f2f5ad7aa2cd523298ec0d3cb19a18fbe42314aef010000000000000000009f81c9d82e0ac370e3b6cc49c1c2fd33b696da0a34e520bd3e5f03ff59ca1aa79cc6226619420317569f0c94",
        "timestamp": 1713555100,
        "mediantime": 1713550961,
    },
    {
        "height": 839967,
        "hash": "00000000000000000002f84d47c3fd44527b200b4033f163224684a17f80b9c8",
        "header": "0000003cd3a95e794d8737664698d332ea4d9c2a30f23ae3cefd00000000000000000000e892a72c10989adb0eb8c7b23541b777e403b2ceff8107e2da671c16d32a7d34abc6226619420317a4a95629",
        "timestamp": 1713555115,
        "mediantime": 1713552524,
    },
    {
        "height": 839968,
        "hash": "00000000000000000002788cad2a9901333e2fca9b261f513303adb292143a36",
        "header": "00a0dd22c8b9807fa184462263f133400b207b5244fdc3474df80200000000000000000000aab12e9a60e5615f90dd3fa1b58a16b147fd1f92b43d4621f3a0548b59d8a083c92266194203171c7f3786",
        "timestamp": 1713555843,
        "mediantime": 1713553660,
    },
    {
        "height": 839969,
        "hash": "00000000000000000002b81b8432b04bd1636d553c03645dbf4505b3da7a7c21",
        "header": "00c0e82b363a1492b2ad0333511f269bca2f3e3301992aad8c7802000000000000000000ffcb5421d9d912449fca2fae724163b4289a2e24848f6e4d1fbe4d23d245cbfebeca2266194203170f10f0e5",
        "timestamp": 1713556158,
        "mediantime": 1713554987,
    },
    {
        "height": 839970,
        "hash": "000000000000000000006da4171ae5bb4d0f9390a05452a1c6fbee92a60502f6",
        "header": "00401327217c7adab30545bf5d64033c556d63d14bb032841bb802000000000000000000d79b2c90c64f52b3fadf995aa3ea77b2a1d4a8e6458194070333a687abc72e0e8ccb2266194203175edcf08c",
        "timestamp": 1713556364,
        "mediantime": 1713555072,
    },
    {
        "height": 839971,
        "hash": "00000000000000000001c03a9dc572174814a669d5f2a84fb410e12161ee2c03",
        "header": "00e00020f60205a692eefbc6a15254a090930f4dbbe51a17a46d00000000000000000000d61671a670fb21ecc36777fd49fda783f7cfda9fabf6c53c59945f2b6bf2ef0c89d2226619420317a8a1c4cd",
        "timestamp": 1713558153,
        "mediantime": 1713555100,
    },
    {
        "height": 839972,
        "hash": "000000000000000000028eab7fe04dd7c17abc312e8d5989f1b3d191e7f0d707",
        "header": "00405d2b032cee6121e110b44fa8f2d569a614481772c59d3ac00100000000000000000051248c83bd0fe303386fb256c6a78086700adafbfcb649e64871b84e9712ac9e26d222661942031710c94809",
        "timestamp": 1713558054,
        "mediantime": 1713555115,
    },
    {
        "height": 839973,
        "hash": "00000000000000000002aaf3a17be98104cfe5383675001becfb2c4e7e11f0ee",
        "header": "00e0ff3f07d7f0e791d1b3f189598d2e31bc7ac1d74de07fab8e020000000000000000009170c444cc1f163abce9f0ab7d57f2c38f25e0d513707a10dab8a9074a403d5b4bd2226619420317b843063f",
        "timestamp": 1713558091,
        "mediantime": 1713555843,
    },
    {
        "height": 839974,
        "hash": "00000000000000000001cead5d1db25fa982a9013fffe4d98ef52cf5128a0b50",
        "header": "0000ff3feef0117e4e2cfbec1b00753638e5cf0481e97ba1f3aa02000000000000000000272506a690861cba824ca92e71ba99f1f4a50eab870baa65c59dfdf5bf63e7a2c0d52266194203178cb75956",
        "timestamp": 1713558976,
        "mediantime": 1713556158,
    },
    {
        "height": 839975,
        "hash": "000000000000000000023a3e2e390d124fb88bb2ed2cb80eb73926f75d69a59c",
        "header": "0060132c500b8a12f52cf58ed9e4ff3f01a982a95fb21d5dadce0100000000000000000043d1b34c4003ab78c8e9b719b390b120409bf60210180d18dd91c89319ec21d8b4d6226619420317578e90e9",
        "timestamp": 1713559220,
        "mediantime": 1713556364,
    },
    {
        "height": 839976,
        "hash": "0000000000000000000015069a3fe1191eb4bc041953b98542eabcce9bc86c54",
        "header": "00e041279ca5695df72639b70eb82cedb28bb84f120d392e3e3a02000000000000000000f56ecb7378a1cbb9705afafcdcb196534606e4c67f86dfd8cf052891a411c90944d8226619420317936b0fbf",
        "timestamp": 1713559620,
        "mediantime": 1713558054,
    },
    {
        "height": 839977,
        "hash": "00000000000000000001f672c3948f424823bfd67925f6f8e3e966f4de0d5811",
        "header": "0060092e546cc89bcebcea4285b9531904bcb41e19e13f9a061500000000000000000000c10fb707320ed0f0629542ffa1f8e21918db5f98c5495bd456f1a567447e649fa6d92266194203170f080fe5",
        "timestamp": 1713559974,
        "mediantime": 1713558091,
    },
    {
        "height": 839978,
        "hash": "00000000000000000001de82ae3d96a87184a15fd28d70b5ab48109b998131aa",
        "header": "0000602011580ddef466e9e3f8f62579d6bf2348428f94c372f601000000000000000000fb5a5abdb50de1a572e9e10cc6586f50dd91c64103bb26ff6b372dd949603497c6da2266194203178d42971a",
        "timestamp": 1713560262,
        "mediantime": 1713558153,
    },
    {
        "height": 839979,
        "hash": "0000000000000000000043a01e59f6ada4452521baa5fa8c5c660daaa462b743",
        "header": "00000020aa3181999b1048abb5708dd25fa18471a8963dae82de01000000000000000000ecc4787d383f9cc91e54d0728817a7693416c79bb174b1c8ce595afbe968008c7fdb22661942031788551b71",
        "timestamp": 1713560447,
        "mediantime": 1713558976,
    },
    {
        "height": 839980,
        "hash": "00000000000000000000a8dd35c7857e3d08fb1ab1c26f70e27dc1f12af8f131",
        "header": "0000c02043b762a4aa0d665c8cfaa5ba212545a4adf6591ea04300000000000000000000a102dede598c4f314ecfa3b3364be5dc063c9567d4c7a0d11cce5cc56cf8ea61b7de22661942031749a74249",
        "timestamp": 1713561271,
        "mediantime": 1713559220,
    },
    {
        "height": 839981,
        "hash": "0000000000000000000329ee8f1869e85e7fc78f220d38aec11adf79b6c20510",
        "header": "0000003231f1f82af1c17de2706fc2b11afb083d7e85c735dda80000000000000000000074982031ef1d75653daa22cc7f5ea4c1a3db16d58da80b072b742df7432276c2e2e0226619420317f6848f99",
        "timestamp": 1713561826,
        "mediantime": 1713559620,
    },
    {
        "height": 839982,
        "hash": "00000000000000000000f8ee5cb67a37a80d2eb261f4c37f5017079488f97d6f",
        "header": "042000201005c2b679df1ac1ae380d228fc77f5ee869188fee2903000000000000000000fe8c19b2d6091aa513e62990829a20d2d58e52800864cfbb2ad613cb8fba46c4ece222661942031755eda445",
        "timestamp": 1713562348,
        "mediantime": 1713559974,
    },
    {
        "height": 839983,
        "hash": "000000000000000000007960a03f3d128ac1fa9d9d55ecdfb651debb7f9a9956",
        "header": "000000206f7df988940717507fc3f461b22e0da8377ab65ceef80000000000000000000085df8d0bde1b19d275fb7abd24c6af9e0f9186e91802c56999ad11a2122f5f0b27e3226619420317076eea10",
        "timestamp": 1713562407,
        "mediantime": 1713560262,
    },
    {
        "height": 839984,
        "hash": "00000000000000000002ee4a731c109b45c30650e6f0c98d70d0e1e86f00acd2",
        "header": "0000002e56999a7fbbde51b6dfec559d9dfac18a123d3fa0607900000000000000000000a110e408e5e1bc7fd896f8aeb0d51869f2e47b3d59dfb6013a79c22f89b671b580e4226619420317d57fd1b9",
        "timestamp": 1713562752,
        "mediantime": 1713560447,
    },
    {
        "height": 839985,
        "hash": "00000000000000000001a2fff770d2beb4106e157144cf7faf606274272379b8",
        "header": "0080bf22d2ac006fe8e1d0708dc9f0e65006c3459b101c734aee020000000000000000004a8de6f25e31f5d22a72af9ef15b68741a7d8e9700752472a784c61c7a8d569530e522661942031778f0f640",
        "timestamp": 1713562928,
        "mediantime": 1713561271,
    },
)

# Stretch B: heights 840,000..840,021 (22 blocks, 2024-04-20, fourth Bitcoin halving).
MAINNET_840000_840021: tuple[dict[str, int | str], ...] = (
    {
        "height": 840000,
        "hash": "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5",
        "header": "00e05f2aab948491071265ad552351d0ad625745668da54b0172010000000000000000004f89a5d73bd4d4887f25981fe81892ccafda10c27f52d6f3dd28183a7c411b03b7072366194203177d9863ea",
        "timestamp": 1713571767,
        "mediantime": 1713570208,
    },
    {
        "height": 840001,
        "hash": "00000000000000000001b48a75d5a3077913f3f441eb7e08c13c43f768db2463",
        "header": "04002020a583da1c3ff29b687248ff737822f8ce4827033a282003000000000000000000bcc07f8618b7b063f833100724e2b40d6ee9dfa78087bfbe5d3441058a63de380e082366194203176d9026cc",
        "timestamp": 1713571854,
        "mediantime": 1713570326,
    },
    {
        "height": 840002,
        "hash": "00000000000000000002c0cc73626b56fb3ee1ce605b0ce125cc4fb58775a0a9",
        "header": "00207e2f6324db68f7433cc1087eeb41f4f3137907a3d5758ab4010000000000000000009ebac463e21126b1fb9789de7737f0b1978baec71cd54c46b20ea32480f8117184092366194203177cd0b8a5",
        "timestamp": 1713572228,
        "mediantime": 1713571084,
    },
    {
        "height": 840003,
        "hash": "00000000000000000001cfe8671cb9269dfeded2c4e900e365fffae09b34b119",
        "header": "0000002aa9a07587b54fcc25e10c5b60cee13efb566b6273ccc0020000000000000000009b1720b434d104f11e807d5e009c006ec8d74be2a0c3bb63765ac8ca99e9ae2d190b236619420317cb26b50c",
        "timestamp": 1713572633,
        "mediantime": 1713571122,
    },
    {
        "height": 840004,
        "hash": "000000000000000000028458274b1f458d57d817fdce349e31dd5cb51b277d36",
        "header": "00404e2819b1349be0faff65e300e9c4d2defe9d26b91c67e8cf010000000000000000008a97b043cdc09695a5984b4382e3a9cbbeeacf88ea188430155797cca3801927520d2366194203172a04eaf5",
        "timestamp": 1713573202,
        "mediantime": 1713571533,
    },
    {
        "height": 840005,
        "hash": "000000000000000000027b0ec0e3acadd018cd19e7dd976602f216a1bc12d079",
        "header": "00a00020367d271bb55cdd319e34cefd17d8578d451f4b27588402000000000000000000be471b97946eb1d8cb4f004782a8378e448757796f0a6e0215afd087767ff4ca961323661942031723406c85",
        "timestamp": 1713574806,
        "mediantime": 1713571767,
    },
    {
        "height": 840006,
        "hash": "0000000000000000000098dab8c28e5f20ab1663b8dd6c81bb54bbbcd0ead5ac",
        "header": "00e0ff2f79d012bca116f2026697dde719cd18d0adace3c00e7b02000000000000000000c7df6d4ef5265e273c2b2d7548096b7d7c620dd03fea913b9afcba2cf227c7ae6b15236619420317fd2d68d1",
        "timestamp": 1713575275,
        "mediantime": 1713571854,
    },
    {
        "height": 840007,
        "hash": "000000000000000000030d1455700ec234e4214e75e8e1112632b74febe80c78",
        "header": "00003527acd5ead0bcbb54bb816cddb86316ab205f8ec2b8da98000000000000000000008b21c9b7ed64e92c82bfd8a912510610bc92070aebea13a86b20236d643f7252b31523661942031706a171e8",
        "timestamp": 1713575347,
        "mediantime": 1713572228,
    },
    {
        "height": 840008,
        "hash": "00000000000000000001d57c33db2ebb841d806bcf853549d35d852693b9fc2d",
        "header": "00e00020780ce8eb4fb7322611e1e8754e21e434c20e7055140d03000000000000000000b590a83aba20eb6195786b585724ac926f4850ffce749c0a8b2ea423d38353aad4152366194203177fd9f037",
        "timestamp": 1713575380,
        "mediantime": 1713572633,
    },
    {
        "height": 840009,
        "hash": "00000000000000000000c6075e66b667adcdb8935e6d9a877f5cf140c806ae87",
        "header": "00a0d8222dfcb99326855dd3493585cf6b801d84bb2edb337cd501000000000000000000f17eb6c01c3a49dacdef6ebbaf17fe4b7614f470cf5a699b91414b8037ccfdeedb152366194203179d901258",
        "timestamp": 1713575387,
        "mediantime": 1713573202,
    },
    {
        "height": 840010,
        "hash": "00000000000000000000da20f7d8e9e6412d4f1d8b62d88264cddbdd48256ba0",
        "header": "0400202087ae06c840f15c7f879a6d5e93b8cdad67b6665e07c600000000000000000000f45bd8119575b09e32a3d8cb0e3bbd54619647800f59ee0e9fcf5e9b80370420ae17236619420317682f2a42",
        "timestamp": 1713575854,
        "mediantime": 1713574806,
    },
    {
        "height": 840011,
        "hash": "00000000000000000002d12efb02bcf70580b2eebf4b775578844640512e30f3",
        "header": "00408b2ca06b2548dddbcd6482d8628b1d4f2d41e6e9d8f720da000000000000000000000a6a7d9ed5d744ba56d7800de46386b6393e5a712f81c55299a522dd37ac6e47391b2366194203171114fb58",
        "timestamp": 1713576761,
        "mediantime": 1713575275,
    },
    {
        "height": 840012,
        "hash": "00000000000000000002872cc34ce7bd86d309b9a3e02ff37a9dcc02259aec9a",
        "header": "00e0ff3ff3302e514046847855774bbfeeb28005f7bc02fb2ed102000000000000000000e029715601e4ae8272a3b3f93c1b90c6cdc39678f0ca563e590f7231a20066db461c23661942031752f1751a",
        "timestamp": 1713577030,
        "mediantime": 1713575347,
    },
    {
        "height": 840013,
        "hash": "00000000000000000003021c9e91134ad4bc15c2f600c9bb23913b6d5a4b96be",
        "header": "000000309aec9a2502cc9d7af32fe0a3b909d386bde74cc32c8702000000000000000000557cc803897a513a477ee9408c6541ee03dd24a63175d728e74b65b1ad5b02a1cd1e236619420317da4f890b",
        "timestamp": 1713577677,
        "mediantime": 1713575380,
    },
    {
        "height": 840014,
        "hash": "00000000000000000001385a0dcb8659ebda8e43210610db94d1306b7248e3c4",
        "header": "0000002cbe964b5a6d3b9123bbc900f6c215bcd44a13919e1c0203000000000000000000683ec56c4648506f2ed325e5424400ad44553e75700c5780a06cb21dc3771583bb21236619420317615d37b7",
        "timestamp": 1713578427,
        "mediantime": 1713575387,
    },
    {
        "height": 840015,
        "hash": "000000000000000000020218a134055fb22dd8eabc25ce5b491282e1caa3dc19",
        "header": "00c08b27c4e348726b30d194db100621438edaeb5986cb0d5a3801000000000000000000367cf5791cd0b4a80274466a4ca07426ed44adc2680c59b1d5406f7987fcaaef0f252366194203171c666140",
        "timestamp": 1713579279,
        "mediantime": 1713575854,
    },
    {
        "height": 840016,
        "hash": "00000000000000000002a7f4948808c39f10008d33ae8300ef60fbb04f2ff778",
        "header": "0000002419dca3cae18212495bce25bcead82db25f0534a1180202000000000000000000c3ecb370cedd9d6df89485e064456189c17fd1e8d479c01126833a215ddebe71a8262366194203175cad984d",
        "timestamp": 1713579688,
        "mediantime": 1713576761,
    },
    {
        "height": 840017,
        "hash": "000000000000000000000e869028956d1e302f78cdd9071aaf3d363c3426ea91",
        "header": "0060b73178f72f4fb0fb60ef0083ae338d00109fc3088894f4a7020000000000000000003fb35d5a4d7bab25030a5bd9f53c15725820a0dd923e75993afe6929268656db57292366194203177a31d1a5",
        "timestamp": 1713580375,
        "mediantime": 1713577030,
    },
    {
        "height": 840018,
        "hash": "00000000000000000000ecce02d6c785d726bf8f7cfa93b10af3ba7ca69617fb",
        "header": "0060d02491ea26343c363daf1a07d9cd782f301e6d952890860e00000000000000000000397a6cc95fa5033ddfaecd171fb21a1f9616fa174bf81d0aabd74872fe6297990f2e23661942031789987afa",
        "timestamp": 1713581583,
        "mediantime": 1713577677,
    },
    {
        "height": 840019,
        "hash": "000000000000000000013c16ec3429524c3e489d2c40d4123154d56338f1f3ce",
        "header": "0060aa2bfb1796a67cbaf30ab193fa7c8fbf26d785c7d602ceec00000000000000000000def1ddd31704ec4c22e5e4c32c80ccc09a3bf38131cd35c00eca1499d7a64977f12e23661942031719f465fe",
        "timestamp": 1713581809,
        "mediantime": 1713578427,
    },
    {
        "height": 840020,
        "hash": "00000000000000000003163c224329f5423e8735b2dcbeddcce062347f228ba6",
        "header": "00c02b24cef3f13863d5543112d4402c9d483e4c522934ec163c0100000000000000000082fb41e70b776f97b6b8660d03fe639ea84aa480cbd3cc5d6640b319bccdc224fb2f236619420317275ad6a0",
        "timestamp": 1713582075,
        "mediantime": 1713579279,
    },
    {
        "height": 840021,
        "hash": "00000000000000000001a6a69ead163c499c0543dcef13c05499a798addb638f",
        "header": "0000003aa68b227f3462e0ccddbedcb235873e42f52943223c160300000000000000000089f0047d4de777a98ee3be4c44e5d71ca1838efa06652292566ecdf1ffb02572a834236619420317f266c0c9",
        "timestamp": 1713583272,
        "mediantime": 1713579688,
    },
)


# ---------------------------------------------------------------------------
# Real League of Entropy `quicknet` rounds paired with the mainnet timestamps.
#
# Sources (cross-checked identically across both public relays):
#   - https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/<round>
#   - https://drand.cloudflare.com/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/<round>
# Hand arithmetic for each round:
#   - R = 6925430: G = 1692803367 + 3 * 6925429 = 1713579654 -> btc_threshold = 1713558054 (== mediantime(839976))
#   - R = 6925442: G = 1692803367 + 3 * 6925441 = 1713579690 -> btc_threshold = 1713558090 (== mediantime(839977) - 1)
#   - R = 6925463: G = 1692803367 + 3 * 6925462 = 1713579753 -> btc_threshold = 1713558153 (== mediantime(839978))
#   - R = 6931666: G = 1692803367 + 3 * 6931665 = 1713598362 -> btc_threshold = 1713576762 (== mediantime(840016) + 1)
#   - R = 6931971: G = 1692803367 + 3 * 6931970 = 1713599277 -> btc_threshold = 1713577677 (== mediantime(840018))
# ---------------------------------------------------------------------------

DRAND_ROUND_6925430 = {
    "round": 6925430,
    "signature": "8e1f2e8421b3b0cef254b99e186a27f17c4b5e882677382497a67ba8fc363e38e87ce29a97d37b9a5fd171e83cd22798",
    "randomness": "b9505016198e8736aacf8c2c3f13a275dae837b2bd3ca0f78cb96b9973e990b0",
}
DRAND_ROUND_6925442 = {
    "round": 6925442,
    "signature": "aa70bad3d5639dbd77f5d5f1094b616d0d2367586f04ce94c06e5a80ff9650a43e45e622376840934cbe9decd634af69",
    "randomness": "4f9182b213dd6841c90c262223bd66c0f1b806d82bb883d4894194c46ae2c149",
}
DRAND_ROUND_6925463 = {
    "round": 6925463,
    "signature": "b4e2e5021e418b2dc09dac53547870a18c503f9c56f4aaa25ce5a1348a53fcc4060e944113f993acfcc1edb164c9c4dc",
    "randomness": "6565dfb325b224800d1ca7931cd8ddb0b475401d2bd25b8bdae5f8ce953ae704",
}
DRAND_ROUND_6931666 = {
    "round": 6931666,
    "signature": "b6161d173dfc82da07862ba53cef3bb00b544bc8540ebbffd55e6f6220a97ebd57d55951e762443d83489f66be1320cf",
    "randomness": "9d4b0e9ff6b761bed3337a9092063f1bc8cf3e9f5efc0083d2855d67f3564837",
}
DRAND_ROUND_6931971 = {
    "round": 6931971,
    "signature": "b0865ab3d5353b98e8bac4475fc7bc0ce00a803ec58748678708e23442292f2dc4295921216263520945c222c30f67d4",
    "randomness": "a1ecf8da98fb75758a042d580207bd1df84e8d94b2465b3c83e7ae230c918d17",
}

REGTEST_NBITS = 0x207FFFFF
# Hand arithmetic for 0x207fffff: n_size = 0x20 = 32, mantissa = 0x7fffff -> 0x7fffff << (8 * 29)
REGTEST_TARGET = 0x7FFFFF << (8 * 29)


def _build_regtest_header(
    prev_hash_internal: bytes,
    timestamp: int,
    merkle_tag: int = 0,
    nbits: int = REGTEST_NBITS,
) -> tuple[bytes, bytes]:
    """Build one 80-byte header meeting `0x207fffff` (~2 tries on average; capped at 64)."""
    assert len(prev_hash_internal) == 32
    merkle_root = merkle_tag.to_bytes(32, "little")
    prefix = struct.pack("<I", 0x20000000) + prev_hash_internal + merkle_root + struct.pack(
        "<II", timestamp, nbits
    )
    for nonce in range(64):
        hdr = prefix + struct.pack("<I", nonce)
        digest = hashlib.sha256(hashlib.sha256(hdr).digest()).digest()
        if int.from_bytes(digest, "little") <= REGTEST_TARGET:
            return hdr, digest
    raise AssertionError("regtest 0x207fffff header failed to meet target within 64 nonces")


def _rising(first: int, count: int) -> list[int]:
    """`count` timestamps one second apart, so that each exceeds its parent's median time past."""
    return list(range(first, first + count))


def _build_regtest_chain(
    start_height: int,
    timestamps: list[int],
    branch_tag: int = 1,
) -> tuple[dict[str, object], list[str]]:
    """Build a synthetic regtest (`0x207fffff`) header slice for failure/edge tests."""
    prev_internal = branch_tag.to_bytes(32, "big")
    headers_hex: list[str] = []
    display_hashes: list[str] = []
    for idx, ts in enumerate(timestamps):
        hdr, digest = _build_regtest_header(
            prev_hash_internal=prev_internal,
            timestamp=ts,
            merkle_tag=(branch_tag << 16) + idx,
        )
        headers_hex.append(hdr.hex())
        display_hashes.append(digest[::-1].hex())
        prev_internal = digest
    node_obj: dict[str, object] = {
        "start_height": start_height,
        "tip_height": start_height + len(timestamps) - 1,
        "headers": headers_hex,
    }
    return node_obj, display_hashes


def _slice_mainnet(
    rows: tuple[dict[str, int | str], ...],
    start_height: int,
    tip_height: int,
) -> dict[str, object]:
    """Extract a node JSON payload from a real mainnet header table."""
    base = int(rows[0]["height"])
    lo = start_height - base
    hi = tip_height - base
    selected = rows[lo : hi + 1]
    assert int(selected[0]["height"]) == start_height
    assert int(selected[-1]["height"]) == tip_height
    return {
        "start_height": start_height,
        "tip_height": tip_height,
        "headers": [str(r["header"]) for r in selected],
    }


class _CliTestMixin:
    """Shared CLI runner and temporary JSON writer."""

    def _run_cli(self, args: list[str]) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            code = launch.main(args)
        return code, out_buf.getvalue(), err_buf.getvalue()

    def _write_json(self, folder: Path, name: str, data: object) -> str:
        path = folder / name
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return str(path)

    def _write_valid_fixture(self, folder: Path) -> dict[str, str]:
        """Write a baseline valid `ready` fixture (`H_btc = 839976`, `R_launch = 6925430`)."""
        manifest = {
            "genesis_time": 1713579654,
            "genesis_n_bits": 537919488,
            "freeze_time": 1712974854,
            "btc_threshold": 1713558054,
            "k_btc": 6,
            "r_launch": 6925430,
            "outage_deadline": 1713583254,
            "chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
        }
        node_6conf = _slice_mainnet(MAINNET_839965_839985, 839965, 839981)
        return {
            "manifest": self._write_json(folder, "m.json", manifest),
            "node_a": self._write_json(folder, "a.json", node_6conf),
            "node_b": self._write_json(folder, "b.json", node_6conf),
            "node_c": self._write_json(folder, "c.json", node_6conf),
            "drand": self._write_json(folder, "round.json", DRAND_ROUND_6925430),
        }


class TestPlanSubcommand(_CliTestMixin, unittest.TestCase):
    """Tests for `launch.py plan` derivation, manifest verification, and boundary limits."""

    def test_plan_derives_all_fields_by_hand_arithmetic(self) -> None:
        # Hand arithmetic from rfcs/specs/wave2-tier1-consensus.md Section 6.1:
        #   quicknet genesis = 1692803367, period = 3 s
        #   Choose R_launch = 6,925,430:
        #     G = 1692803367 + 3 * (6925430 - 1) = 1692803367 + 20776287 = 1713579654
        #     T_freeze (exact 7 days = 604,800 s before G) = 1713579654 - 604800 = 1712974854
        #     btc_threshold = 1713579654 - 21600 = 1713558054
        #     k_btc = 6
        #     outage_deadline = 1713579654 + 3600 = 1713583254
        #     chain_hash = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
        code, stdout, stderr = self._run_cli(
            ["plan", "--genesis-time", "1713579654", "--genesis-n-bits", "537919488", "--freeze-time", "1712974854"]
        )
        self.assertEqual(code, 0, msg=stderr)
        self.assertEqual(stderr, "")
        self.assertEqual(
            json.loads(stdout),
            {
                "genesis_time": 1713579654,
                "genesis_n_bits": 537919488,
                "freeze_time": 1712974854,
                "btc_threshold": 1713558054,
                "k_btc": 6,
                "r_launch": 6925430,
                "outage_deadline": 1713583254,
                "chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
            },
        )

        # Also test subprocess CLI execution once.
        script_path = Path(__file__).resolve().parent / "launch.py"
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [
                sys.executable,
                str(script_path),
                "plan",
                "--genesis-time",
                "1692803367",
                "--genesis-n-bits",
                "537919488",
                "--freeze-time",
                "1692198567",
            ],
            text=True,
            capture_output=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        # Hand arithmetic at R_launch = 1:
        #   G = 1692803367, T = 1692803367 - 604800 = 1692198567,
        #   btc_threshold = 1692803367 - 21600 = 1692781767, outage_deadline = 1692806967.
        self.assertEqual(
            json.loads(proc.stdout),
            {
                "genesis_time": 1692803367,
                "genesis_n_bits": 537919488,
                "freeze_time": 1692198567,
                "btc_threshold": 1692781767,
                "k_btc": 6,
                "r_launch": 1,
                "outage_deadline": 1692806967,
                "chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
            },
        )

    def test_freeze_time_both_sides_of_seven_day_limit(self) -> None:
        # G = 1713579654; exact 7 days before G is 1713579654 - 604800 = 1712974854.
        code_ok, stdout_ok, stderr_ok = self._run_cli(
            ["plan", "--genesis-time", "1713579654", "--genesis-n-bits", "537919488", "--freeze-time", "1712974854"]
        )
        self.assertEqual(code_ok, 0, msg=stderr_ok)
        self.assertEqual(json.loads(stdout_ok)["freeze_time"], 1712974854)

        # One second less than 7 days: lead = 604,799 s (freeze_time = 1712974855).
        code_bad, stdout_bad, stderr_bad = self._run_cli(
            ["plan", "--genesis-time", "1713579654", "--genesis-n-bits", "537919488", "--freeze-time", "1712974855"]
        )
        self.assertNotEqual(code_bad, 0)
        self.assertEqual(stdout_bad, "")
        self.assertIn("604800", stderr_bad)
        self.assertIn("604799", stderr_bad)
        self.assertNotIn("Traceback", stderr_bad)

    def test_genesis_time_round_alignment_and_consensus_ceiling(self) -> None:
        # Valid round G = 1713579654 (R = 6,925,430); 1713579653 (-1 s) and 1713579655 (+1 s)
        # are each 1 second off a quicknet round. 1692803366 is 1 second before round 1.
        for bad_g, expected_reason in (
            ("1713579653", "does not match any drand quicknet round"),
            ("1713579655", "does not match any drand quicknet round"),
            ("1692803366", "before drand quicknet genesis"),
        ):
            with self.subTest(bad_g=bad_g):
                code, stdout, stderr = self._run_cli(
                    ["plan", "--genesis-time", bad_g, "--genesis-n-bits", "537919488", "--freeze-time", "1690000000"]
                )
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, "")
                self.assertIn(expected_reason, stderr)
                self.assertNotIn("Traceback", stderr)

        # Consensus height-0 timestamp ceiling (`wave2` §3.1: timestamp <= 2^40 = 1099511627776).
        # Hand arithmetic:
        #   2^40 = 1099511627776; 1099511627776 - 1692803367 = 1097818824409 = 3 * 365939608136 + 1.
        #   Highest G <= 2^40 matching a round is 2^40 - 1 = 1099511627775 (R = 365939608137).
        #   Next round timestamp is 2^40 + 2 = 1099511627778 (> 2^40, must be refused).
        code_max, stdout_max, stderr_max = self._run_cli(
            ["plan", "--genesis-time", "1099511627775", "--genesis-n-bits", "537919488", "--freeze-time", "1099511022975"]
        )
        self.assertEqual(code_max, 0, msg=stderr_max)
        self.assertEqual(json.loads(stdout_max)["r_launch"], 365939608137)

        code_over, stdout_over, stderr_over = self._run_cli(
            ["plan", "--genesis-time", "1099511627778", "--genesis-n-bits", "537919488", "--freeze-time", "1099511022975"]
        )
        self.assertNotEqual(code_over, 0)
        self.assertEqual(stdout_over, "")
        self.assertIn("1099511627776", stderr_over)

    def test_plan_manifest_verification_names_every_differing_field(self) -> None:
        valid_manifest: dict[str, int | str] = {
            "genesis_time": 1713579654,
            "genesis_n_bits": 537919488,
            "freeze_time": 1712974854,
            "btc_threshold": 1713558054,
            "k_btc": 6,
            "r_launch": 6925430,
            "outage_deadline": 1713583254,
            "chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
        }
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            ok_path = self._write_json(folder, "ok.json", valid_manifest)
            code, stdout, stderr = self._run_cli(["plan", "--manifest", ok_path])
            self.assertEqual(code, 0, msg=stderr)
            self.assertEqual(json.loads(stdout), valid_manifest)

            # Single-field faults: each must fail and name the exact field.
            single_faults: tuple[tuple[str, int | str], ...] = (
                ("freeze_time", 1712974855),  # 1 s short of 7 days
                ("btc_threshold", 1713558055),
                ("k_btc", 5),
                ("r_launch", 6925431),
                ("outage_deadline", 1713583255),
                ("chain_hash", "00" * 32),
            )
            for field, wrong_val in single_faults:
                with self.subTest(single_fault=field):
                    bad = dict(valid_manifest)
                    bad[field] = wrong_val
                    p = self._write_json(folder, f"bad_{field}.json", bad)
                    code, stdout, stderr = self._run_cli(["plan", "--manifest", p])
                    self.assertNotEqual(code, 0)
                    self.assertEqual(stdout, "")
                    self.assertIn(field, stderr)

            # Multi-field fault: change three fields at once; error must name ALL three.
            multi_bad = dict(valid_manifest)
            multi_bad["btc_threshold"] = 1713550000
            multi_bad["r_launch"] = 6925000
            multi_bad["outage_deadline"] = 1713590000
            multi_path = self._write_json(folder, "multi_bad.json", multi_bad)
            code, stdout, stderr = self._run_cli(["plan", "--manifest", multi_path])
            self.assertNotEqual(code, 0)
            self.assertEqual(stdout, "")
            for field in ("btc_threshold", "r_launch", "outage_deadline"):
                self.assertIn(field, stderr)
            self.assertNotIn("k_btc (", stderr)
            self.assertNotIn("chain_hash (", stderr)

            # Missing field and unknown field.
            missing_obj = dict(valid_manifest)
            del missing_obj["k_btc"]
            missing_path = self._write_json(folder, "missing.json", missing_obj)
            code, _, stderr = self._run_cli(["plan", "--manifest", missing_path])
            self.assertNotEqual(code, 0)
            self.assertIn("missing field(s): k_btc", stderr)

            unknown_obj = dict(valid_manifest)
            unknown_obj["extra_field"] = 1
            unknown_path = self._write_json(folder, "unknown.json", unknown_obj)
            code, _, stderr = self._run_cli(["plan", "--manifest", unknown_path])
            self.assertNotEqual(code, 0)
            self.assertIn("unknown field(s): extra_field", stderr)


class TestMainnetHeadersAndMtp(_CliTestMixin, unittest.TestCase):
    """Tests using real Bitcoin mainnet headers (839,965..839,985 and 840,000..840,021)."""

    def test_real_mainnet_stretches_match_public_mediantime_and_hashes(self) -> None:
        # Verify both stretches against public block explorer `hash` and `mediantime`
        # values (mempool.space & blockstream.info / Bitcoin Core `getblockheader`).
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for label, stretch in (
                ("pre_halving_839965_839985", MAINNET_839965_839985),
                ("halving_840000_840021", MAINNET_840000_840021),
            ):
                start_h = int(stretch[0]["height"])
                for end_idx in range(10, len(stretch)):
                    row = stretch[end_idx]
                    target_h = int(row["height"])
                    public_mtp = int(row["mediantime"])
                    public_hash = str(row["hash"])
                    # Setting btc_threshold = public_mtp must select target_h iff the
                    # previous height had a strictly lower public mediantime.
                    prev_public_mtp = int(stretch[end_idx - 1]["mediantime"])
                    if end_idx > 10 and public_mtp > prev_public_mtp:
                        node_payload = _slice_mainnet(stretch, start_h, int(stretch[-1]["height"]))
                        p = self._write_json(folder, f"{label}_{target_h}.json", node_payload)
                        res = launch.verify_bitcoin_node_file(
                            p, btc_threshold=public_mtp, k_btc=6
                        )
                        self.assertEqual(res.h_btc, target_h)
                        self.assertEqual(res.btc_hash_be, public_hash)
                        self.assertEqual(res.h_btc_mtp, public_mtp)

        # Confirm that heights 839,976..839,978 specifically exercise unsorted
        # header timestamps (839,971 has 1713558153 > 839,972's 1713558054):
        ts_window_839976 = [int(MAINNET_839965_839985[i]["timestamp"]) for i in range(1, 12)]
        self.assertEqual(ts_window_839976[5], 1713558153)  # unsorted middle element
        self.assertEqual(sorted(ts_window_839976)[5], 1713558054)  # public mediantime(839976)

    def test_threshold_at_and_one_second_either_side_of_real_block_mediantime(self) -> None:
        # Public `mediantime` values from mempool.space / blockstream.info:
        #   height 839,975: 1713556364
        #   height 839,976: 1713558054 (hash 0000000000000000000015069a3fe1191eb4bc041953b98542eabcce9bc86c54)
        #   height 839,977: 1713558091 (hash 00000000000000000001f672c3948f424823bfd67925f6f8e3e966f4de0d5811)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            node_path = self._write_json(
                folder,
                "node_839965_839985.json",
                _slice_mainnet(MAINNET_839965_839985, 839965, 839985),
            )

            # 1 second below 839,976's mediantime (1713558053) -> still selects 839,976.
            res_minus_1 = launch.verify_bitcoin_node_file(
                node_path, btc_threshold=1713558053, k_btc=6
            )
            self.assertEqual(res_minus_1.h_btc, 839976)
            self.assertEqual(
                res_minus_1.btc_hash_be,
                "0000000000000000000015069a3fe1191eb4bc041953b98542eabcce9bc86c54",
            )

            # Exact mediantime of 839,976 (1713558054) -> selects 839,976.
            res_exact = launch.verify_bitcoin_node_file(
                node_path, btc_threshold=1713558054, k_btc=6
            )
            self.assertEqual(res_exact.h_btc, 839976)
            self.assertEqual(res_exact.h_btc_mtp, 1713558054)

            # 1 second above 839,976's mediantime (1713558055) -> skips 839,976, selects 839,977.
            res_plus_1 = launch.verify_bitcoin_node_file(
                node_path, btc_threshold=1713558055, k_btc=6
            )
            self.assertEqual(res_plus_1.h_btc, 839977)
            self.assertEqual(
                res_plus_1.btc_hash_be,
                "00000000000000000001f672c3948f424823bfd67925f6f8e3e966f4de0d5811",
            )
            self.assertEqual(res_plus_1.h_btc_mtp, 1713558091)

            # Full end-to-end CLI `check` across exact, -1 s, and +1 s thresholds using
            # real quicknet rounds (where G = btc_threshold + 21,600 aligns with quicknet):
            #   Case 1 (exact): btc_threshold = 1713558054 == mediantime(839976), R = 6925430 -> H_btc = 839976
            #   Case 2 (-1 s):  btc_threshold = 1713558090 == mediantime(839977) - 1, R = 6925442 -> H_btc = 839977
            #   Case 3 (+1 s):  btc_threshold = 1713576762 == mediantime(840016) + 1, R = 6931666 -> H_btc = 840017
            halving_path = self._write_json(
                folder,
                "node_840000_840021.json",
                _slice_mainnet(MAINNET_840000_840021, 840000, 840021),
            )
            for tag, g_time, drand_obj, node_file, exp_h, exp_status in (
                ("exact_839976", 1713579654, DRAND_ROUND_6925430, node_path, 839976, "ready"),
                ("minus1_839977", 1713579690, DRAND_ROUND_6925442, node_path, 839977, "ready"),
                # In 840000..840021, H_btc = 840017 has 840021 - 840017 + 1 = 5 confirmations (< 6 -> wait).
                ("plus1_840016", 1713598362, DRAND_ROUND_6931666, halving_path, 840017, "wait"),
            ):
                with self.subTest(cli_case=tag):
                    m_obj = launch.build_plan(g_time, 537919488, g_time - 604_800)
                    m_file = self._write_json(folder, f"m_{tag}.json", m_obj)
                    d_file = self._write_json(folder, f"d_{tag}.json", drand_obj)
                    n2 = self._write_json(
                        folder, f"n2_{tag}.json", json.loads(Path(node_file).read_text())
                    )
                    n3 = self._write_json(
                        folder, f"n3_{tag}.json", json.loads(Path(node_file).read_text())
                    )
                    code, stdout, stderr = self._run_cli(
                        [
                            "check",
                            "--manifest",
                            m_file,
                            "--node",
                            node_file,
                            "--node",
                            n2,
                            "--node",
                            n3,
                            "--drand",
                            d_file,
                            "--now",
                            str(g_time),
                        ]
                    )
                    self.assertEqual(code, 0, msg=stderr)
                    parsed = json.loads(stdout)
                    self.assertEqual(parsed["status"], exp_status)
                    self.assertEqual(parsed["h_btc"], exp_h)

    def test_ready_with_differing_tips_and_big_endian_miner_tag(self) -> None:
        # Three independent nodes agree on H_btc = 839,976 (`mediantime = 1713558054`)
        # while reporting different tip heights:
        #   - node A: 839,965..839,981 (exact 6 confirmations)
        #   - node B: 839,965..839,983 (8 confirmations)
        #   - node C: 839,965..839,985 (10 confirmations)
        # Expected 79-byte miner_tag from wave2 §6.1 Steps 2-4:
        #   prefix (15 B): b"PQR-MAINNET-V1:".hex() = "5051522d4d41494e4e45542d56313a"
        #   btc_hash_be(839976) (32 B, RPC display order with 10 leading 0x00 bytes):
        #     "0000000000000000000015069a3fe1191eb4bc041953b98542eabcce9bc86c54"
        #   drand_randomness_32B (round 6925430):
        #     "b9505016198e8736aacf8c2c3f13a275dae837b2bd3ca0f78cb96b9973e990b0"
        expected_miner_tag = (
            "5051522d4d41494e4e45542d56313a"
            "0000000000000000000015069a3fe1191eb4bc041953b98542eabcce9bc86c54"
            "b9505016198e8736aacf8c2c3f13a275dae837b2bd3ca0f78cb96b9973e990b0"
        )
        self.assertEqual(len(bytes.fromhex(expected_miner_tag)), 79)

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            manifest = launch.build_plan(1713579654, 537919488, 1712974854)
            m_path = self._write_json(folder, "m.json", manifest)
            a_path = self._write_json(
                folder, "a.json", _slice_mainnet(MAINNET_839965_839985, 839965, 839981)
            )
            b_path = self._write_json(
                folder, "b.json", _slice_mainnet(MAINNET_839965_839985, 839965, 839983)
            )
            c_path = self._write_json(
                folder, "c.json", _slice_mainnet(MAINNET_839965_839985, 839965, 839985)
            )
            d_path = self._write_json(folder, "round.json", DRAND_ROUND_6925430)

            code, stdout, stderr = self._run_cli(
                [
                    "check",
                    "--manifest",
                    m_path,
                    "--node",
                    a_path,
                    "--node",
                    b_path,
                    "--node",
                    c_path,
                    "--drand",
                    d_path,
                    "--now",
                    "1713579700",
                ]
            )
            self.assertEqual(code, 0, msg=stderr)
            self.assertEqual(stderr, "")
            result = json.loads(stdout)
            self.assertEqual(result["status"], "ready")
            self.assertEqual(result["h_btc"], 839976)
            self.assertEqual(
                result["btc_hash"],
                "0000000000000000000015069a3fe1191eb4bc041953b98542eabcce9bc86c54",
            )
            self.assertEqual(result["min_confirmations"], 6)
            self.assertEqual(result["r_launch"], 6925430)
            self.assertEqual(result["miner_tag"], expected_miner_tag)
            # Confirm big-endian display byte order: bytes 15..25 of miner_tag are 0x00,
            # NOT the reversed internal double-SHA-256 tail 0x54, 0x6c, ...
            tag_bytes = bytes.fromhex(result["miner_tag"])
            self.assertEqual(tag_bytes[:15], b"PQR-MAINNET-V1:")
            self.assertEqual(tag_bytes[15:25], b"\x00" * 10)
            self.assertEqual(tag_bytes[46], 0x54)


class TestCheckLimitsAndRefusals(_CliTestMixin, unittest.TestCase):
    """Single-fault boundary and refusal tests for `launch.py check`."""

    def test_one_confirmation_too_few_and_deadline_second_vs_second_before(self) -> None:
        # Baseline: H_btc = 839,976, outage_deadline = 1713579654 + 3600 = 1713583254.
        # At tip_height = 839,980, confirmations = 839980 - 839976 + 1 = 5 (1 too few).
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            # Fault only node_b to have 5 confirmations (tip_height = 839,980).
            self._write_json(
                folder, "b.json", _slice_mainnet(MAINNET_839965_839985, 839965, 839980)
            )

            # One second BEFORE outage_deadline (now = 1713583253) -> "wait", no miner_tag.
            code_wait, out_wait, err_wait = self._run_cli(
                [
                    "check",
                    "--manifest",
                    fx["manifest"],
                    "--node",
                    fx["node_a"],
                    "--node",
                    fx["node_b"],
                    "--node",
                    fx["node_c"],
                    "--drand",
                    fx["drand"],
                    "--now",
                    "1713583253",
                ]
            )
            self.assertEqual(code_wait, 0, msg=err_wait)
            res_wait = json.loads(out_wait)
            self.assertEqual(res_wait["status"], "wait")
            self.assertNotIn("miner_tag", res_wait)
            self.assertEqual(res_wait["min_confirmations"], 5)
            self.assertTrue(
                any("5 confirmation(s)" in r and "need 6" in r for r in res_wait["reasons"]),
                msg=res_wait["reasons"],
            )

            # AT the outage_deadline second itself (now = 1713583254) -> "abort", no miner_tag.
            code_abort, out_abort, err_abort = self._run_cli(
                [
                    "check",
                    "--manifest",
                    fx["manifest"],
                    "--node",
                    fx["node_a"],
                    "--node",
                    fx["node_b"],
                    "--node",
                    fx["node_c"],
                    "--drand",
                    fx["drand"],
                    "--now",
                    "1713583254",
                ]
            )
            self.assertEqual(code_abort, 0, msg=err_abort)
            res_abort = json.loads(out_abort)
            self.assertEqual(res_abort["status"], "abort")
            self.assertNotIn("miner_tag", res_abort)
            self.assertTrue(
                any("5 confirmation(s)" in r for r in res_abort["reasons"]),
                msg=res_abort["reasons"],
            )
            self.assertTrue(
                any("outage_deadline (1713583254)" in r for r in res_abort["reasons"]),
                msg=res_abort["reasons"],
            )

            # Also verify missing drand (--drand omitted) and unreached H_btc (tip 839,975)
            # across the same 1713583253 / 1713583254 deadline boundary.
            fx_ok = self._write_valid_fixture(folder)
            for now_str, expected_status in (("1713583253", "wait"), ("1713583254", "abort")):
                code_nd, out_nd, _ = self._run_cli(
                    [
                        "check",
                        "--manifest",
                        fx_ok["manifest"],
                        "--node",
                        fx_ok["node_a"],
                        "--node",
                        fx_ok["node_b"],
                        "--node",
                        fx_ok["node_c"],
                        "--now",
                        now_str,
                    ]
                )
                self.assertEqual(code_nd, 0)
                parsed_nd = json.loads(out_nd)
                self.assertEqual(parsed_nd["status"], expected_status)
                self.assertNotIn("miner_tag", parsed_nd)
                self.assertTrue(any("drand quicknet round 6925430 is missing" in r for r in parsed_nd["reasons"]))

            unreached = _slice_mainnet(MAINNET_839965_839985, 839965, 839975)
            for fn in ("a.json", "b.json", "c.json"):
                self._write_json(folder, fn, unreached)
            for now_str, expected_status in (("1713583253", "wait"), ("1713583254", "abort")):
                code_nb, out_nb, _ = self._run_cli(
                    [
                        "check",
                        "--manifest",
                        fx_ok["manifest"],
                        "--node",
                        fx_ok["node_a"],
                        "--node",
                        fx_ok["node_b"],
                        "--node",
                        fx_ok["node_c"],
                        "--drand",
                        fx_ok["drand"],
                        "--now",
                        now_str,
                    ]
                )
                self.assertEqual(code_nb, 0)
                parsed_nb = json.loads(out_nb)
                self.assertEqual(parsed_nb["status"], expected_status)
                self.assertNotIn("miner_tag", parsed_nb)
                self.assertIsNone(parsed_nb["h_btc"])

    def test_parent_median_time_at_threshold_and_headers_starting_too_late(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)

            # 1. In valid slice 839,965..839,985, block 839,976 has mediantime == 1713558054
            #    (exact btc_threshold), so block 839,977's parent (839,976) has median time
            #    exact at the threshold. H_btc MUST be 839,976 (not 839,977).
            code_ok, out_ok, err_ok = self._run_cli(
                [
                    "check",
                    "--manifest",
                    fx["manifest"],
                    "--node",
                    fx["node_a"],
                    "--node",
                    fx["node_b"],
                    "--node",
                    fx["node_c"],
                    "--drand",
                    fx["drand"],
                    "--now",
                    "1713579700",
                ]
            )
            self.assertEqual(code_ok, 0, msg=err_ok)
            self.assertEqual(json.loads(out_ok)["h_btc"], 839976)

            # 2. Shift node_c's start_height by +1 to 839,966..839,985 so `start_height + 10`
            #    is 839,976, whose median time (1713558054) is EXACTLY `btc_threshold`.
            #    Must fail with non-zero exit and "headers start too late".
            self._write_json(
                folder, "c.json", _slice_mainnet(MAINNET_839965_839985, 839966, 839985)
            )
            code_eq, out_eq, err_eq = self._run_cli(
                [
                    "check",
                    "--manifest",
                    fx["manifest"],
                    "--node",
                    fx["node_a"],
                    "--node",
                    fx["node_b"],
                    "--node",
                    fx["node_c"],
                    "--drand",
                    fx["drand"],
                    "--now",
                    "1713579700",
                ]
            )
            self.assertNotEqual(code_eq, 0)
            self.assertEqual(out_eq, "")
            self.assertIn("headers start too late", err_eq)

            # 3. Also test exact 1-second boundary on `start_height + 10` with regtest
            #    headers (`0x207fffff`): mtp(start_height + 10) = 1713558053 (passes) vs
            #    mtp(start_height + 10) = 1713558054 (refused as "headers start too late").
            #    Six of the first 11 timestamps are `T0`, so their median is `T0`; 11 later ones follow.
            reg_just_before, _ = _build_regtest_chain(
                100, _rising(1713558043, 5) + [1713558053] * 6 + _rising(1713558100, 11), branch_tag=10
            )
            p_before = self._write_json(folder, "reg_before.json", reg_just_before)
            res_before = launch.verify_bitcoin_node_file(
                p_before, btc_threshold=1713558054, k_btc=6
            )
            # First crossing occurs when 6 of the 11 window slots are >= 1713558100 -> index 16 (height 116).
            self.assertEqual(res_before.h_btc, 116)

            reg_at_thresh, _ = _build_regtest_chain(
                100, _rising(1713558043, 5) + [1713558054] * 6 + _rising(1713558100, 11), branch_tag=11
            )
            p_at = self._write_json(folder, "reg_at.json", reg_at_thresh)
            with self.assertRaisesRegex(launch.LaunchError, "headers start too late"):
                launch.verify_bitcoin_node_file(p_at, btc_threshold=1713558054, k_btc=6)

    def test_one_node_disagrees_on_hash_or_height(self) -> None:
        # Build regtest chains (`0x207fffff`) aligned with manifest btc_threshold = 1713558054.
        # Chain 1 & Chain 2 share the exact same timestamps (crossing at height 116 with 6
        # confirmations at tip 121) but differ in branch_tag -> different block hash at H_btc.
        # Chain 3 delays the crossing by 1 block -> crosses at height 117.
        # Chain 4 stays below btc_threshold through height 121 -> no crossing despite tip >= 116.
        ts_116 = _rising(1713557990, 11) + _rising(1713558100, 11)  # crosses at idx 16 (height 116), tip 121
        ts_117 = _rising(1713557989, 12) + _rising(1713558100, 11)  # crosses at idx 17 (height 117), tip 122
        ts_none = _rising(1713557979, 22)  # never crosses, tip 121 >= 116

        chain1, hashes1 = _build_regtest_chain(100, ts_116, branch_tag=1)
        chain2, hashes2 = _build_regtest_chain(100, ts_116, branch_tag=2)
        chain3, _ = _build_regtest_chain(100, ts_117, branch_tag=3)
        chain4, _ = _build_regtest_chain(100, ts_none, branch_tag=4)
        self.assertNotEqual(hashes1[16], hashes2[16])

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            a_reg = self._write_json(folder, "reg_a.json", chain1)
            b_reg = self._write_json(folder, "reg_b.json", chain1)

            # Confirm baseline regtest agreement reaches `ready` first.
            c_same = self._write_json(folder, "reg_c_same.json", chain1)
            code_ok, out_ok, err_ok = self._run_cli(
                [
                    "check",
                    "--manifest",
                    fx["manifest"],
                    "--node",
                    a_reg,
                    "--node",
                    b_reg,
                    "--node",
                    c_same,
                    "--drand",
                    fx["drand"],
                    "--now",
                    "1713579700",
                ]
            )
            self.assertEqual(code_ok, 0, msg=err_ok)
            self.assertEqual(json.loads(out_ok)["status"], "ready")

            for label, disagree_chain in (
                ("different_hash_same_height", chain2),
                ("different_h_btc_height", chain3),
                ("uncrossed_at_same_tip", chain4),
            ):
                with self.subTest(case=label):
                    c_bad = self._write_json(folder, f"reg_{label}.json", disagree_chain)
                    code, stdout, stderr = self._run_cli(
                        [
                            "check",
                            "--manifest",
                            fx["manifest"],
                            "--node",
                            a_reg,
                            "--node",
                            b_reg,
                            "--node",
                            c_bad,
                            "--drand",
                            fx["drand"],
                            "--now",
                            "1713579700",
                        ]
                    )
                    self.assertNotEqual(code, 0)
                    self.assertEqual(stdout, "")
                    self.assertIn("Bitcoin nodes disagree", stderr)

    def test_broken_parent_link_is_refused(self) -> None:
        # Build a valid regtest chain, then replace ONLY the tip header with another
        # valid-PoW regtest header whose `prev_hash` has 1 byte flipped (so PoW passes
        # and ONLY the parent-link check fails).
        ts_list = _rising(1713557990, 11) + _rising(1713558100, 11)
        chain_obj, _ = _build_regtest_chain(100, ts_list, branch_tag=7)
        headers = list(chain_obj["headers"])  # type: ignore[arg-type]
        penultimate_bytes = bytes.fromhex(str(headers[-2]))
        true_parent_internal = hashlib.sha256(hashlib.sha256(penultimate_bytes).digest()).digest()
        wrong_parent_internal = bytes([true_parent_internal[0] ^ 0xFF]) + true_parent_internal[1:]
        bad_tip_hdr, _ = _build_regtest_header(
            prev_hash_internal=wrong_parent_internal,
            timestamp=1713558100,
            merkle_tag=9999,
        )

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            a_ok = self._write_json(folder, "a_reg.json", chain_obj)
            b_ok = self._write_json(folder, "b_reg.json", chain_obj)

            broken_chain = dict(chain_obj)
            broken_headers = list(headers)
            broken_headers[-1] = bad_tip_hdr.hex()
            broken_chain["headers"] = broken_headers
            c_broken = self._write_json(folder, "c_broken.json", broken_chain)

            code, stdout, stderr = self._run_cli(
                [
                    "check",
                    "--manifest",
                    fx["manifest"],
                    "--node",
                    a_ok,
                    "--node",
                    b_ok,
                    "--node",
                    c_broken,
                    "--drand",
                    fx["drand"],
                    "--now",
                    "1713579700",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(stdout, "")
            self.assertIn("broken parent link at height 121", stderr)

    def test_header_missing_nbits_target_is_refused(self) -> None:
        # Start from the valid mainnet fixture and flip 1 bit in the tip header's
        # nonce (height 839,981, bytes 76..80), keeping all parent links intact while
        # making height 839,981's double-SHA-256 miss its `0x17034219` mainnet target.
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            bad_node = _slice_mainnet(MAINNET_839965_839985, 839965, 839981)
            hdrs = list(bad_node["headers"])  # type: ignore[arg-type]
            tip_raw = bytearray(bytes.fromhex(str(hdrs[-1])))
            tip_raw[79] ^= 0x01
            hdrs[-1] = bytes(tip_raw).hex()
            bad_node["headers"] = hdrs
            self._write_json(folder, "c.json", bad_node)

            code, stdout, stderr = self._run_cli(
                [
                    "check",
                    "--manifest",
                    fx["manifest"],
                    "--node",
                    fx["node_a"],
                    "--node",
                    fx["node_b"],
                    "--node",
                    fx["node_c"],
                    "--drand",
                    fx["drand"],
                    "--now",
                    "1713579700",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(stdout, "")
            self.assertIn("header at height 839981 misses its nBits", stderr)

    def test_wrong_drand_round_mismatched_randomness_and_bad_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)

            # 1. Wrong round (valid real quicknet round 6,931,971 instead of 6,925,430).
            wrong_round_path = self._write_json(folder, "wrong_round.json", DRAND_ROUND_6931971)
            code, stdout, stderr = self._run_cli(
                [
                    "check",
                    "--manifest",
                    fx["manifest"],
                    "--node",
                    fx["node_a"],
                    "--node",
                    fx["node_b"],
                    "--node",
                    fx["node_c"],
                    "--drand",
                    wrong_round_path,
                    "--now",
                    "1713579700",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(stdout, "")
            self.assertIn("wrong drand round 6931971, expected manifest r_launch 6925430", stderr)

            # 2. Randomness does not match SHA-256(signature).
            bad_rand = dict(DRAND_ROUND_6925430)
            orig_r = str(bad_rand["randomness"])
            bad_rand["randomness"] = orig_r[:-1] + ("1" if orig_r[-1] != "1" else "2")
            bad_rand_path = self._write_json(folder, "bad_rand.json", bad_rand)
            code, stdout, stderr = self._run_cli(
                [
                    "check",
                    "--manifest",
                    fx["manifest"],
                    "--node",
                    fx["node_a"],
                    "--node",
                    fx["node_b"],
                    "--node",
                    fx["node_c"],
                    "--drand",
                    bad_rand_path,
                    "--now",
                    "1713579700",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(stdout, "")
            self.assertIn("does not match SHA-256(signature)", stderr)

            # 3. Corrupted signature byte, with randomness matching the corrupted bytes. The point
            #    is on the curve but outside the prime-order subgroup, so decoding refuses it.
            sig_bytes = bytearray(bytes.fromhex(str(DRAND_ROUND_6925430["signature"])))
            sig_bytes[47] ^= 0x01
            bad_sig = {
                "round": 6925430,
                "signature": bytes(sig_bytes).hex(),
                "randomness": hashlib.sha256(bytes(sig_bytes)).hexdigest(),
            }
            bad_sig_path = self._write_json(folder, "bad_sig.json", bad_sig)
            code, stdout, stderr = self._run_cli(
                [
                    "check",
                    "--manifest",
                    fx["manifest"],
                    "--node",
                    fx["node_a"],
                    "--node",
                    fx["node_b"],
                    "--node",
                    fx["node_c"],
                    "--drand",
                    bad_sig_path,
                    "--now",
                    "1713579700",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(stdout, "")
            self.assertIn("G1 point is outside the prime-order subgroup", stderr)


class TestSingleFaultsAgainstReadyFixture(_CliTestMixin, unittest.TestCase):
    """One fault at a time in a `check` that is otherwise `ready`, with the reason asserted."""

    def _check(
        self, fx: dict[str, str], now: str = "1713579700", **changed: str
    ) -> tuple[int, str, str]:
        fx = {**fx, **changed}
        return self._run_cli(
            ["check", "--manifest", fx["manifest"], "--node", fx["node_a"], "--node", fx["node_b"]]
            + ["--node", fx["node_c"], "--drand", fx["drand"], "--now", now]
        )

    def _assert_refused(self, result: tuple[int, str, str], reason: str) -> None:
        code, stdout, stderr = result
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn(reason, stderr)

    def test_check_refuses_every_differing_manifest_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            good = json.loads(Path(fx["manifest"]).read_text())
            for field, wrong in (
                ("freeze_time", 1712974855),
                ("btc_threshold", 1713558053),  # would still select block 839,976
                ("k_btc", 5),
                ("r_launch", 6925431),
                ("outage_deadline", 1713583255),
                ("chain_hash", "00" * 32),
            ):
                with self.subTest(field=field):
                    bad = self._write_json(folder, "bad_m.json", {**good, field: wrong})
                    self._assert_refused(self._check(fx, manifest=bad), f"field(s): {field} (")

    def test_real_signature_of_another_round_is_refused_by_the_pairing(self) -> None:
        # A valid quicknet signature with its own correct randomness, relabelled as r_launch.
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            relabelled = self._write_json(
                folder, "relabelled.json", {**DRAND_ROUND_6931971, "round": 6925430}
            )
            self._assert_refused(
                self._check(fx, drand=relabelled),
                "BLS signature verification failed for quicknet round 6925430",
            )

    def test_one_node_behind_h_btc_is_never_ready(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            behind = self._write_json(
                folder, "behind.json", _slice_mainnet(MAINNET_839965_839985, 839965, 839975)
            )
            for now, status in (("1713583253", "wait"), ("1713583254", "abort")):
                with self.subTest(now=now):
                    code, stdout, stderr = self._check(fx, now=now, node_c=behind)
                    self.assertEqual(code, 0, msg=stderr)
                    result = json.loads(stdout)
                    self.assertEqual(result["status"], status)
                    self.assertNotIn("miner_tag", result)
                    self.assertIsNone(result["h_btc"])
                    self.assertIn("has not reached H_btc 839976 yet", result["reasons"][0])

            # LAUNCH.md: complete, valid files stay `ready` after the deadline.
            code, stdout, stderr = self._check(fx, now="1713583254")
            self.assertEqual(json.loads(stdout)["status"], "ready", msg=stderr)

    def test_node_at_h_btc_height_without_crossing_disagrees(self) -> None:
        # Six of eleven stamps from 1713558100 on cross at height 116; the third node stops at 116
        # without crossing, so it holds a different block there.
        crossed, _ = _build_regtest_chain(100, _rising(1713557990, 11) + _rising(1713558100, 11), branch_tag=1)
        uncrossed, _ = _build_regtest_chain(100, _rising(1713557984, 17), branch_tag=4)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            self._write_json(folder, "a.json", crossed)
            self._write_json(folder, "b.json", crossed)
            self._write_json(folder, "c.json", uncrossed)
            self._assert_refused(self._check(fx), "reached tip_height 116 without crossing")

    def test_node_behind_h_btc_on_another_chain_disagrees(self) -> None:
        # Two files show H_btc = 839,976 with 6 confirmations, so the launch goes ahead. A third
        # one that ends below H_btc on another chain must not turn that into "abort" (#564).
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            # The parent of H_btc, the first block of a.json, and the parent that this block names.
            for tip in (839975, 839965, 839964):
                other, _ = _build_regtest_chain(tip - 10, _rising(1713557000, 11), branch_tag=5)
                self._write_json(folder, "c.json", other)
                for now in ("1713583253", "1713583254"):
                    with self.subTest(tip=tip, now=now):
                        self._assert_refused(self._check(fx, now=now), f"at height {tip}, whereas")

            # One height lower a.json shows nothing, so the tool can only call c.json behind.
            other, _ = _build_regtest_chain(839953, _rising(1713557000, 11), branch_tag=5)
            self._write_json(folder, "c.json", other)
            code, stdout, stderr = self._check(fx)
            self.assertEqual(json.loads(stdout)["status"], "wait", msg=stderr)

    def test_node_behind_is_compared_with_every_file_that_covers_its_tip(self) -> None:
        chain, _ = _build_regtest_chain(
            100, _rising(1713557990, 11) + _rising(1713558100, 11), branch_tag=1
        )
        later = {**chain, "start_height": 105, "headers": chain["headers"][5:]}  # type: ignore[index]
        other, _ = _build_regtest_chain(92, _rising(1713557000, 11), branch_tag=5)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            self._write_json(folder, "a.json", later)
            self._write_json(folder, "b.json", chain)
            self._write_json(folder, "c.json", other)
            self._assert_refused(self._check(fx), "b.json' has block")
            # The order of the files does not matter.
            self._write_json(folder, "a.json", other)
            self._write_json(folder, "c.json", later)
            self._assert_refused(self._check(fx), "b.json' has block")

            # c.json ends on the parent that the first header of the others names: only behind.
            whole, _ = _build_regtest_chain(
                89, _rising(1713557979, 22) + _rising(1713558100, 11), branch_tag=1
            )
            upper = {**whole, "start_height": 100, "headers": whole["headers"][11:]}  # type: ignore[index]
            self._write_json(folder, "a.json", upper)
            self._write_json(folder, "b.json", upper)
            self._write_json(
                folder, "c.json", {**whole, "tip_height": 99, "headers": whole["headers"][:11]}  # type: ignore[index]
            )
            code, stdout, stderr = self._check(fx)
            self.assertEqual(json.loads(stdout)["status"], "wait", msg=stderr)

    def test_a_fork_that_cannot_change_the_answer_is_not_refused(self) -> None:
        low, high = _rising(1713557990, 11), _rising(1713558100, 11)
        trunk, _ = _build_regtest_chain(100, low + high, branch_tag=1)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            # Three chains split right above H_btc = 116 (trunk[16]). Each has 6 confirmations for
            # it, so whichever has the most work, §6.1 Step 3 takes the same hash.
            trunk_headers = [str(h) for h in trunk["headers"]][:17]  # type: ignore[attr-defined]
            h_btc_digest = hashlib.sha256(
                hashlib.sha256(bytes.fromhex(trunk_headers[16])).digest()
            ).digest()
            tips = set()
            for tag, name in enumerate(("a.json", "b.json", "c.json")):
                prev, branch = h_btc_digest, []
                for ts in high[6:]:
                    header, prev = _build_regtest_header(prev, ts, merkle_tag=1000 * (tag + 1))
                    branch.append(header.hex())
                tips.add(prev)
                self._write_json(folder, name, {**trunk, "headers": trunk_headers + branch})
            self.assertEqual(len(tips), 3)
            code, stdout, stderr = self._check(fx)
            self.assertEqual(code, 0, msg=stderr)
            self.assertEqual(json.loads(stdout)["status"], "ready")
            self.assertEqual(json.loads(stdout)["btc_hash"], h_btc_digest[::-1].hex())

            # With 5 confirmations c.json no longer shows that by itself. It is on another chain
            # than a.json and b.json, and only behind once b.json holds the rest of its chain.
            longer = json.loads((folder / "c.json").read_text(encoding="utf-8"))
            self._write_json(
                folder, "c.json", {**longer, "tip_height": 120, "headers": longer["headers"][:21]}
            )
            for now in ("1713583253", "1713583254"):
                self._assert_refused(self._check(fx, now=now), "at height 120, whereas")
            self._write_json(folder, "b.json", longer)
            code, stdout, stderr = self._check(fx)
            self.assertEqual(json.loads(stdout)["status"], "wait", msg=stderr)

            # 5 confirmations at most: no chain selects a block yet, so c.json changes nothing.
            five = {**trunk, "tip_height": 120, "headers": [str(h) for h in trunk["headers"]][:21]}  # type: ignore[attr-defined]
            for name in ("a.json", "b.json"):
                self._write_json(folder, name, five)
            self._write_json(folder, "c.json", _build_regtest_chain(100, low, branch_tag=9)[0])
            for now, status in (("1713583253", "wait"), ("1713583254", "abort")):
                with self.subTest(five=now):
                    code, stdout, stderr = self._check(fx, now=now)
                    self.assertEqual(code, 0, msg=stderr)
                    self.assertEqual(json.loads(stdout)["status"], status)

            # No chain has reached the threshold, so the most-work one hasn't either.
            for tag, name in enumerate(("a.json", "b.json", "c.json")):
                self._write_json(folder, name, _build_regtest_chain(100, low, branch_tag=tag + 1)[0])
            for now, status in (("1713583253", "wait"), ("1713583254", "abort")):
                with self.subTest(now=now):
                    code, stdout, stderr = self._check(fx, now=now)
                    self.assertEqual(code, 0, msg=stderr)
                    self.assertEqual(json.loads(stdout)["status"], status)

    def test_timestamp_must_exceed_the_median_time_past_of_the_parent(self) -> None:
        # Six of a block's 11 timestamps are at or above its median, so the sixth largest of the
        # first n timestamps 1, 2, ..., n is n - 5. Below six the file shows no bound.
        def verify(folder: Path, timestamps: list[int]) -> launch.NodeCheckResult:
            chain, _ = _build_regtest_chain(100, timestamps, branch_tag=6)
            path = self._write_json(folder, "chain.json", chain)
            return launch.verify_bitcoin_node_file(path, btc_threshold=1713558054, k_btc=6)

        base = 1713557000
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for n in range(6, 14):
                # The parent's window holds the last 11 of `n` earlier timestamps.
                stamps = [base + i for i in range(1, 15)]
                with self.subTest(n=n):
                    verify(folder, stamps[:n] + [base + n - 4] + stamps[n:])
                    with self.assertRaisesRegex(
                        launch.LaunchError, f"header at height {100 + n} has timestamp"
                    ):
                        verify(folder, stamps[:n] + [base + n - 5] + stamps[n:])
            verify(folder, _rising(base, 5) + [0] + _rising(base + 5, 11))

            # The window is 11 blocks: a high first timestamp counts for block 111, not for 112.
            # Sixth largest: of 100, 10, 9, 8, 7, 6 it is 6, and of 11, 10, 9, 8, 7, 6 also 6.
            high_first = [base + 100, *_rising(base + 1, 10)]
            verify(folder, high_first + [base + 7])
            with self.assertRaisesRegex(launch.LaunchError, "at height 111 has timestamp"):
                verify(folder, high_first + [base + 6])
            verify(folder, high_first + [base + 11, base + 7])

            # #564: a zero timestamp made two parts of one chain cross at different heights, and
            # after a median at Bitcoin's 32-bit limit no block can follow at all.
            low, high, top = 1713557900, 1713558100, 0xFFFFFFFF
            dip = [low, *range(high, high + 5), *range(low + 1, low + 6), high + 5, 0]
            dip += range(high + 6, high + 16)
            for part in (dip, dip[2:]):
                with self.assertRaisesRegex(launch.LaunchError, "at height .* has timestamp 0,"):
                    verify(folder, part)
            with self.assertRaisesRegex(launch.LaunchError, "at height 112 has timestamp"):
                verify(folder, _rising(low, 5) + [top] * 5 + [low + 5] + [top] * 6)

    def test_malformed_node_file_or_repeated_path_is_refused(self) -> None:
        chain, _ = _build_regtest_chain(100, _rising(1713557990, 11) + _rising(1713558100, 11), branch_tag=1)
        hdrs = [str(h) for h in chain["headers"]]  # type: ignore[attr-defined]
        cases: tuple[tuple[dict[str, object], str], ...] = (
            ({"start_height": -1, "tip_height": 20}, "start_height must not be negative, got -1"),
            ({"start_height": 2**32 - 1, "tip_height": 2**32 + 20}, "must not exceed 4294967295"),
            ({"start_height": True, "tip_height": 22}, "must be an integer, got bool"),
            ({"headers": hdrs[:-1]}, "expected 22 headers for heights 100..121, got 21"),
            ({"headers": "".join(hdrs)}, "'headers' must be a JSON list, got str"),
            ({"headers": hdrs[:-1] + [hdrs[-1][:-2]]}, "exactly 160 hex characters"),
            ({"headers": hdrs[:-1] + [hdrs[-1][:-1] + "g"]}, "exactly 160 hex characters"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            for name in ("a.json", "b.json", "c.json"):
                self._write_json(folder, name, chain)
            code, stdout, stderr = self._check(fx)
            self.assertEqual(json.loads(stdout)["status"], "ready", msg=stderr)
            for change, reason in cases:
                with self.subTest(reason=reason):
                    self._write_json(folder, "c.json", {**chain, **change})
                    self._assert_refused(self._check(fx), reason)
            link, loop = folder / "link.json", folder / "loop.json"
            link.symlink_to(fx["node_a"])
            loop.symlink_to(loop)
            for path in (fx["node_a"], f"{folder}/../{folder.name}/a.json", str(link)):
                with self.subTest(path=path):
                    self._assert_refused(
                        self._check(fx, node_c=path), "--node file is given more than once"
                    )
            self._assert_refused(self._check(fx, node_c=str(loop)), "cannot read node file")

    def test_huge_integers_and_deep_nesting_give_a_clear_error(self) -> None:
        # Python refuses to convert more than 4,300 digits and to nest JSON without limit.
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fx = self._write_valid_fixture(folder)
            for key, number in (("manifest", "1712974854"), ("node_c", "839981"), ("drand", "6925430")):
                good = Path(fx[key]).read_text()
                self.assertEqual(good.count(number), 1)
                bad = folder / "bad.json"
                for text, reason in (
                    (good.replace(number, "9" * 5000), "integer longer than 20 digits"),
                    (good.replace(number, "-" + "9" * 5000), "integer longer than 20 digits"),
                    (good.replace(number, "[" * 100_000), "is nested too deeply"),
                    # Eight levels, the object around them included, and one more.
                    (good.replace(number, "[" * 7 + "]" * 7), "must be an integer, got list"),
                    (good.replace(number, '{"a":' * 8 + "0" + "}" * 8), "is nested too deeply"),
                    # Brackets inside text neither hide a level nor add one.
                    (good.replace(number, '["]",' * 100_000), "is nested too deeply"),
                    (good.replace(number, '["\\"]",' * 8 + "0" + "]" * 8), "is nested too deeply"),
                    (good.replace(number, '"' + "[" * 9 + '"'), "must be an integer, got str"),
                ):
                    with self.subTest(key=key, reason=reason):
                        bad.write_text(text, encoding="utf-8")
                        self._assert_refused(self._check(fx, **{key: str(bad)}), reason)

    def test_nbits_decoding_matches_bitcoin_core_vectors(self) -> None:
        # Bitcoin Core, src/test/arith_uint256_tests.cpp, bignum_SetCompact.
        for nbits, target in (
            (0x01123456, 0x12),
            (0x02123456, 0x1234),
            (0x03123456, 0x123456),
            (0x04123456, 0x12345600),
            (0x05009234, 0x92340000),
            (0x20123456, 0x123456 << 232),
        ):
            self.assertEqual(launch.decode_bitcoin_nbits(nbits), target)
        for nbits, reason in (
            (0x04923456, "negative"),
            (0x01003456, "zero target"),
            (0x04000000, "zero target"),
            (0xFF123456, "overflows"),
        ):
            with self.subTest(nbits=hex(nbits)):
                with self.assertRaisesRegex(launch.LaunchError, reason):
                    launch.decode_bitcoin_nbits(nbits)

    def test_manifest_above_the_timestamp_ceiling_is_refused(self) -> None:
        # Next round after 2^40: G = 2^40 + 2 = 1692803367 + 3 * 365939608137.
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_json(
                Path(tmp),
                "late.json",
                {
                    "genesis_time": 1099511627778,
                    "genesis_n_bits": 537919488,
                    "freeze_time": 1099511022978,
                    "btc_threshold": 1099511606178,
                    "k_btc": 6,
                    "r_launch": 365939608138,
                    "outage_deadline": 1099511631378,
                    "chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
                },
            )
            self._assert_refused(
                self._run_cli(["plan", "--manifest", path]), "exceeds consensus timestamp ceiling"
            )


class TestGenesisBlock(_CliTestMixin, unittest.TestCase):
    """The genesis block and its ID, against the values that the specification publishes."""

    def test_published_genesis_blocks(self) -> None:
        # rfcs/specs/wave2-tier1-consensus.md Section 8, all with time 0 and n_bits 0x20100000.
        prefix = b"PQR-MAINNET-V1:"
        ascending = bytes(range(32))
        for tag, genesis_id in (
            (b"", "1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3"),
            (b"alt", "e897aaa604754099809389f76229a130cdbd810e49a79e90b172481b39abf3b0"),
            (
                prefix + ascending + bytes(range(0xA0, 0xC0)),
                "93db1391ff63342dc7c33da01df3e90c1eef2e74300713542fa6b9cd075f0200",
            ),
            (prefix + ascending + bytes(32), "7c3c2c6b"),
            (prefix + ascending[::-1] + bytes(32), "45689bad"),
        ):
            with self.subTest(tag=tag):
                block = launch.build_genesis_block(0, 0x2010_0000, tag)
                self.assertTrue(launch.expected_genesis_id(block).startswith(genesis_id))

    def test_only_a_canonical_difficulty_is_accepted(self) -> None:
        # Section 3.3: the two ends of the range, the examples it rejects, and hand-worked forms.
        for n_bits, valid in (
            (0x0101_0000, True),
            (0x2010_0000, True),
            (0x2010_0001, False),
            (0x207F_FFFF, False),
            (0x0101_2345, False),
            (0x1D00_FFFF, True),
            (0x1D00_7FFF, False),  # the shorter form is 0x1c7fff00
            (0x1D80_0000, False),  # sign bit
            (0x1D00_0000, False),
            (0x0001_0000, False),
            (0, False),
        ):
            with self.subTest(n_bits=hex(n_bits)):
                code, stdout, stderr = self._run_cli(
                    ["plan", "--genesis-time", "1713579654", "--freeze-time", "1712974854"]
                    + ["--genesis-n-bits", str(n_bits)]
                )
                if valid:
                    self.assertEqual(code, 0, msg=stderr)
                    self.assertEqual(json.loads(stdout)["genesis_n_bits"], n_bits)
                else:
                    self.assertEqual((code, stdout), (1, ""))
                    self.assertIn("is not the canonical form", stderr)

    def test_a_manifest_with_an_impossible_difficulty_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = launch.build_plan(1713579654, 537919488, 1712974854)
            for wrong in (0x2010_0001, -1, 1 << 32):
                bad = self._write_json(Path(tmp), "m.json", {**manifest, "genesis_n_bits": wrong})
                code, stdout, stderr = self._run_cli(["plan", "--manifest", bad])
                self.assertEqual((code, stdout), (1, ""))
                self.assertIn(f"genesis_n_bits {wrong} ", stderr)

    def test_plan_needs_every_input(self) -> None:
        inputs = {
            "--genesis-time": "1713579654",
            "--genesis-n-bits": "537919488",
            "--freeze-time": "1712974854",
        }
        for missing in inputs:
            args = [text for name in inputs if name != missing for text in (name, inputs[name])]
            code, _, stderr = self._run_cli(["plan", *args])
            self.assertEqual(code, 1)
            self.assertIn("all of --genesis-time", stderr)
            code, _, stderr = self._run_cli(["plan", "--manifest", "m", missing, inputs[missing]])
            self.assertEqual(code, 1)
            self.assertIn("cannot be combined", stderr)

    def test_the_id_depends_on_the_difficulty_in_the_manifest(self) -> None:
        # Every other `check` here has the easiest difficulty. The ID is from an encoder that shares
        # no code with launch.py (review of #652).
        with tempfile.TemporaryDirectory() as tmp:
            fx = self._write_valid_fixture(Path(tmp))
            manifest = launch.build_plan(1713579654, 0x1D00_FFFF, 1712974854)
            path = self._write_json(Path(tmp), "m.json", manifest)
            nodes = [text for name in "abc" for text in ("--node", fx[f"node_{name}"])]
            code, stdout, stderr = self._run_cli(
                ["check", "--manifest", path, *nodes, "--drand", fx["drand"], "--now", "1713579700"]
            )
            self.assertEqual(code, 0, msg=stderr)
        genesis = json.loads(stdout)["genesis"]
        self.assertEqual(genesis["genesis_n_bits"], 0x1D00_FFFF)
        self.assertEqual(
            genesis["expected_genesis_id"],
            "38a8c934c027087fb8bf3a668fc5e12a3211bfee58ae2a6174526e009980b0e4",
        )

    def test_the_files_that_the_node_tests_read_are_current(self) -> None:
        vectors = (CRATES / "node/tests/fixtures/genesis_launch.txt").read_text(encoding="utf-8")
        self.assertEqual("\n".join(node_vectors.lines()) + "\n", vectors)

        # The answer for real Bitcoin blocks and a real drand round. `pqr-devnet rehearse` starts
        # a node from this file. On a difference: check it, then write the new answer there.
        with tempfile.TemporaryDirectory() as tmp:
            fx = self._write_valid_fixture(Path(tmp))
            nodes = [text for name in "abc" for text in ("--node", fx[f"node_{name}"])]
            code, stdout, stderr = self._run_cli(
                ["check", "--manifest", fx["manifest"], *nodes, "--drand", fx["drand"]]
                + ["--now", "1713579700"]
            )
            self.assertEqual(code, 0, msg=stderr)
        ready = (CRATES / "devnet/tests/fixtures/launch_ready.json").read_text(encoding="utf-8")
        self.assertEqual(stdout, ready)


class TestInputValidationAndResourceLimits(_CliTestMixin, unittest.TestCase):
    """Tests for header-count limit, file-size limit, types, duplicate keys, and offline boundary."""

    def test_header_count_limits_11_and_2016(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)

            # Minimum headers: 10 headers fails; 11 headers passes.
            chain_10, _ = _build_regtest_chain(0, _rising(1713557991, 10), branch_tag=20)
            p_10 = self._write_json(folder, "h10.json", chain_10)
            with self.assertRaisesRegex(launch.LaunchError, "need at least 11 headers"):
                launch.verify_bitcoin_node_file(p_10, btc_threshold=1713558054, k_btc=6)

            chain_11, _ = _build_regtest_chain(0, _rising(1713557990, 11), branch_tag=21)
            p_11 = self._write_json(folder, "h11.json", chain_11)
            res_11 = launch.verify_bitcoin_node_file(p_11, btc_threshold=1713558054, k_btc=6)
            self.assertIsNone(res_11.h_btc)

            # Maximum headers (`MAX_HEADERS_PER_FILE = 2,016`): 2,016 passes; 2,017 fails.
            ts_2017 = _rising(1713557990, 11) + _rising(1713558100, 2006)
            chain_2017, _ = _build_regtest_chain(500, ts_2017, branch_tag=22)
            chain_2016 = {
                "start_height": 500,
                "tip_height": 500 + 2016 - 1,
                "headers": list(chain_2017["headers"])[:2016],  # type: ignore[arg-type]
            }
            p_2016 = self._write_json(folder, "h2016.json", chain_2016)
            res_2016 = launch.verify_bitcoin_node_file(
                p_2016, btc_threshold=1713558054, k_btc=6
            )
            self.assertEqual(res_2016.h_btc, 516)
            self.assertEqual(res_2016.confirmations, 2000)

            p_2017 = self._write_json(folder, "h2017.json", chain_2017)
            with self.assertRaisesRegex(
                launch.LaunchError, "exceeds limit of 2016 headers per file"
            ):
                launch.verify_bitcoin_node_file(p_2017, btc_threshold=1713558054, k_btc=6)

    def test_file_size_limit_both_sides(self) -> None:
        base_manifest = json.dumps(
            {
                "genesis_time": 1713579654,
                "genesis_n_bits": 537919488,
                "freeze_time": 1712974854,
                "btc_threshold": 1713558054,
                "k_btc": 6,
                "r_launch": 6925430,
                "outage_deadline": 1713583254,
                "chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
            }
        ).encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            # Pad with valid trailing ASCII spaces up to exact `MAX_FILE_BYTES` (1,048,576 B).
            at_limit = folder / "at_limit.json"
            at_limit.write_bytes(
                base_manifest + b" " * (launch.MAX_FILE_BYTES - len(base_manifest))
            )
            self.assertEqual(at_limit.stat().st_size, launch.MAX_FILE_BYTES)
            code_ok, _, err_ok = self._run_cli(["plan", "--manifest", str(at_limit)])
            self.assertEqual(code_ok, 0, msg=err_ok)

            # One byte over `MAX_FILE_BYTES` (1,048,577 B) -> refused before JSON parsing.
            over_limit = folder / "over_limit.json"
            over_limit.write_bytes(
                base_manifest + b" " * (launch.MAX_FILE_BYTES + 1 - len(base_manifest))
            )
            self.assertEqual(over_limit.stat().st_size, launch.MAX_FILE_BYTES + 1)
            code_bad, out_bad, err_bad = self._run_cli(
                ["plan", "--manifest", str(over_limit)]
            )
            self.assertNotEqual(code_bad, 0)
            self.assertEqual(out_bad, "")
            self.assertIn("exceeds maximum file size of 1048576 bytes", err_bad)

    def test_rejects_booleans_floats_negatives_huge_values_duplicates_and_two_nodes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)

            # Duplicate JSON keys in manifest.
            dup_path = folder / "dup.json"
            dup_path.write_text(
                '{"genesis_time": 1713579654, "genesis_time": 1713579654, '
                '"genesis_n_bits": 537919488, "freeze_time": 1712974854, "btc_threshold": 1713558054, '
                '"k_btc": 6, "r_launch": 6925430, "outage_deadline": 1713583254, '
                '"chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"}',
                encoding="utf-8",
            )
            code, _, stderr = self._run_cli(["plan", "--manifest", str(dup_path)])
            self.assertNotEqual(code, 0)
            self.assertIn("duplicate JSON key 'genesis_time'", stderr)

            # Booleans, floats, scientific notation, NaN, negative and huge JSON integers.
            reasons = {
                "bool_k_btc": "field 'k_btc' must be an integer, got bool",
                "float_genesis": "contains floating-point number '1713579654.0'",
                "sci_float": "contains floating-point number '1e9'",
                "nan_const": "contains non-standard JSON constant 'NaN'",
                "neg_freeze": "freeze_time (got -1,",
                "huge_genesis": "contains an integer longer than 20 digits",
            }
            bad_json_texts: tuple[tuple[str, str], ...] = (
                (
                    "bool_k_btc",
                    '{"genesis_time": 1713579654, "freeze_time": 1712974854, '
                    '"genesis_n_bits": 537919488, "btc_threshold": 1713558054, "k_btc": true, "r_launch": 6925430, '
                    '"outage_deadline": 1713583254, '
                    '"chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"}',
                ),
                (
                    "float_genesis",
                    '{"genesis_time": 1713579654.0, "freeze_time": 1712974854, '
                    '"genesis_n_bits": 537919488, "btc_threshold": 1713558054, "k_btc": 6, "r_launch": 6925430, '
                    '"outage_deadline": 1713583254, '
                    '"chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"}',
                ),
                (
                    "sci_float",
                    '{"genesis_time": 1e9, "freeze_time": 1712974854, '
                    '"genesis_n_bits": 537919488, "btc_threshold": 1713558054, "k_btc": 6, "r_launch": 6925430, '
                    '"outage_deadline": 1713583254, '
                    '"chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"}',
                ),
                (
                    "nan_const",
                    '{"genesis_time": NaN, "freeze_time": 1712974854, '
                    '"genesis_n_bits": 537919488, "btc_threshold": 1713558054, "k_btc": 6, "r_launch": 6925430, '
                    '"outage_deadline": 1713583254, '
                    '"chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"}',
                ),
                (
                    "neg_freeze",
                    '{"genesis_time": 1713579654, "freeze_time": -1, '
                    '"genesis_n_bits": 537919488, "btc_threshold": 1713558054, "k_btc": 6, "r_launch": 6925430, '
                    '"outage_deadline": 1713583254, '
                    '"chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"}',
                ),
                (
                    "huge_genesis",
                    '{"genesis_time": '
                    + str(10**80)
                    + ', "freeze_time": 1712974854, '
                    '"genesis_n_bits": 537919488, "btc_threshold": 1713558054, "k_btc": 6, "r_launch": 6925430, '
                    '"outage_deadline": 1713583254, '
                    '"chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"}',
                ),
            )
            for name, raw_json in bad_json_texts:
                with self.subTest(bad_manifest=name):
                    p = folder / f"{name}.json"
                    p.write_text(raw_json, encoding="utf-8")
                    code, stdout, stderr = self._run_cli(["plan", "--manifest", str(p)])
                    self.assertNotEqual(code, 0)
                    self.assertEqual(stdout, "")
                    self.assertIn(reasons[name], stderr)

            # Negative and huge node heights, plus < 3 `--node` files.
            valid_m = self._write_json(
                folder, "valid_m.json", launch.build_plan(1713579654, 537919488, 1712974854)
            )
            valid_n = self._write_json(
                folder,
                "valid_n.json",
                _slice_mainnet(MAINNET_839965_839985, 839965, 839981),
            )
            # Only 2 `--node` files -> refused.
            code, _, stderr = self._run_cli(
                [
                    "check",
                    "--manifest",
                    valid_m,
                    "--node",
                    valid_n,
                    "--node",
                    valid_n,
                    "--now",
                    "1713579700",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertIn("at least 3 --node files are required, got 2", stderr)

            for bad_h in (-1, 1 << 40, 10**60):
                with self.subTest(bad_node_height=bad_h):
                    bad_node_path = self._write_json(
                        folder,
                        "bad_h.json",
                        {"start_height": bad_h, "tip_height": bad_h, "headers": []},
                    )
                    with self.assertRaises(launch.LaunchError):
                        launch.verify_bitcoin_node_file(
                            bad_node_path, btc_threshold=1713558054, k_btc=6
                        )

            # CLI negative, float, and huge integer rejections.
            for bad_cli in (
                ["plan", "--genesis-time", "-3", "--genesis-n-bits", "537919488", "--freeze-time", "0"],
                ["plan", "--genesis-time", "1713579654.5", "--genesis-n-bits", "537919488", "--freeze-time", "1712974854"],
                ["plan", "--genesis-time", "1" + "0" * 50, "--genesis-n-bits", "537919488", "--freeze-time", "0"],
                ["plan", "--genesis-time", "1713579654", "--genesis-n-bits", "537919488", "--freeze-time", "-1"],
                ["check", "--manifest", valid_m, "--node", valid_n, "--node", valid_n, "--node", valid_n, "--now", "-1"],
                ["check", "--manifest", valid_m, "--node", valid_n, "--node", valid_n, "--node", valid_n, "--now", str(1 << 65)],
                ["check", "--manifest", valid_m, "--node", valid_n, "--node", valid_n, "--node", valid_n, "--now", "1.5"],
            ):
                with self.subTest(bad_cli=bad_cli):
                    code, stdout, stderr = self._run_cli(bad_cli)
                    self.assertNotEqual(code, 0)
                    self.assertEqual(stdout, "")
                    self.assertIn("Error:", stderr)
                    self.assertNotIn("Traceback", stderr)

    def test_offline_and_integer_only_source_invariants(self) -> None:
        import ast

        src = (Path(__file__).resolve().parent / "launch.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        forbidden_nets = {"socket", "urllib", "http", "ssl"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden_nets)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden_nets)
            elif isinstance(node, ast.Constant):
                self.assertFalse(isinstance(node.value, float), f"float literal {node.value!r}")
            elif isinstance(node, ast.Name):
                self.assertNotEqual(node.id, "float")


if __name__ == "__main__":
    unittest.main()
