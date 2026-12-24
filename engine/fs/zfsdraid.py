"""Where the blocks of a dRAID group of devices are, from OpenZFS's
vdev_draid.c.

The devices take turns: every 16 MB row or few of them has the devices in
another order, from a table that is always the same for a number of devices.
The tables are shuffled with a known generator from a seed for each number,
and have a checksum. Seeds and checksums are part of the format."""

import functools

from .zpool import fletcher4

ROW = 16 << 20                  # of each device, before the next group
MASK = (1 << 64) - 1

# The seed, and the first word of the table's checksum, for 2 devices and up.
SEEDS = """
89ef3dabbcc7de37:433d433d 89a57f3de98121b4:bcd8b7b5
c9ea9ec82340c885:1819d7c69 f46733b7f4d47dfd:2a1648d74
88c3c62d8585b362:3d3b0c2c4 3a65d809b4d1b9d5:55c4183ee
e98930e3c5d2e90a:6edfb0329 5a5430036b982ccb:8ceaf6934
92bf389e9eadac74:b26668c09 74ccebf1dcf3ae80:dd691358c
8847e41a1a9f5671:10a0c63c8e 7481b56debf0e637:1424121fe4
559b8c44065f8967:16ab2ff079 34c49545a2ee7f01:1a6028efd6
b85f4fa81a7698f7:1e95ff5e66 6353e47b7e47aba0:21a81fa0fe
aa549746b1cbb81c:26f02494c9 892e343f2f31d690:29eb392835
76914824db98cc3f:3004f31a7c 4b3cbabf9cfb1d0f:36363a2408
f45c77abb4f035d4:38dd0f3e84 5e18bd7f3fd4baf4:3f0660391f
a7b3a4d285d6503b:443dfc9ff6 56ac7dd967521f5a:4b03a87eb7
3a42dfda4eb880f7:522c719bba d200d2fc6b54bf60:5760b4fdf5
c52605bbd486c546:5e00d8f74c c761779e63cd762f:67be3cd85c
ca577b1e07f85ca5:6f5517f3e4 fd50a593c518b3d4:7370e7778f
c6c87ba5b042650b:f7eb08a156 c3880d0c9d458304:10734b5d160
e920927e4d8b2c97:118c1edbce0 8da7fcda87bde316:12a3e9f9110
cf09937491514a29:13bd6a24bef 9b5abbf345cbd7cc:14b9d90fac3
506312a44668d6a9:15e1b5f6148 71659ede62b4755f:173ef029bcd
a7fde73fb74cf2d7:1866fb72748 19e8b461a1dea1d3:1a046f76b23
031c9b868cc3e976:1afa64c49d3 baa5125faa781854:1c76789e278
4ed55052550d721b:1d800ccd8eb 0fd63ddbdff90677:1f08ad59ed2
36d66546de7fdd6f:2016f09574b 99f997e7eafb69d7:21e42e47cb6
becd9c2571312c5d:2320fe2872b d97371329e488a32:24cd73f2ca7
30e9b136670749ee:2681c83b0e0 11ad6bc8f47aaeb4:27e9261b5d5
68e445300af432c1:29aa0eb7dbf 910fb561657ea98c:2b3dca04853
d619693d8ce5e7a5:2cc280e9c97 24e281f564dbb60a:2e9fa842713
947a7d3bdaab44c5:3046680f72e 2d44fec9c093e0de:324198ba810
87743c272d29bb4c:33ec48c9ac9 96aa3b6f67f5d923:34faead902c
94a4f1faf520b0d3:37d713ab005 b13ed3a272f711a2:397368f3cbd
3b1b11805fa4a64a:3b8a5e2840c 4c74caad9172ba71:3d4be280290
035ff643923dd29e:3fad6c355e1 768e9171b11abd3c:40eb07fed20
75880e6f78a13ddd:4433d6acf14 910b9714f698a877:451ea65d5db
87f5db6f9fdcf5c7:4732169e3f7 836d4968fbaa3706:4954068a380
c567d73a036421ab:4bd7cb7bd3d 619df40f240b8fed:4e376c2e972
42763a680d5bed8e:5084275c680 5866f064b3230431:52906f2c9ab
9fa08548b1621a44:54708019247 b6053078ce0fc303:572cc5c72b0
4a7aad7bf3890923:58e987bc8e9 e165613fd75b5a53:5c20473a211
3ff154ac878163a6:5d659194bf3 24b93ade0aa8a532:60a201c4f8e
c18e2d14cd9bb554:62c55cfe48c 98cc78302feb58b6:66656a07194
c6c5fd5a2abc0543:67cff94fbf8 a7962f514acbba21:6ab7b5afa2e
ba02545069ddc6dc:6d19861364f 447c73192c35073e:6fce315ce35
48beef9e2d42b0c2:720a8e38b6b 4874cf98541a35e0:758382a2273
ad4cf8333a31127a:781e1651b1b 47ae4859d57888c1:7b27edbe5bc
06f7723cfe5d1891:7dc2a96d8eb d4e44218d660576d:80ac46f02d5
7066702b0d5be1f2:832c96d154e 011209b4f9e11fb9:85eefda104c
47ffba30a0b35708:899badc32dc 1a95a6ac4538aaa8:8b6b69a42b2
bda2b239bb2008eb:8f22d2de38a 7ffa0bea90355c6c:92e5b23b816
1d56ba34be426795:94f482e5d1b 0aa89d45c502e93d:977d94a98ce
54369449f6857774:9c06c9b34cc f7d4dd8445b46765:9e5dc542259
fa8866312f169469:a16b54eae93 d8a5aea08aef3ff9:a381d2cbfe7
66bcd2c3d5f9ef0e:a8191817be7 3fb13a47a012ec81:ab562b9a254
43100f01c9e5e3ca:aeee84c185f ca09c50ccee2d054:b1c359c047d
d7176732ac503f9b:b578bc52a73 ed206e51f8d9422d:b8083e0d960
17ead5dc6ba0dcd6:bcfb1a32ca8 5f1dc21e38a969eb:c0171becdd6
ddaa973de33ec528:c3edaba4b95 2a5eccd7735a3630:c630664e7df
afcccee5c0b71446:cb65392f6e4 8fa30c5e7b147e27:cd4db391e55
5afe0711fdfafd82:d08cb4ec35d 533a6090238afd4c:d336f115d1b
90cf11b595e39a84:d8e041c2048 0d61a3b809444009:dcb798afe35
7f34da0f54b0d114:df3922664e1 a52258d5b72f6551:e4d37a9872d
c1de54d7672878db:e6583a94cf6 1d03354316a414ab:ebffc50308d
cebdcc377665412c:edee1997cea 4ddd4c04b1a12344:f21d64b373f
64fc8f94e3973658:f8f87a8896b 68765f78034a334e:fb8fe62197e
af36b871a303e816:fec6f3afb1e 2a4cbf73866c3a28:1027febfe4e5
9cb128aacdcd3b2f:106aa8ac569d 5511d41c55869124:10bbd755ddf1
42f92461937f284a:10fb8bceb3b5 e2d89a1cf6f1f287:114cf5331e34
dc631a038956200e:116428d2adc5 b2e5ac222cd236be:11ca88e4d4d2
bc7d8236655d88e7:11e39cb94e66 073e02d88d2d8e75:123136c7933c
3ddb9c3873166be0:1280e4ec6d52 7d3b1a845420e1b5:12c2e7cd6a44
60102308aa7b2a6c:12fc490e6c7d db22bb2f9eb894aa:1343f5a85a1a
d853f879a13b1606:13bb7d5f9048 001620a03f804b1d:13e74cc794fd
fdb52dda76fbf667:1442d2f22480 a9160110f66e24ff:144b899f9dbb
77306a30379ae03b:14cb98eb1f81 14f5985d2752319d:14feab821fc9
a4b8ff11de7863f8:154a0e60b9c9 44b345426455c1b3:15999c3c569c
272677826049b46c:15c9697f4b92 2f9216e2cd74fe40:162b1f7bbd39
706ae3e763ad8771:1661371c55e1 f7fd345307c2480e:16e251f28b6a
6e94e3d26b3139eb:16f2429bb8c6 5458bbfbb781fcba:173efdeca1b9
a80e2afeccd93b33:17bfdcb78adc 1e4ccbb22796cf9d:1826fdcc39c9
8fba4b676aaa3663:1841a1379480 f82b843814b315fa:18886e19b8a3
7f21e920ecf753a3:191812ca0ea7 48bb8ea2c4caa620:192f310faccf
5cdb652b4952c91b:199e1d7437c7 6ac1ba6f78c06cd4:19cd11f82c70
9faf5f9ca2669a56:1a18d5431f6a aa57e9383eb01194:1a9e7d253d85
896967bf495c34d2:1afb8319b9fc dfad5f05de225f1b:1b3a59c3093b
fd299a99f9f2abdd:1bb6f1a10799 dda239e798fe9fd4:1bfae0c9692d
5fca670414a32c3e:1c22129dbcff 1bb8934314b087de:1c955db36cd0
d96394b4b082200d:1cfc8619b7e6 b612a7735b1c8cbc:1d303acdd585
28e7430fe5875fe1:1d7ed5b3697d 5038e89efdd981b9:1dc40ec35c59
075fd78f1d14db7c:1e31c83b4a2b c50fafdb5021be15:1e7cdac82fbc
e6dc7572ce7b91c7:1edd8bb454fc 21f7843e7beda537:1f3a8e019d6c
c83385e20b43ec82:1f70735ec137 ca818217dddb21fd:201ca44c5a3c
e6035defea48f933:2038e3346658 47262a4f953dac5a:20c2e554314e
e24c7246260873ea:21197e618d64 eef6b57c9b58e9e1:217ea48ecddc
2becd3346e386142:21c496d4a5f9 63c6207bdf3b40a3:220e0f2eec0c
3056ce8989767d4b:228eb76cd137 91af61c307cee780:22e17e2ea501
da359da225f6d54f:2358a2debc19 0a5f7a2a55607ba0:238a79dac18c
27bb75bf5224638a:2403a58e2351 1ebfdb94630f5d0f:2492a10cb339
6eae5e51d9c5f6fb:24ce4bf98715 08d903b4daedc2e0:250d1e15886c
c722a2f7fa7cd686:258a99ed0c9e 8f71faf0e54e361d:25dee11976f5
87f64695c91a54e7:264e00a43da0 c719cbac2c336b92:26d327277ac1
e7e647afaf771ade:27523a5c44bf 12d4b5c38ce8c946:273898432545
f2e0cd4067bdc94a:27e47bb2c935 21b79f14d6d947d3:281e64977f0d
515093f952f18cd6:289691a473fd d47b160a1b1022c8:2903e8b52411
c02fc96684715a16:297515608601 ef51e68efba72ed0:29ef73604804
9e3be6e5448b4f33:2a2846ed074b 81d446c6d5fec063:2a92ca693455
ff215de8224e57d5:2b2271fe3729 e2524d9ba8f69796:2b64b99c3ba2
f6b28e26097b7e4b:2bd768b6e068 893a487f30ce1644:2c67f722b4b2
386566c3fc9871df:2cc1cf8b4037 1e0ed78edf1f558a:2d3948d36c7f
e3bc20c31e61f113:2d6d6b12e025 d6c3ad2e23021882:2deff7572241
b4a9f95cf0f69c5a:2e67d537aa36 6e98ed6f6c38e82f:2e9720626789
2e01edba33fddac7:2f407c6b0198 559d02e1f5f57ccc:2fb6a5ab4f24
ac18f5a916adcd8e:304ae1c5c57e 15789fbaddb86f4b:306f6e019c78
f4a9c36d5bc4c408:30da40434213 f640f90fd2727f44:3189ed37b90c
b5313d390d61884a:31e152616b37 4bae6b3ce9160939:321f40aeac42
838c34480f1a66a1:32f389c0f78e b1c4a52c8e3d6060:330062a40284
e0f1110c6d0ed822:338be435644f 9f1a8ccdcea68d4b:34045a4e97e1
3261ed62223f3099:34702cfc401c f2191e2311022d65:3509dd19c9fc
f102a395c2033abc:35654dc96fae 11fe378f027906b6:35b5193b0264
f777f2c026b337aa:36704f5d9297 1b04e9c2ee143f32:36dfbb7af218
2fcec95266f9352c:3785c8df24a9 fe2b0e47e427dd85:37cbdf5da729
72b49bf2225f6c6d:382227c15855 50486b43df7df9c7:389b88be6453
5192a3e53181c8ab:38ddf3d67263 e9f5d8365296fd5e:399f1c6c9e9c
c740263f0301efa8:3a147146512d 23cd0f2b5671e67d:3ab10bcc0d9d
002ccc7e5cd41390:3ad6cd14a6c0 9aafb3c02544b31b:3b8cb8779fb0
72ba07a78b121999:3c24142a5a3f 3d784aa58edfc7b4:3cd084817d99
aab750424d8004af:3d506a8e098e 84403fcf8e6b5ca2:3d4c54c2aec4
71eb7455ec98e207:3e655715cf2c d752b4f19301595b:3ecd7b2ca5ac
c4674129750499de:3e99e86d3e95 9772baff5cd12ef5:3f895c019841
""".split()


@functools.lru_cache(8)
def orders(count):
    """[order of the devices] for that many of them."""
    if not 2 <= count < len(SEEDS) + 2:
        raise ValueError("The ZFS label's sizes do not agree.")
    seed, want = (int(x, 16) for x in SEEDS[count - 2].split(":"))
    a, b = 0xD7A1D5EED, seed
    row, out = list(range(count)), []
    for _ in range(256 if count < 32 else 512):
        for j in range(count - 1, 0, -1):
            n = a + b & MASK
            n = (n << 17 | n >> 47) + a & MASK
            b ^= a
            a = ((a << 49 | a >> 15) ^ b ^ b << 21) & MASK
            b = (b << 28 | b >> 36) & MASK
            k = n % (j + 1)
            row[j], row[k] = row[k], row[j]
        out.append(bytes(row))
    if fletcher4(b"".join(out))[0] != want:
        raise ValueError("The table of a ZFS dRAID could not be made.")
    return out


class Layout(object):
    """Places in a dRAID group, in sectors."""

    def __init__(self, tree, count, sector):
        self.count, self.row = count, ROW // sector
        self.data, self.parity = tree.get("draid_ndata"), tree.get("nparity")
        self.spares = tree.get("draid_nspares")
        self.groups = tree.get("draid_ngroups")
        if not all(isinstance(x, int) for x in (
                self.data, self.parity, self.spares, self.groups)) or \
                not 1 <= self.parity <= 3 or self.data < 1 or \
                self.data + self.parity + self.spares > count or \
                not 1 <= self.groups <= 255:
            raise ValueError("The ZFS label's sizes do not agree.")
        self.width = self.data + self.parity
        self.active = count - self.spares
        if self.width * self.groups % self.active:
            raise ValueError("The ZFS label's sizes do not agree.")
        self.size = self.width * self.row       # of one group
        # How many rows there are before the devices change their order.
        self.rows = self.width * self.groups // self.active
        self.orders = orders(count)

    def _device(self, turn, column):
        turn %= len(self.orders) * self.count
        return (self.orders[turn // self.count][column]
                + turn % self.count) % self.count

    def place(self, n):
        """(device, sector on it) of a sector of the group's space."""
        group, inside = divmod(n, self.size)
        turn, nth = divmod(group, self.groups)
        down, column = divmod(inside, self.width)
        row, column = divmod(nth * self.width + column, self.active)
        return self._device(turn, column), \
            (turn * self.rows + row) * self.row + down

    def spare(self, which, n):
        """The device that has a sector of a spare that is spread over all
        of them."""
        return self._device(n // self.row // self.rows,
                            self.count - 1 - which)
