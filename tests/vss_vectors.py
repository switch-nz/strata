"""The shadow-copy records of a volume Windows made: every record block of
test_data/vss.raw from dfVFS (https://github.com/log2timeline/dfvfs, Apache
License 2.0, sha256 e633f0be5fb9ee9a07d44ba5223b786012ce89e9f0024f93d743568e6d052f16),
packed with LZMA, in base64. It has two snapshots."""

VOLUME_SIZE = 82771968

# (offset, size) of each record on the volume, in the order they are packed
RECORDS = [
    (0x1E00, 0x80),
    (0x7D4000, 0x4000),
    (0x7D8000, 0x4000),
    (0x7DC000, 0x4000),
    (0x7E8000, 0x4000),
    (0x17E4000, 0x4000),
    (0x17E8000, 0x4000),
    (0x17EC000, 0x4000),
    (0x17F0000, 0x4000),
    (0x2430000, 0x4000),
    (0x2434000, 0x4000),
    (0x2438000, 0x4000),
    (0x2448000, 0x4000),
    (0x244C000, 0x4000),
]

PACKED = """
/Td6WFoAAATm1rRGAgAhARwAAAAQz1jM40B/A+tdADWhvQOC78EY0/rG0j3FIM3EzDHEpJmnwkrt
xpknENFOT8oBONSmYbG/J1V/BOpI1cQZzR0GEMkllUa4qYzxa2n+N0YiKEF/WnqKlH2/ndGPJRW1
Sg6GM0nyo+XWYG7Y9kIgs3XxJkqsIFOIFi1Qz9PM4swpdRnABqe9IGeQt/kBsTTQ/kHSZLix0wu6
7cPKvZ2s4en31/YzptTOgVmPDngclrpQhhKQzOXT6hmRCwPtTO7wIKETAebQEZRfXlZOw3E6rQzr
8R5rp+HFkQqJJQmKVBQGVr1+vR8zjS7Emzomceh0covbAXkSbpDfgae8hTcYleIAzsEOUSuou05O
eLAs/QJvc4SmuS5i7T/U6otZ82poW8Fb+l/Rww47G5moRfHQs4qo7fzCXeOH8+cFYgbAFE2GjX3T
5Y91G58yW3eumnJc2EWwPzItwkA/CRlAd7AGpef63sr3xhgGJqT5vlPdDik9h1FEV4shg3uAS2s4
GNATi2c0zypvCWbBMFiYTbOtWyePGg1o9gzP2JR2FeHFWu4IKrJnOAYQBnaqiUFFUJ13YuZ8LWN4
eLrVpVrz5NX0VypVQDFEoFs/fRVRm0aqinUhyUBve7gckEf96CaUYmlAjJyduHfbK46JWcE0/o3i
BwgzjP8tEsA8kRR/VhTrgymwkP00wlRGTTEGiYqnscEn9tZ26MOb05p2SLeRx9UC1uEZvpxAXe5H
+2bMhV/wA+D1V+j4PsZjrT1c+lGzokJgf6/TEZdtl/AnJAILaBFgpg6ENmCWG9OmGE+cfJukrDGi
Rieb97WbAind6SeGwJMb6m/9gcBRU3hLuMaqwNs4GHM/PndobUWJ00QcemulbKChp+GhT3HDJs7G
lL7+bcSV3/WMZTIxzHgMgcI8L3ZWpgNdpg+rmftAdaL5AmRM8EwJBEofSPvguXCkh5hNV2q93ryz
xTtNHYpqaoHlmLnWtphoQjYiFhfgSNz25GcEaVAYNwpUc42YJPhpJWtTO5eDFvP/va5VIl99B6gW
S6iVW94jG0160GMpwOo6jf8/JpnzK4Fol7ncJZsS0ZwjhcmMCfuReDHeWd9BFbD2A1FBXKTq+KOB
yEv1EdLWgqdnvoq+fTjsAXbDNLMQyfM/MdVB5RqQi6zNlTJm8zYkiwuzC7N8muxLjbTkammy1Oul
y/hfqhPhTMdZbrX6OIaq9adBRaBQv4KIeAPZ+nJbYEbHE4Pov5VGU/BXrZepfWFl97QVbAsC4YaJ
8ZPFapWAYzNH/ytcZm0ibADi8S9UbxCOHqiduqhHzpoWXpDCfGMkXGRkGfgB6QjzpkNddWhe66KA
oNacjKHanHIAACFEB35x9C62AAGHCICBDQC9ApBIscRn+wIAAAAABFla
"""

# The sha256 of each snapshot, oldest first, as libvshadow 20260714
# reads it when these records lie on a volume whose every other sector holds
# its own offset, 64 times over, as 64-bit little-endian numbers.
SNAPSHOTS = [
    "4d435b2b53e9955b80d08afcd681dcb7c379546d0991bf7e045bb6bb593e8959",
    "79869d780ef3fa1e6a3ce9f8cdf2cb5dc3631d49eb6fde53b4734e716d43575f",
]
