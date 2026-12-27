import hashlib
import json
import re

from .bip39_words import WORDS as BIP39_WORDS

BIP39_INDEX = {w: i for i, w in enumerate(BIP39_WORDS)}
VALID_LENGTHS = (12, 15, 18, 21, 24)

def wordlist_status():
    ws = BIP39_WORDS
    prefixes = [w[:4] for w in ws]
    problems = []
    if len(ws) != 2048:
        problems.append("%d words, expected 2048" % len(ws))
    if len(set(ws)) != len(ws):
        problems.append("duplicate words")
    if ws != sorted(ws):
        problems.append("not in alphabetical order")
    if not all(w.isascii() and w.islower() and w.isalpha() for w in ws):
        problems.append("non-alphabetic or non-lowercase entries")
    if not all(3 <= len(w) <= 8 for w in ws):
        problems.append("words outside three to eight letters")
    if len(set(prefixes)) != len(prefixes):
        problems.append("two words share their first four letters")
    return {
        "words": len(ws),
        "ok": not problems,
        "problems": problems,
        "sha256": hashlib.sha256(("\n".join(ws) + "\n").encode()).hexdigest(),
        "note": ("Compare this digest with english.txt from the BIP-39 "
                 "repository. A wrong word cannot invent a phrase — the "
                 "checksum still has to pass — but it can hide one."),
    }

def mnemonic_entropy(words):
    n = len(words)
    if n not in VALID_LENGTHS:
        return None
    try:
        bits = "".join(format(BIP39_INDEX[w], "011b") for w in words)
    except KeyError:
        return None
    ent_len = n * 11 * 32 // 33
    ent_bits, check_bits = bits[:ent_len], bits[ent_len:]
    entropy = int(ent_bits, 2).to_bytes(ent_len // 8, "big")
    want = format(hashlib.sha256(entropy).digest()[0], "08b")[:len(check_bits)]
    return entropy if want == check_bits else None

_WORD = re.compile(rb"[a-z]+")
# What may stand between two words of a phrase that was written down: spaces,
# new lines, numbering, and the quotes and commas of a list in a program's
# own file.
_BETWEEN = rb"[\s\d,;:.)(\[\]|/*_#\"'-]{1,40}"
_CANDIDATE = re.compile(rb"(?<![a-z])(?:[a-z]{3,8}" + _BETWEEN
                        + rb"){11,}[a-z]{3,8}(?![a-z])")
# Text stored two bytes to a character, in either byte order.
_WIDE = re.compile(rb"\x00?(?:[\t\n\r\x20-\x7e]\x00){24,}[\t\n\r\x20-\x7e]?")
_KNOWN = {w.encode(): i for w, i in BIP39_INDEX.items()}
# More list words than this one after another are a word list, or several
# phrases one after another. In a list of any order one stretch in sixteen
# passes the check by chance, so there only whole lines are taken as phrases.
LONG_RUN = 60


def _table(chars, extra=b""):
    return bytes(1 if c in chars else 2 if c in extra else 0
                 for c in range(256))


def _spans(data, table, least):
    """(start, end) of each stretch of `data` of at least `least` bytes that
    are all of the kind that `table` marks. Most of a disk is not text, and
    this passes over it far faster than a pattern does."""
    kinds = data.translate(table)
    want = b"\1" * least
    at = kinds.find(want)
    while at >= 0:
        end = kinds.find(b"\0", at)
        if end < 0:
            end = len(kinds)
        yield at, end
        at = kinds.find(want, end)


_PLAIN = b"\t\n\r" + bytes(range(0x20, 0x7f))
_IS_PLAIN = _table(_PLAIN, b"\0")
_IS_PHRASE = _table(b"abcdefghijklmnopqrstuvwxyz0123456789 \t\n\r\f\v"
                    b",;:.)([]|/*_#\"'-")
# Twelve words of three letters, with one character between each two.
_LEAST_PHRASE = 47


def views(data):
    """(text, start, step) for each way `data` may hold text: character i of
    `text` is at byte start + i * step of `data`. A caller that looks for
    more than one thing passes the list of them as `seen`."""
    yield data, 0, 1
    at = data.translate(_IS_PLAIN).find(b"\1\2" * 24)
    for m in _WIDE.finditer(data, max(0, at - 1)) if at >= 0 else ():
        got = m.group()
        lead = 1 if got[:1] == b"\0" else 0
        yield got[lead::2], m.start() + lead, 2


def _runs(text):
    """Words of the list with nothing else between them: [(position, word,
    whether a line starts with it, what is before it)]."""
    for m in (m for span in _spans(text, _IS_PHRASE, _LEAST_PHRASE)
              for m in _CANDIDATE.finditer(text, *span)):
        run, end = [], m.start()
        for w in _WORD.finditer(text, m.start(), m.end()):
            if w.group() in _KNOWN:
                gap = text[end:w.start()]
                run.append((w.start(), w.group().decode("ascii"),
                            not run or b"\n" in gap or b"\r" in gap,
                            b" ".join(gap.translate(None, b"0123456789")
                                      .split())))
            else:
                if len(run) >= VALID_LENGTHS[0]:
                    yield run
                run = []
            end = w.end()
        if len(run) >= VALID_LENGTHS[0]:
            yield run


def _in_list_order(words):
    at = [BIP39_INDEX[w] for w in words]
    return all(b == a + 1 for a, b in zip(at, at[1:]))


def _windows(run):
    """(first word, number of words) of each stretch whose checksum holds."""
    words = [r[1] for r in run]
    out = []
    for i in range(len(words)):
        for n in reversed(VALID_LENGTHS):
            if i + n > len(words):
                continue
            if len(words) > LONG_RUN and not (
                    run[i][2] and (i + n == len(words) or run[i + n][2])):
                continue
            if mnemonic_entropy(words[i:i + n]) is not None \
                    and not _in_list_order(words[i:i + n]):
                out.append((i, n))
    return out


def find_mnemonics(data, seen=None):
    """Every stretch of `data` that is a seed phrase by its checksum, and the
    runs of list words that hold none.

    A phrase is often written after words that are on the list themselves
    ("wallet seed phrase: ..."), and one stretch of 12 list words in 16 passes
    the check by chance. So each stretch that passes is given; one that shares
    words with another says so, since at most one of them is the phrase, and
    `uneven` marks those with different signs between the words."""
    out = []
    for text, start, step in seen or views(data):
        for run in _runs(text.lower()):
            words = [r[1] for r in run]
            found = _windows(run)
            for i, n in found:
                window = words[i:i + n]
                shared = sum(1 for j, k in found
                             if (j, k) != (i, n) and j < i + n and i < j + k)
                out.append({
                    "offset": start + run[i][0] * step,
                    "words": n,
                    "valid": True,
                    "shares_words_with": shared,
                    # Programs and web pages hold runs of list words too, with
                    # a dot here and a quote there. A phrase that somebody
                    # wrote down has the same between all its words.
                    "uneven": len({r[3] for r in run[i + 1:i + n]}) > 1,
                    "phrase": " ".join(window),
                    "redacted": "%s … %s (%d words)" % (
                        window[0], window[-1], n),
                })
            if not found:
                out.append({
                    "offset": start + run[0][0] * step,
                    "words": len(words),
                    "valid": False,
                    "phrase": " ".join(words),
                    "redacted": "%s … %s (%d words in sequence, no valid "
                                "checksum)" % (words[0], words[-1],
                                               len(words)),
                })
    return out

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_INDEX = {c: i for i, c in enumerate(B58)}

def b58check(text):
    if not text or any(c not in B58_INDEX for c in text):
        return None
    num = 0
    for c in text:
        num = num * 58 + B58_INDEX[c]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big")
    pad = len(text) - len(text.lstrip("1"))
    raw = b"\x00" * pad + raw
    if len(raw) < 5:
        return None
    body, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != checksum:
        return None
    return body

B58_VERSIONS = {
    0x00: ("Bitcoin address", "P2PKH"),
    0x05: ("Bitcoin address", "P2SH"),
    0x6F: ("Bitcoin testnet address", "P2PKH"),
    0xC4: ("Bitcoin testnet address", "P2SH"),
    0x30: ("Litecoin address", "P2PKH"),
    0x1E: ("Dogecoin address", "P2PKH"),
    0x80: ("Bitcoin private key", "WIF"),
    0xEF: ("Bitcoin testnet private key", "WIF"),
}

B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST, BECH32M_CONST = 1, 0x2BC830A3

def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk

def bech32_verify(text):
    if not (8 <= len(text) <= 90) or "1" not in text:
        return None
    if text.lower() != text and text.upper() != text:
        return None
    t = text.lower()
    pos = t.rfind("1")
    hrp, body = t[:pos], t[pos + 1:]
    if not hrp or len(body) < 6 or any(c not in B32 for c in body):
        return None
    expand = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    chk = _polymod(expand + [B32.index(c) for c in body])
    if chk == BECH32_CONST:
        return ("bech32", hrp, body[:-6])
    if chk == BECH32M_CONST:
        return ("bech32m", hrp, body[:-6])
    return None

BECH32_HRP = {"bc": "Bitcoin", "tb": "Bitcoin testnet", "ltc": "Litecoin",
              "bcrt": "Bitcoin regtest"}

_IS_B58 = _table(B58.encode())
B58_CANDIDATE = re.compile(rb"[1-9A-HJ-NP-Za-km-z]{25,60}")
BECH32_CANDIDATE = re.compile(rb"\b(?:bc|tb|ltc|bcrt)1[02-9ac-hj-np-z]{6,87}\b",
                              re.I)
ETH_CANDIDATE = re.compile(rb"\b0x[0-9a-fA-F]{40}\b")

def eth_checksum_state(addr):
    body = addr[2:]
    if body == body.lower() or body == body.upper():
        return "no checksum"
    return "unverified"

def find_addresses(data, seen=None):
    out = []
    for text, start, step in seen or views(data):
        for hit in _addresses(text):
            hit["offset"] = start + hit["offset"] * step
            out.append(hit)
    return out


def _addresses(text):
    out = []
    for m in (m for span in _spans(text, _IS_B58, 25)
              for m in B58_CANDIDATE.finditer(text, *span)):
        value = m.group().decode("ascii")
        body = b58check(value)
        if body is None:
            continue
        kind, form = B58_VERSIONS.get(body[0],
                                      ("Unrecognised Base58Check payload",
                                       "version 0x%02X" % body[0]))
        out.append({"offset": m.start(), "value": value,
                    "kind": kind, "form": form,
                    "secret": "private key" in kind.lower()})
    low = text.lower()
    for m in (BECH32_CANDIDATE.finditer(text)
              if any(p in low for p in (b"bc1", b"tb1", b"ltc1", b"bcrt1"))
              else ()):
        value = m.group().decode("ascii")
        got = bech32_verify(value)
        if not got:
            continue
        enc, hrp, _ = got
        out.append({"offset": m.start(), "value": value,
                    "kind": "%s address" % BECH32_HRP.get(hrp, hrp),
                    "form": enc, "secret": False})
    for m in ETH_CANDIDATE.finditer(text) if b"0x" in text else ():
        value = m.group().decode("ascii")
        out.append({"offset": m.start(), "value": value,
                    "kind": "Ethereum-style address",
                    "form": "20 hex bytes · %s" % eth_checksum_state(value),
                    "secret": False, "unverified": True})
    return out


def for_case(hit):
    """A result as the case keeps it: without the words of a phrase, the
    file's own entry, or a private key."""
    kept = {k: v for k, v in hit.items() if k not in ("phrase", "entry")}
    if hit.get("secret"):
        kept["value"] = "%s… (%d characters, not stored in the case)" % (
            hit["value"][:4], len(hit["value"]))
    return kept


# Record names that Bitcoin Core writes to a wallet, each after its length.
# Berkeley DB is used by many other programs, so its signature alone does not
# make a file a wallet.
_CORE_RECORDS = (b"\x0aminversion", b"\x04mkey", b"\x04ckey", b"\x03key",
                 b"\x04pool", b"\x07keymeta", b"\x07purpose", b"\x04name",
                 b"\x09bestblock", b"\x0adefaultkey", b"\x07hdchain")
# The networks Bitcoin Core writes to a SQLite wallet as its application ID.
_CORE_NETWORKS = {
    b"\xf9\xbe\xb4\xd9": "main network", b"\x0b\x11\x09\x07": "test network",
    b"\x1c\x16\x3f\x28": "test network 4", b"\x0a\x03\xcf\x40": "signet",
    b"\xfa\xbf\xb5\xda": "regression test network"}
MAX_JSON = 4 << 20


def _json_wallet(data):
    if len(data) > MAX_JSON or \
            data[:64].lstrip(b"\xef\xbb\xbf \t\r\n")[:1] != b"{":
        return None
    text = data.decode("utf-8-sig", "replace").lstrip()
    try:
        top = json.loads(text)
    except (ValueError, RecursionError):
        # Electrum adds changes to the end of its file, after the object.
        try:
            top = json.JSONDecoder().raw_decode(text)[0]
        except (ValueError, RecursionError):
            return None
    if not isinstance(top, dict):
        return None
    if "seed_version" in top and ({"wallet_type", "keystore", "accounts",
                                   "master_public_keys", "use_encryption"}
                                  & set(top)):
        return ("Electrum wallet", "JSON")
    crypto = top.get("crypto", top.get("Crypto"))
    if isinstance(crypto, dict) and "ciphertext" in crypto and "kdf" in crypto:
        return ("Ethereum keystore", "JSON, scrypt or pbkdf2")
    vault = top.get("vault")
    if isinstance(vault, str) and '"salt"' in vault and '"iv"' in vault \
            or isinstance(vault, dict) and "salt" in vault:
        return ("Browser extension vault", "JSON")
    return None


def identify_wallet(name, data):
    """(what it is, its form) when the content of `data`, the start of a
    file, is that of a wallet; None otherwise."""
    if data[12:16] in (b"\x00\x05\x31\x62", b"\x62\x31\x05\x00"):
        if sum(1 for r in _CORE_RECORDS if r in data) >= 3:
            return ("Bitcoin Core wallet", "Berkeley DB")
        return None
    if data[:16] == b"SQLite format 3\x00":
        net = _CORE_NETWORKS.get(data[68:72])
        return net and ("Bitcoin Core wallet",
                        "SQLite, descriptor era, %s" % net)
    return _json_wallet(data)
