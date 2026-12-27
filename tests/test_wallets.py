"""Seed phrases, addresses and wallet files (engine/wallets.py), against the
published BIP-39 vectors and addresses whose owners published them."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import wallets  # noqa: E402

# From the BIP-39 test vectors.
TWELVE = ("legal winner thank year wave sausage worth useful legal winner "
          "thank yellow")
TWENTY_FOUR = ("void come effort suffer camp survey warrior heavy shoot "
               "primary clutch crush open amazing screen patrol group space "
               "point ten exist slush involve unfold")
SHORT = "scheme spot photo card baby mountain device kick cradle pact join borrow"
GENESIS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
WIF = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
SEGWIT = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"


def phrases(data):
    return [h["phrase"] for h in wallets.find_mnemonics(data) if h["valid"]]


class Phrases(unittest.TestCase):
    def test_the_word_list_is_the_published_one(self):
        self.assertEqual(
            wallets.wordlist_status()["sha256"],
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda")

    def test_ways_of_writing_a_phrase_down(self):
        words = TWENTY_FOUR.split()
        for how, text in (
                ("one line", TWENTY_FOUR),
                ("one word to a line, with words of three letters",
                 "\n".join(words)),
                ("Windows line ends", "\r\n".join(words)),
                ("numbered", "\n".join("%d. %s" % (i + 1, w)
                                       for i, w in enumerate(words))),
                ("columns", "    ".join("%2d)  %s" % (i + 1, w)
                                        for i, w in enumerate(words))),
                ("a list in JSON", json.dumps(words)),
                ("capitals", TWENTY_FOUR.upper())):
            for coding in ("utf-8", "utf-16-le", "utf-16-be", "utf-16"):
                for lead in (b"", b"\x01\x02\x03"):
                    with self.subTest(how=how, coding=coding, lead=lead):
                        self.assertIn(TWENTY_FOUR, phrases(
                            lead + text.encode(coding)))

    def test_the_position_is_the_one_in_the_file(self):
        for coding, step in (("latin-1", 1), ("utf-16-le", 2),
                             ("utf-16-be", 2)):
            for lead in (b"\0\xff" * 50 + b"\x01", b"\x81" * 60):
                text = "Kept   safe,\r\n\r\n   see: %s\r\n" % TWELVE
                data = lead + text.encode(coding)
                hit, = [h for h in wallets.find_mnemonics(data)
                        if h["phrase"] == TWELVE]
                at = hit["offset"]
                # The letter itself, which is the second byte of a character
                # stored high byte first.
                self.assertEqual(at, len(lead) + text.index("legal") * step
                                 + (coding == "utf-16-be"))
                self.assertEqual(data[at:][:9 * step][::step], b"legal win")

    def test_list_words_before_a_phrase_do_not_hide_it(self):
        # "wallet", "seed", "phrase" and others are on the list, and some
        # stretch that starts with them passes the check by chance.
        import itertools
        hidden = 0
        for before in itertools.product(
                ("wallet", "secret", "seed", "phrase", "word", "my"),
                repeat=3):
            data = (" ".join(before) + ": " + TWELVE).encode()
            got = [h for h in wallets.find_mnemonics(data) if h["valid"]]
            self.assertIn(TWELVE, [h["phrase"] for h in got])
            if len(got) > 1:
                hidden += 1
                self.assertTrue(all(h["shares_words_with"] for h in got))
        self.assertGreater(hidden, 10)

    def test_words_of_a_program_are_told_apart(self):
        words = TWELVE.split()
        for text, uneven in ((TWELVE, False), (", ".join(words), False),
                             (" ".join(words[:6]) + "\n"
                              + " ".join(words[6:]), False),
                             (" ".join("%d. %s" % (i + 1, w)
                                       for i, w in enumerate(words)), False),
                             (".".join(words[:6]) + ': "'
                              + "-".join(words[6:]), True)):
            hit, = [h for h in wallets.find_mnemonics(text.encode())
                    if h["valid"]]
            self.assertEqual(hit["uneven"], uneven, text)

    def test_several_phrases_in_one_file(self):
        many = [TWELVE, SHORT, TWENTY_FOUR] * 3
        self.assertEqual(phrases("\n".join(many).encode()), many)

    def test_the_word_list_itself_is_not_a_phrase(self):
        for order in (1, -1):
            data = "\n".join(wallets.BIP39_WORDS[::order]).encode()
            for part in (data, b" ".join(data.split()[100:140])):
                if order == 1:
                    self.assertEqual(phrases(part), [])

    def test_words_that_are_part_of_longer_ones(self):
        glued = TWELVE.replace("yellow", "yellowish")
        self.assertEqual(phrases(glued.encode()), [])
        self.assertEqual(phrases(("il" + TWELVE).encode()), [])

    def test_a_wrong_word_is_a_near_miss(self):
        data = TWELVE.replace("yellow", "zoo").encode()
        got = wallets.find_mnemonics(data)
        self.assertEqual([(h["valid"], h["words"]) for h in got],
                         [(False, 12)])


class Addresses(unittest.TestCase):
    def test_kinds_and_positions(self):
        for coding, step in (("latin-1", 1), ("utf-16-le", 2)):
            text = "pay %s or %s, key %s." % (GENESIS, SEGWIT, WIF)
            data = b"\x80" * 7 + text.encode(coding)
            got = {h["value"]: h for h in wallets.find_addresses(data)}
            self.assertEqual(set(got), {GENESIS, SEGWIT, WIF})
            self.assertTrue(got[WIF]["secret"])
            for value, hit in got.items():
                self.assertEqual(hit["offset"], 7 + text.index(value) * step)

    def test_a_wrong_letter_is_no_address(self):
        self.assertEqual(wallets.find_addresses(
            GENESIS.replace("P1e", "P2e").encode()), [])

    def test_what_the_case_keeps(self):
        key, = wallets.find_addresses(WIF.encode())
        kept = json.dumps(wallets.for_case(dict(key, entry={"n": 1})))
        self.assertNotIn(WIF[4:20], kept)
        phrase, = wallets.find_mnemonics(TWELVE.encode())
        self.assertNotIn("sausage", json.dumps(wallets.for_case(phrase)))


class Files(unittest.TestCase):
    BDB = b"\0" * 12 + b"\x62\x31\x05\0" + b"\0" * 4096

    def test_berkeley_db_alone_is_not_a_wallet(self):
        self.assertIsNone(wallets.identify_wallet("Packages", self.BDB))
        self.assertIsNone(wallets.identify_wallet("wallet.dat", self.BDB))
        core = self.BDB + b"\x0aminversion..\x04pool..\x07keymeta"
        self.assertEqual(wallets.identify_wallet("old.bak", core)[0],
                         "Bitcoin Core wallet")

    def test_sqlite(self):
        head = b"SQLite format 3\0" + b"\0" * 52
        self.assertIsNone(wallets.identify_wallet(
            "wallet.db", head + b"\0" * 400))
        self.assertEqual(wallets.identify_wallet(
            "x", head + b"\xf9\xbe\xb4\xd9" + b"\0" * 400)[0],
            "Bitcoin Core wallet")

    def test_json(self):
        same = wallets.identify_wallet
        self.assertIsNone(same("package.json", json.dumps(
            {"dependencies": {"crypto": "1"}, "crypto": False}).encode()))
        self.assertIsNone(same("a.json", b'["seed_version", "crypto"'))
        store = {"version": 3, "address": "00" * 20, "crypto": {
            "cipher": "aes-128-ctr", "ciphertext": "00", "kdf": "scrypt"}}
        for data in (json.dumps(store), json.dumps(store, indent=8)):
            self.assertEqual(same("UTC--x", data.encode())[0],
                             "Ethereum keystore")
        self.assertEqual(same("default_wallet", json.dumps(
            {"history": {"a" * 64: 1} , "pad": "x" * 900, "seed_version": 17,
             "wallet_type": "standard"}).encode() + b',\n{"op": "add"}')[0],
            "Electrum wallet")


if __name__ == "__main__":
    unittest.main()
