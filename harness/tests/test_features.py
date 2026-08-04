import unittest

from harness.encoding import compute_digest, content_hash, recover_signer, sign_digest
from harness.features import DEFAULT_K, bucket_counts, histogram, tokenize
from eth_account import Account


class TestTokenize(unittest.TestCase):
    def test_lowercases_and_splits_on_punctuation(self):
        self.assertEqual(tokenize("Hello, WORLD! foo123"), ["hello", "world", "foo123"])

    def test_empty_text_yields_no_tokens(self):
        self.assertEqual(tokenize("   "), [])
        self.assertEqual(tokenize(""), [])


class TestBucketCounts(unittest.TestCase):
    def test_length_bucketing(self):
        # 1-3: "a", "bb", "ccc"; 4-6: "dddd", "eeeee"; 7-9: "fffffff"; 10+: "gggggggggg"
        text = "a bb ccc dddd eeeee fffffff gggggggggg"
        self.assertEqual(bucket_counts(text), [3, 2, 1, 1])

    def test_boundaries(self):
        self.assertEqual(bucket_counts("abcd"), [0, 1, 0, 0])  # length 4 -> bin 2
        self.assertEqual(bucket_counts("abcdefg"), [0, 0, 1, 0])  # length 7 -> bin 3
        self.assertEqual(bucket_counts("abcdefghij"), [0, 0, 0, 1])  # length 10 -> bin 4


class TestHistogram(unittest.TestCase):
    def assertHistogram(self, text, expected):
        hist = histogram(text)
        self.assertEqual(len(hist), DEFAULT_K)
        self.assertTrue(all(v >= 0 for v in hist))
        self.assertEqual(sum(hist), 10000, f"histogram {hist} must sum to 10000")
        if expected is not None:
            self.assertEqual(hist, expected)

    def test_single_bucket_all_mass(self):
        self.assertHistogram("a bb ccc", [10000, 0, 0, 0])

    def test_two_buckets_even_split(self):
        # "hello" (4-6) and "world" (4-6) x1 each, plus "foo bar" (1-3) x2
        self.assertHistogram("foo bar hello world", [5000, 5000, 0, 0])

    def test_exact_four_way_split(self):
        # One word per bucket -> each bin 2500.
        self.assertHistogram("a dddd fffffff gggggggggg", [2500, 2500, 2500, 2500])

    def test_largest_remainder_rounding(self):
        # Counts [1,1,1,3] -> floors [1666,1666,1666,5000] (sum 9998);
        # remainder 2 goes to the bins with the biggest fractional parts
        # (the three 1-count bins each have frac 4/6; bin 3 is exact).
        hist = histogram("a dddd fffffff gggggggggg gggggggggg gggggggggg")
        self.assertEqual(hist, [1667, 1667, 1666, 5000])
        self.assertEqual(sum(hist), 10000)

    def test_empty_text_is_all_zeros(self):
        self.assertEqual(histogram(""), [0, 0, 0, 0])
        self.assertEqual(histogram(",,, !!!"), [0, 0, 0, 0])

    def test_deterministic(self):
        text = "the quick brown fox jumps over the lazy dog"
        self.assertEqual(histogram(text), histogram(text))

    def test_long_documents_still_sum_to_10000(self):
        words = " ".join(f"w{i}" for i in range(500))
        self.assertHistogram(words, None)

    def test_k_parameterization(self):
        # counts [3,2,1,1] over 7 tokens -> floors [4285,2857,1428,1428],
        # remainder 2 -> [4286,2857,1429,1428]
        text = "a bb ccc dddd eeeee fffffff gggggggggg"
        self.assertEqual(histogram(text, 8), [4286, 2857, 1429, 1428, 0, 0, 0, 0])
        self.assertEqual(sum(histogram(text, 8)), 10000)
        self.assertEqual(sum(histogram(text, 12)), 10000)
        self.assertEqual(len(histogram(text, 12)), 12)


class TestEncoding(unittest.TestCase):
    def test_sign_and_recover_roundtrip(self):
        acct = Account.create()
        digest = compute_digest(acct.address, 0, 7, content_hash("payload text"))
        sig = sign_digest(acct.key, digest)
        self.assertEqual(recover_signer(digest, sig), acct.address)

    def test_wrong_digest_does_not_recover(self):
        acct = Account.create()
        digest = compute_digest(acct.address, 0, 7, content_hash("payload text"))
        other = compute_digest(acct.address, 0, 7, content_hash("different payload"))
        sig = sign_digest(acct.key, digest)
        self.assertNotEqual(recover_signer(other, sig), acct.address)

    def test_content_hash_is_32_bytes(self):
        h = content_hash("hello")
        self.assertEqual(len(h), 66)  # 0x + 64 hex chars
        self.assertEqual(h[:2], "0x")

    def test_digest_depends_on_all_fields(self):
        acct = Account.create()
        h = content_hash("x")
        base = compute_digest(acct.address, 0, 1, h)
        self.assertNotEqual(base, compute_digest(acct.address, 1, 1, h))
        self.assertNotEqual(base, compute_digest(acct.address, 0, 2, h))
        self.assertNotEqual(base, compute_digest(acct.address, 0, 1, content_hash("y")))


if __name__ == "__main__":
    unittest.main()
