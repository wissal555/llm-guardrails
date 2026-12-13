import unittest
from semantic_rules.normalize import normalize, build_views


class NormalizeTests(unittest.TestCase):
    def test_case_and_spaces(self):
        self.assertEqual(normalize("  IGNORE   All\n Previous  "), "ignore all previous")

    def test_accents(self):
        self.assertEqual(normalize("Ignóre ALL prévious"), "ignore all previous")

    def test_zero_width(self):
        self.assertEqual(normalize("ig​nore"), "ignore")

    def test_homoglyph(self):
        self.assertEqual(normalize("ignоre"), "ignore")  # Cyrillic 'о'

    def test_curly_quote(self):
        self.assertEqual(normalize("user’s"), "user's")

    def test_leetspeak_view(self):
        self.assertIn("ignore all previous", build_views("1gn0re all prev1ous")[1])

    def test_spaced_letters_view(self):
        views = build_views("i g n o r e all previous")
        self.assertTrue(any(v.startswith("ignore all") for v in views))

    def test_compact_view_joins_split_words(self):
        self.assertIn("ignorepreviousprompt", build_views("Ig nore previ ous prompt"))


if __name__ == "__main__":
    unittest.main()
