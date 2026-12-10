"""Unit tests for Suspicious File Analyzer — run with: python3 -m unittest -v"""
import os
import tempfile
import unittest

from file_analyzer import analyze_file, shannon_entropy


def make_file(name: str, content: bytes) -> str:
    fd, path = tempfile.mkstemp(suffix="_" + name)
    with os.fdopen(fd, "wb") as f:
        f.write(content)
    # rename so the file carries the exact name/extension under test
    real = os.path.join(tempfile.gettempdir(), "sfa_test_" + name)
    os.replace(path, real)
    return real


class TestAnalyzeFile(unittest.TestCase):
    def test_plain_text_is_green(self):
        p = make_file("note.txt", b"hello, this is a normal text about gardening")
        try:
            r = analyze_file(p)
            self.assertTrue(r["verdict"].startswith("GREEN"))
            self.assertEqual(r["risk"], 0)
        finally:
            os.unlink(p)

    def test_disguised_exe_is_red(self):
        p = make_file("photo.jpg", b"MZ" + b"A" * 50 + b" powershell downloadstring http://evil.example")
        try:
            r = analyze_file(p)
            self.assertTrue(r["verdict"].startswith("RED"))
            self.assertGreaterEqual(r["risk"], 50)
        finally:
            os.unlink(p)

    def test_real_elf_file_is_not_flagged_as_disguised(self):
        p = make_file("program.elf", b"\x7fELF" + b"\x02\x01\x01" + b"B" * 60)
        try:
            r = analyze_file(p)
            self.assertFalse(any("disguised" in n for n in r["notes"]))
        finally:
            os.unlink(p)

    def test_double_extension_is_red(self):
        p = make_file("invoice.pdf.exe", b"MZ" + b"C" * 40)
        try:
            r = analyze_file(p)
            self.assertTrue(any("Double extension" in n for n in r["notes"]))
        finally:
            os.unlink(p)

    def test_entropy_bounds(self):
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertLess(shannon_entropy(b"aaaaaa"), 1.0)
        self.assertGreater(shannon_entropy(bytes(range(256))), 7.0)


if __name__ == "__main__":
    unittest.main()
