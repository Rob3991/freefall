"""Keep the screenshot-only decoder and the Pillow exception narrowly scoped.

CVE-2026-137940 affects ImageMath, which Freefall does not need.  Neither the
test nor the runtime invokes the affected operation.
"""

import ast
import unittest
from io import BytesIO
from pathlib import Path

from PIL import Image, UnidentifiedImageError

from freefall.privacy import FrameGuard, lit_outside, lit_outside_rects

SOURCE = Path(__file__).resolve().parents[1] / "src" / "freefall"


class TestImageDecoderSafety(unittest.TestCase):
    def test_no_imagemath_in_runtime(self):
        blocked = {"ImageMath", "_imagingmath"}
        paths = sorted(SOURCE.rglob("*.py"))
        self.assertTrue(paths, "runtime source directory is missing")
        for path in paths:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                names = ()
                if isinstance(node, ast.ImportFrom):
                    names = (node.module or "").split(".")
                elif isinstance(node, ast.alias):
                    names = node.name.split(".")
                elif isinstance(node, ast.Attribute):
                    names = (node.attr,)
                elif isinstance(node, ast.Name):
                    names = (node.id,)
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    names = node.value.split(".")
                self.assertFalse(blocked.intersection(names), f"{path}:{getattr(node, 'lineno', '?')}")

    def test_screenshot_decoders_only_open_jpeg(self):
        checked = 0
        for path in SOURCE.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if not (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "Image"
                    and node.func.attr == "open"
                ):
                    continue
                checked += 1
                formats = next((kw.value for kw in node.keywords if kw.arg == "formats"), None)
                self.assertIsNotNone(formats, f"{path}:{node.lineno}")
                self.assertEqual(ast.literal_eval(formats), ["JPEG"], f"{path}:{node.lineno}")
        self.assertGreater(checked, 0, "no screenshot decoders found")

    def test_privacy_decoders_accept_jpeg_and_reject_other_formats(self):
        def encoded(fmt):
            buf = BytesIO()
            Image.new("RGB", (32, 24), "black").save(buf, fmt)
            return buf.getvalue()

        def guard(payload):
            return FrameGuard([[0, 0, 32, 24]])(payload)

        def outside(payload):
            return lit_outside(payload, (0, 0, 32, 24))

        def outside_rects(payload):
            return lit_outside_rects(payload, [[0, 0, 32, 24]])

        self.assertTrue(guard(encoded("JPEG")))
        self.assertEqual(outside(encoded("JPEG")), 0.0)
        self.assertEqual(outside_rects(encoded("JPEG")), 0.0)
        for fmt in ("PNG", "TIFF"):
            for decode in (guard, outside, outside_rects):
                with self.subTest(fmt=fmt, decode=decode.__name__):
                    with self.assertRaises(UnidentifiedImageError):
                        decode(encoded(fmt))


if __name__ == "__main__":
    unittest.main()
