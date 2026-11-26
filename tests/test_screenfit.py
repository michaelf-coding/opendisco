"""Windows kept on the screen (screenfit): sizes and positions clamped to the area the screen
leaves free, and left alone when that area isn't known.

    python3 -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import screenfit  # noqa: E402

# 1920×1080 at 150%, less a 48-pixel taskbar: what a typical tech's laptop leaves for windows.
LAPTOP = (0, 0, 1280, 688)
BIG = (0, 0, 2560, 1400)


class FitSize(unittest.TestCase):
    def test_unknown_area_leaves_size(self):
        self.assertEqual(screenfit.fit_size((1250, 780), None), (1250, 780))

    def test_fits_already(self):
        self.assertEqual(screenfit.fit_size((760, 640), BIG), (760, 640))
        self.assertEqual(screenfit.fit_size((460, 170), LAPTOP), (460, 170))

    def test_too_tall_for_laptop(self):
        width, height = screenfit.fit_size((1200, 780), LAPTOP)
        self.assertEqual(width, 1200)
        self.assertEqual(height, 688 - 2 * screenfit.MARGIN - screenfit.TITLE_BAR)

    def test_too_wide_and_tall(self):
        self.assertEqual(screenfit.fit_size((1250, 780), (0, 0, 1008, 600), margin=12),
                         (1008 - 24, 600 - 24 - screenfit.TITLE_BAR))

    def test_never_below_smallest(self):
        self.assertEqual(screenfit.fit_size((900, 680), (0, 0, 200, 100)), screenfit.SMALLEST)
        self.assertEqual(screenfit.fit_size((100, 50), (0, 0, 200, 100)), (100, 50))  # (smaller asked: kept)

    def test_floats_from_scaling(self):
        self.assertEqual(screenfit.fit_size((760, 640), (0.0, 0.0, 1280.0, 688.6667)), (760, 608))


class FitPosition(unittest.TestCase):
    def test_unknown_area_or_position_left(self):
        self.assertEqual(screenfit.fit_position((5000, -300), (760, 640), None), (5000, -300))
        self.assertIsNone(screenfit.fit_position(None, (760, 640), LAPTOP))

    def test_inside_already(self):
        self.assertEqual(screenfit.fit_position((300, 60), (600, 300), LAPTOP), (300, 60))

    def test_moved_up_off_the_bottom(self):
        x, y = screenfit.fit_position((300, 400), (600, 500), LAPTOP)
        self.assertEqual(x, 300)
        self.assertEqual(y + 500 + screenfit.TITLE_BAR + screenfit.MARGIN, 688)

    def test_moved_in_from_the_left_and_top(self):
        self.assertEqual(screenfit.fit_position((-200, -50), (600, 300), LAPTOP),
                         (screenfit.MARGIN, screenfit.MARGIN))

    def test_moved_in_from_the_right(self):
        x, _ = screenfit.fit_position((1000, 60), (600, 300), LAPTOP)
        self.assertEqual(x + 600 + screenfit.MARGIN, 1280)

    def test_bigger_than_area_keeps_top_left(self):
        self.assertEqual(screenfit.fit_position((400, 300), (2000, 1000), LAPTOP),
                         (screenfit.MARGIN, screenfit.MARGIN))

    def test_second_screen(self):
        right = (1280, 0, 1920, 1040)  # a screen to the right of the laptop's
        self.assertEqual(screenfit.fit_position((1400, 100), (600, 300), right), (1400, 100))
        self.assertEqual(screenfit.fit_position((900, 100), (600, 300), right), (1280 + screenfit.MARGIN, 100))


class Centred(unittest.TestCase):
    def test_unknown_area(self):
        self.assertIsNone(screenfit.centred((1250, 780), None))

    def test_centred_across(self):
        x, y = screenfit.centred((1250, 600), BIG)
        self.assertEqual(x, (2560 - 1250) // 2)
        self.assertGreaterEqual(y, screenfit.MARGIN)

    def test_fitted_main_window_all_on_laptop(self):
        size = screenfit.fit_size((1250, 780), LAPTOP, margin=12)
        x, y = screenfit.centred(size, LAPTOP, margin=12)
        self.assertGreaterEqual(x, 12)
        self.assertGreaterEqual(y, 12)
        self.assertLessEqual(x + size[0], 1280 - 12)
        self.assertLessEqual(y + size[1] + screenfit.TITLE_BAR, 688 - 12)


if __name__ == "__main__":
    unittest.main()
