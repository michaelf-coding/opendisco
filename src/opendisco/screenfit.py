"""Keeping desktop windows on the screen: a window's size and place clamped to the area the
screen leaves free for windows (the taskbar or menu bar and Dock taken off), so a short laptop
screen (1920×1080 at 150% is about 1280×690 of it) doesn't put a window's buttons, I agree
among them, under its bottom edge.

Pure arithmetic, no toga: the app finds the area (OpenDiscoApp._work_area) and these do the
rest (OpenDiscoApp._fit_size, _window_frame, _over_main). An area is (x, y, width, height) in
the units window sizes and positions are in; None, when it can't be told, leaves everything as
asked.
"""

MARGIN = 24  # kept clear round a window, each side
TITLE_BAR = 32  # a window's size is what's inside it: its title bar comes on top
SMALLEST = (320, 200)  # never fitted smaller than this, whatever the screen says


def fit_size(size, area, margin: int = MARGIN, title: int = TITLE_BAR):
    """size, made no bigger than the area leaves room for (its margin each side and the title bar)."""
    size = (int(size[0]), int(size[1]))
    if not area:
        return size
    width = max(SMALLEST[0], int(area[2]) - 2 * margin)
    height = max(SMALLEST[1], int(area[3]) - 2 * margin - title)
    return min(size[0], width), min(size[1], height)


def fit_position(position, size, area, margin: int = MARGIN, title: int = TITLE_BAR):
    """position, moved as little as it takes for a window of this size to be inside the area; one
    bigger than the area keeps its top left (title bar) on the screen."""
    if position is None or not area:
        return position
    x, y, width, height = (int(v) for v in area)
    left = max(x + margin, min(int(position[0]), x + width - margin - int(size[0])))
    top = max(y + margin, min(int(position[1]), y + height - margin - int(size[1]) - title))
    return left, top


def centred(size, area, margin: int = MARGIN, title: int = TITLE_BAR):
    """Where a window of this size sits in the area: centred across, a third of the room left above
    it (at least the margin)."""
    if not area:
        return None
    x, y, width, height = (int(v) for v in area)
    left = x + (width - int(size[0])) // 2
    top = y + max(margin, (height - int(size[1]) - title) // 3)
    return fit_position((left, top), size, area, margin, title)
