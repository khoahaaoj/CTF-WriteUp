"""Recreate the 139 strokes of understand_the_flow and print the EFI input."""

from base64 import b64encode
from pathlib import Path

WIDTH, HEIGHT = 16, 91
ROOT = Path(__file__).resolve().parent


def strokes():
    """Yield (direction, fixed coordinate, start, end), inclusive at both ends."""
    for y in range(HEIGHT):
        yield "z", y, 0, WIDTH - 1
    for x in range(WIDTH):
        yield "v", x, HEIGHT - 1, 0

    left, right = 0, WIDTH - 1
    top, bottom = 0, HEIGHT - 1
    for _ in range(WIDTH // 2):
        yield "z", top, left, right
        top += 1
        yield "v", right, top, bottom
        right -= 1
        yield "z", bottom, right, left
        bottom -= 1
        yield "v", left, bottom, top
        left += 1


def efi_input():
    """Assemble the same path using the game's instruction set."""
    program = bytearray()
    labels = {}
    pc = 0

    def emit(op, *args):
        nonlocal pc
        program.extend(op.encode("ascii"))
        # Parser maps printable ASCII c to (c + 7) % 94.
        program.extend(33 + (n - 7 - 33) % 94 for n in args)
        pc += 1

    top, left, right, bottom, count = range(5)
    emit("k", top, 0)
    emit("k", left, 0)
    emit("k", right, WIDTH - 1)
    emit("k", bottom, HEIGHT - 1)

    emit("k", count, HEIGHT)
    labels["rows"] = pc
    emit("z", top, left, right)
    emit("q", top, 1)
    emit("m", count, labels["rows"])

    emit("k", top, 0)
    emit("k", count, WIDTH)
    labels["columns"] = pc
    emit("v", top, bottom, left)  # top is temporarily the column index
    emit("q", top, 1)
    emit("m", count, labels["columns"])

    emit("k", top, 0)
    emit("k", count, WIDTH // 2)
    labels["spiral"] = pc
    emit("z", top, left, right)
    emit("q", top, 1)
    emit("v", right, top, bottom)
    emit("w", right, 1)
    emit("z", bottom, right, left)
    emit("w", bottom, 1)
    emit("v", left, bottom, top)
    emit("q", left, 1)
    emit("m", count, labels["spiral"])
    emit("}")
    return b64encode(program).decode("ascii")


def paint():
    image = (ROOT / "dist" / "BOOTX64.EFI").read_bytes()
    canvas = bytearray(image[0x3800:0x3800 + WIDTH * HEIGHT])
    path = list(strokes())

    # The VM marks all starting positions before corelib draws any line.
    for i, (op, fixed, start, end) in enumerate(path):
        x, y = (start, fixed) if op == "z" else (fixed, start)
        canvas[y * WIDTH + x] ^= i & 255

    for op, fixed, start, end in path:
        step = 1 if start <= end else -1
        for pos in range(start, end + step, step):
            x, y = (pos, fixed) if op == "z" else (fixed, pos)
            j = y * WIDTH + x
            adjacent = (
                (canvas[j - 1] if x else 0)
                + (canvas[j + 1] if x + 1 < WIDTH else 0)
                + (canvas[j - WIDTH] if y else 0)
                + (canvas[j + WIDTH] if y + 1 < HEIGHT else 0)
            )
            canvas[j] ^= adjacent & 255
    return canvas


def render(canvas):
    for i in range(0, len(canvas), WIDTH):
        row = canvas[i:i + WIDTH]
        yield "".join("#" if c in b"@$&BMW" else " " for c in row).rstrip()


if __name__ == "__main__":
    print(efi_input())
    print("\n".join(render(paint())))
