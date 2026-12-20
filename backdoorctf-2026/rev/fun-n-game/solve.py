"""Print the moves for the three domino hands dealt after Mastermind 5245."""

HANDS = ("51 02 05 03 66 26 01", "21 13 24 15 00 04 35", "30 02 36 16 12 14 11")


def plays(ends, remaining, total, history=()):
    if not remaining:
        yield history
        return
    for i, tile in enumerate(remaining):
        for side, end in enumerate(ends):
            if end not in tile:
                continue
            outer = sum(tile) - end
            updated = list(ends)
            updated[side] = outer
            pips = total + sum(tile)
            call = pips // 5 if pips % 5 == 0 else 0
            move = ("lr"[side], f"{end}{outer}", call)
            rest = remaining[:i] + remaining[i + 1:]
            yield from plays(updated, rest, pips, history + (move,))


def hits(moves):
    return sum(call > 0 for _, _, call in moves)


def best_hand(hand):
    opening, *tiles = [tuple(map(int, tile)) for tile in hand.split()]
    return max(plays(opening, tiles, sum(opening)), key=hits)


if __name__ == "__main__":
    print("5245")
    for hand in HANDS:
        for side, tile, call in best_hand(hand):
            print(side, tile, call, sep="\n")
