"""Writes lemmas/Identities.antt: every polynomial identity that the proof of the group law needs.

Each entry has a name, known equations and a goal. The script looks for the multiples of the known
equations that give the goal, modulo p, and writes them into the file. Nothing has to trust the script:
the checker in lemmas/Poly.antt multiplies out again. Every variable has a weight, and every equation is
homogeneous, so only few monomials can stand in a multiple.
"""

import ast
from pathlib import Path
import sys
import time

LEMMAS = Path(__file__).resolve().parents[1] / "lemmas"
P = 2**256 - 2**224 + 2**192 + 2**96 - 1


def weight(name):
    table = {"x": 2, "y": 3, "s": 1, "m": 3, "a": 4, "b": 6, "G": 1, "B": 2, "C": 4, "n": 3, "u": 1, "v": 1}
    return table[name[0]]


def tidy(poly):
    return {k: v % P for k, v in poly.items() if v % P}


def add(f, g, c=1):
    out = dict(f)
    for k, v in g.items():
        out[k] = out.get(k, 0) + c * v
    return tidy(out)


def mul(f, g):
    out = {}
    for k, v in f.items():
        for j, w in g.items():
            key = tuple(sorted(k + j))
            out[key] = out.get(key, 0) + v * w
    return tidy(out)


def read(node):
    if isinstance(node, ast.Name):
        return {(node.id,): 1}
    if isinstance(node, ast.Constant):
        return tidy({(): node.value})
    if isinstance(node.op, ast.Add):
        return add(read(node.left), read(node.right))
    if isinstance(node.op, ast.Mult):
        return mul(read(node.left), read(node.right))
    raise ValueError("only + and * are allowed")


def side(text):
    return ast.parse(text, mode="eval").body


def text_of(node, deep=False):
    """The side as AnTT text."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Constant):
        return str(node.value)
    if isinstance(node.op, ast.Add):
        text = text_of(node.left) + " + " + text_of(node.right, isinstance(node.right, ast.BinOp) and isinstance(node.right.op, ast.Add))
        return "(" + text + ")" if deep else text
    left = text_of(node.left, isinstance(node.left, ast.BinOp) and isinstance(node.left.op, ast.Add))
    right = text_of(node.right, isinstance(node.right, ast.BinOp))
    text = left + " * " + right
    return "(" + text + ")" if deep else text


def expression(node, names):
    """The side as a term of type Expr."""
    if isinstance(node, ast.Name):
        return f"var {names.index(node.id)}"
    if isinstance(node, ast.Constant):
        return f"con {node.value}"
    word = "sum" if isinstance(node.op, ast.Add) else "prod"
    return f"{word} ({expression(node.left, names)}) ({expression(node.right, names)})"


def multiple(poly, names):
    """A multiple as a term of type Expr."""
    if not poly:
        return "con 0"
    terms = []
    for mono, c in sorted(poly.items()):
        term = f"con {c}"
        for v in mono:
            term = f"prod ({term}) (var {names.index(v)})"
        terms.append(term)
    out = terms[0]
    for term in terms[1:]:
        out = f"sum ({out}) ({term})"
    return out


def monomials(names, w):
    if w == 0:
        return [()]
    if w < 0 or not names:
        return []
    first, rest = names[0], names[1:]
    out = monomials(rest, w)
    out += [(first,) + m for m in monomials(names, w - weight(first))]
    return [tuple(sorted(m)) for m in out]


def heavy(poly):
    found = {sum(weight(v) for v in mono) for mono in poly}
    if len(found) > 1:
        raise ValueError(f"not homogeneous: {found}")
    return found.pop() if found else 0


def solve(known, goal, names):
    """Multiples c_i with goal = sum of c_i * known_i, or None."""
    top = heavy(goal)
    columns = []
    for i, f in enumerate(known):
        for mono in monomials(names, top - heavy(f)):
            columns.append((i, mono, mul({mono: 1}, f)))
    columns.sort(key=lambda c: len(c[1]))
    pivots = {}
    order = []

    def reduce(vec, combo):
        for key in order:
            c = vec.get(key)
            if c:
                pv, pc = pivots[key]
                vec = add(vec, pv, -c)
                combo = add(combo, pc, -c)
        return vec, combo

    for j, (_, _, f) in enumerate(columns):
        vec, combo = reduce(f, {j: 1})
        if vec:
            key = next(iter(vec))
            inv = pow(vec[key], P - 2, P)
            pivots[key] = ({k: v * inv % P for k, v in vec.items()}, {k: v * inv % P for k, v in combo.items()})
            order.append(key)
    vec, combo = reduce(goal, {})
    if vec:
        return None
    out = [{} for _ in known]
    for j, c in combo.items():
        i, mono, _ = columns[j]
        out[i][mono] = -c % P
    return out


def line(s, m, x1, y1, x2, y2, x3, y3):
    return [
        f"{s}*{x1} + {m} = {y1}",
        f"{s}*{x2} + {m} = {y2}",
        f"{y3} + {s}*{x3} + {m} = 0",
        f"{x1} + {x2} + {x3} = {s}*{s}",
        f"{x1}*{x2} + {x1}*{x3} + {x2}*{x3} + 2*{s}*{m} = a",
        f"{x1}*{x2}*{x3} + b = {m}*{m}",
    ]


def curve(x, y):
    return f"{y}*{y} = {x}*({x}*{x}) + a*{x} + b"


def root(G, B, C, x, y):
    return f"{x}*{x} + {B}*{x} + {C} = {G}*{y}"


def star(s, x1, y1, x2, y2):
    return f"{s}*({y1} + {y2}) = {x1}*{x1} + {x1}*{x2} + {x2}*{x2} + a"


LINE = line("s", "m", "x1", "y1", "x2", "y2", "x3", "y3")
NAMES = ["first", "second", "third", "sum", "pairs", "triple"]

slope = "s*x2 + y1 = s*x1 + y2"
W = "(x1*x1 + x1*x2 + x2*x2 + a)"
ENTRIES = []


def entry(name, known, goal):
    ENTRIES.append((name, known, goal))


# u - v times x - y.
entry("part", ["u*x1 + v*x2 = v*x1 + u*x2"], f"(u + {P - 1}*v)*x1 = (u + {P - 1}*v)*x2")
entry("squares", [curve("x1", "y1"), curve("x2", "y2"), "x1 = x2"], "(y1 + y2)*y1 + 0*y2 = 0*y1 + (y1 + y2)*y2")
entry("minus-on", [curve("x1", "y1"), "yn + y1 = 0"], curve("x1", "yn"))
# A chord meets the curve as its slope says, times x2 - x1.
entry("chord-star", [slope, curve("x1", "y1"), curve("x2", "y2")],
      f"x2*(s*(y1 + y2)) + x1*{W} = x1*(s*(y1 + y2)) + x2*{W}")
BASE = ["m + s*x1 = y1", slope, star("s", "x1", "y1", "x2", "y2"), curve("x1", "y1"),
        "x3 + x2 + x1 = s*s", "y3 + y1 + s*x3 = s*x1"]
for n, g in zip(NAMES, LINE):
    entry("make-" + n, BASE, g)
entry("line-star", LINE, star("s", "x1", "y1", "x2", "y2"))
# Two lines through the same two points are one line.
TWICE = LINE + line("sk", "mk", "x1", "y1", "x2", "y2", "xk", "yk")
entry("slope-chord", TWICE, "x2*s + x1*sk = x1*s + x2*sk")
entry("slope-tangent", TWICE, "(y1 + y2)*s + 0*sk = 0*s + (y1 + y2)*sk")
entry("one-x", TWICE + ["s = sk"], "x3 = xk")
entry("one-y", TWICE + ["s = sk"], "y3 = yk")
# The line through -P, P + Q and -Q. sn and mn are -s and -m, and yn is -y1.
MINUS = LINE + ["sn + s = 0", "mn + m = 0", "yn + y1 = 0"]
for n, g in zip(NAMES, line("sn", "mn", "x1", "yn", "x3", "y3", "x2", "y2")):
    entry("back-" + n, MINUS, g)
# The line through Q, -(P + Q) and P.
ACROSS = LINE + ["yn + y3 = 0", "yk + y1 = 0"]
for n, g in zip(NAMES, line("s", "m", "x2", "y2", "x3", "yn", "x1", "yk")):
    entry("across-" + n, ACROSS, g)
# P + Q is not P.
entry("fixed-y", LINE + ["x3 = x1", "y3 = y1"], "y1 = 0")
entry("fixed-slope", LINE + ["x3 = x1", "y1 = 0"], "3*(x1*x1) + a = 0")
entry("singular", ["y1 = 0", "3*(x1*x1) + a = 0", curve("x1", "y1")], "4*(a*a*a) + 27*(b*b) = 0")
# Two lines give a function x^2 + B x + C - G y that is 0 at P, Q, R and -(P + Q + R).
TWO = (line("s1", "m1", "x1", "y1", "x2", "y2", "x4", "y4") + line("s2", "m2", "x4", "y4", "x3", "y3", "x6", "y6")
       + ["G = s1 + s2", "B = s1*s2 + x4", "C = a + s1*m2 + s2*m1 + x4*B"])
entry("zero-P", TWO, root("G", "B", "C", "x1", "y1"))
entry("zero-Q", TWO, root("G", "B", "C", "x2", "y2"))
entry("zero-R", TWO, root("G", "B", "C", "x3", "y3"))
entry("zero-U", TWO, "x6*x6 + B*x6 + C + G*y6 = 0")
entry("zero-sum", TWO, "x1 + x2 + x3 + x6 + 2*B = G*G")
entry("along", TWO, "x1 + x2 + B = G*s1")
# The same for the other order, where P and Q are not on one of its two lines.
entry("along-chord", ["s*x1 + m = y1", "s*x2 + m = y2", root("G", "B", "C", "x1", "y1"), root("G", "B", "C", "x2", "y2")],
      "x1*(x1 + x2 + B) + x2*(G*s) = x2*(x1 + x2 + B) + x1*(G*s)")
OTHER = (line("s1", "m1", "x1", "y1", "x3", "y3", "x5", "y5") + line("s2", "m2", "x5", "y5", "x1", "y1", "x7", "y7")
         + ["G = s1 + s2", "B = s1*s2 + x5", "s*(y1 + y1) = x1*x1 + x1*x1 + x1*x1 + a"])
entry("along-tangent", OTHER, "x1*(x1 + x1 + B) + x5*(G*s) = x5*(x1 + x1 + B) + x1*(G*s)")
# Two such functions with the same zeros are equal.
SAME = [root("G", "B", "C", "x1", "y1"), root("Gk", "Bk", "Ck", "x1", "y1"), root("G", "B", "C", "x3", "y3"),
        root("Gk", "Bk", "Ck", "x3", "y3"), "x1 + x2 + B = G*s", "x1 + x2 + Bk = Gk*s", "s*x1 + m = y1"]
entry("on-line", SAME, "G*y3 + Gk*(s*x3 + m) = Gk*y3 + G*(s*x3 + m)")
entry("meets-two", ["x3*x3 + x2*x4 = (x2 + x4)*x3"], "x3*x3 + x2*x4 = x2*x3 + x3*x4")
entry("meets-y", ["y4 + s*x4 + m = 0", "y3 = s*x3 + m", "x3 = x4"], "y4 + y3 = 0")
entry("meets", line("s", "m", "x1", "y1", "x2", "y2", "x4", "y4") + ["y3 = s*x3 + m", curve("x3", "y3")],
      "x3*(x3*x3 + x2*x4) + x1*((x2 + x4)*x3) = x1*(x3*x3 + x2*x4) + x3*((x2 + x4)*x3)")
entry("equal-B", ["x1 + x2 + B = G*s", "x1 + x2 + Bk = Gk*s", "G = Gk"], "B = Bk")
entry("equal-C", [root("G", "B", "C", "x1", "y1"), root("Gk", "Bk", "Ck", "x1", "y1"), "G = Gk", "B = Bk"], "C = Ck")
entry("equal-x", ["x1 + x2 + x3 + x6 + 2*B = G*G", "x1 + x2 + x3 + x7 + 2*Bk = Gk*Gk", "G = Gk", "B = Bk"], "x6 = x7")
entry("equal-y", ["x6*x6 + B*x6 + C + G*y6 = 0", "x7*x7 + Bk*x7 + Ck + Gk*y7 = 0", "G = Gk", "B = Bk", "C = Ck", "x6 = x7"],
      "G*y6 + 0*y7 = 0*y6 + G*y7")
entry("flat", [root("G", "B", "C", "x1", "y1"), root("G", "B", "C", "x3", "y3"), "G = 0"],
      "x3*(x3 + x1 + B) + x1*0 = x1*(x3 + x1 + B) + x3*0")
entry("flat-two", ["x1 + x2 + B = G*s", "G = 0", "x3 + x1 + B = 0"], "x3 = x2")

HEAD = """-- Every polynomial identity of the group law, modulo p. Written by tests/identities.py; the multiples in it are
-- checked by Poly.

from Prim.Native.Nat use ℕ, ◌*◌, ◌+◌
from Rattle.stack_p256.specs.Defs use p
from Rattle.stack_p256.specs.Lemmas.Congruence use Same
from Rattle.stack_p256ct.specs.Lemmas.Poly use
    alike, con, ev, follows, insert, known, lefts, look, mult, none-left, norm, only, plus, prod, rights, scale,
    sum, test, times, var
from std.List use [], ◌∷◌
from std.Path use refl
"""


def main(prefix=""):
    out = [HEAD]
    for name, known, goal in ENTRIES:
        if not name.startswith(prefix):
            continue
        start = time.time()
        pairs = [[side(t.strip()) for t in e.split("=")] for e in known]
        ends = [side(t.strip()) for t in goal.split("=")]
        used = {n.id for pair in pairs + [ends] for end in pair for n in ast.walk(end) if isinstance(n, ast.Name)}
        names = sorted(used)
        polys = [add(read(l), read(r), -1) for l, r in pairs]
        target = add(read(ends[0]), read(ends[1]), -1)
        found = solve(polys, target, names)
        if found is None:
            print("NOT FOUND", name)
            continue
        rest = target
        for c, f in zip(found, polys):
            rest = add(rest, mul(c, f), -1)
        assert not rest
        size = sum(len(c) for c in found)
        print(f"{name}: {len(names)} variables, {len(target)} monomials in the goal, {size} terms in the multiples, {time.time() - start:.1f} s")
        facts = " →\n    ".join(f"Same p ({text_of(l)}) ({text_of(r)})" for l, r in pairs + [ends])
        keep = [i for i, c in enumerate(found) if c]
        hyps = " ".join(f"h{i}" for i in range(len(pairs)))
        # The checker compares goal + multiples on both sides, so the multiples go in with the other sign.
        list_ = " ∷ ".join(f"known ({multiple(add({}, found[i], -1), names)}) ({expression(pairs[i][0], names)}) ({expression(pairs[i][1], names)})" for i in keep)
        list_ = list_ + " ∷ []" if keep else "[]"
        held = "tt"
        for i in reversed(keep):
            held = f"(h{i}, {held})"
        out.append(f"""pub {name} : ({' '.join(names)} : ℕ) →
    {facts}
unfolding ev look lefts rights test norm plus mult scale insert alike times only none-left
{name} {' '.join(names)} {hyps} =
  follows p ({' ∷ '.join(names)} ∷ []) ({expression(ends[0], names)}) ({expression(ends[1], names)})
    ({list_})
    omega {held} refl
""")
    with open(LEMMAS / "Identities.antt", "w", encoding="utf-8") as f:
        f.write("\n".join(out))


if __name__ == "__main__":
    main(*sys.argv[1:])
