#!/usr/bin/env python3
"""The identities behind the associativity of the twin's addition, as AnTT lemmas.

Writes p384/lemmas/AssocIds.antt. For three affine points P1, P2, P3 of the curve, written
(x : y : 1), L = rcb_add (rcb_add P1 P2) P3 and R = rcb_add P1 (rcb_add P2 P3) satisfy

    X_L Z_R ≡ X_R Z_L  and  Y_L Z_R ≡ Y_R Z_L   modulo p and the curve equations

(tools/assoc_identity.py checks it with Python's integers). That identity is too large for one
declaration, so it is cut in three layers, each a set of declarations that the kernel checks:

- A: each coordinate of L and R is a polynomial in x3 and y3 whose coefficients are
  polynomials in x1, y1, x2, y2: `lc_K_I_J` and `rc_K_I_J` are those coefficients (of
  x3^I y3^J in coordinate K), written out; `L-split-K` and `R-split-K` state the coordinate as
  that sum, by Ring.antt's normaliser.
- B: with the coefficients as unknowns, each cross difference, reduced by P3's curve equation,
  is a sum of x3^I y3^J times `dx_I_J` (or `dy_I_J`), a bilinear form in the coefficients
  (`cross-X`, `cross-Y`, by `ideal`).
- C: each `dx_I_J` and `dy_I_J` is 0 modulo p and the curve equations of P1 and P2
  (`dx-zero-I-J`, `dy-zero-I-J`), by RingCurve.antt's normaliser, which reduces y1² and y2² as
  it goes, so that no cofactor is written.

The coefficients are computed here over GF(p) from this script's transliteration of the RCB
chains (curve_identities.py's); AnTT checks every statement, so a wrong polynomial is refused.

    python3 -I tools/assoc_identities.py            # writes the file
    python3 -I tools/assoc_identities.py --check    # exits 1 if it differs
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import curve_identities as ci  # noqa: E402
from curve_identities import A, B, PRIME, Poly, VARS, groebner, num, rcb_add_poly, reduce  # noqa: E402

PT = ['x1', 'y1', 'x2', 'y2']


def mono_text(names, exps):
    fs = [n for n, e in zip(names, exps) for _ in range(e)]
    return ' * '.join(fs)


def poly_text(q, names):
    """A polynomial over GF(p) in the given variables, as AnTT."""
    if not q.t:
        return '0'
    terms = []
    for k, v in sorted(q.t.items(), reverse=True):
        m = mono_text(names, k)
        if not m:
            terms.append(num(v))
        elif v == 1:
            terms.append(m)
        else:
            terms.append('%s * %s' % (num(v), m))
    return ' + '.join(terms)


def wrap(text, indent, width=110):
    return ci.wrap(text, indent, width)


def coefficients():
    """L's and R's coordinates split by the monomials of P3: {k: {(i, j): poly in x1 y1 x2 y2}}."""
    VARS[:] = ['x1', 'y1', 'x2', 'y2', 'x3', 'y3']
    x1, y1, x2, y2, x3, y3 = [Poly.var(v) for v in VARS]
    one = Poly.const(1)
    L = rcb_add_poly(rcb_add_poly((x1, y1, one), (x2, y2, one)), (x3, y3, one))
    R = rcb_add_poly((x1, y1, one), rcb_add_poly((x2, y2, one), (x3, y3, one)))

    def split(q):
        out = collections.defaultdict(dict)
        for k, v in q.t.items():
            out[(k[4], k[5])][k[:4]] = v
        return {m: dict(t) for m, t in sorted(out.items())}
    return [split(c) for c in L], [split(c) for c in R]


def as_poly4(t):
    VARS[:] = PT
    return Poly(t)


def main():
    Ls, Rs = coefficients()
    names = {}  # (side, k, (i, j)) -> name
    defs = []
    for side, parts in (('lc', Ls), ('rc', Rs)):
        for k, part in enumerate(parts):
            for (i, j), t in part.items():
                n = '%s_%d_%d_%d' % (side, k, i, j)
                names[(side, k, (i, j))] = n
                defs.append((n, as_poly4(t)))
    out = [HEADER.rstrip('\n'), '']
    out.append('-- ---- The coefficients of P3\'s monomials in the coordinates of L and R.')
    for n, q in defs:
        out.append('')
        out.append('pub %s : ℕ → ℕ → ℕ → ℕ → ℕ' % n)
        out.append('%s x1 y1 x2 y2 =' % n)
        out.append('    ' + wrap(poly_text(q, PT), '    '))

    def split_sum(side, k):
        parts = (Ls if side == 'lc' else Rs)[k]
        terms = []
        for (i, j) in parts:
            m = mono_text(['x3', 'y3'], (i, j))
            call = '%s x1 y1 x2 y2' % names[(side, k, (i, j))]
            terms.append('%s * %s' % (m, call) if m else call)
        return ' + '.join(terms)

    out.append('')
    out.append('-- ---- A: each coordinate of L and R is the sum of its coefficients times P3\'s monomials.')
    for side, which, chain in (('lc', 'L', '(rcb_add (rcb_add (x1, y1, 1) (x2, y2, 1)) (x3, y3, 1))'),
                               ('rc', 'R', '(rcb_add (x1, y1, 1) (rcb_add (x2, y2, 1) (x3, y3, 1)))')):
        for k in range(3):
            parts = (Ls if side == 'lc' else Rs)[k]
            out.append('')
            out.append('pub %s-split-%d : (x1 y1 x2 y2 x3 y3 : ℕ) →' % (which, k))
            out.append('    %s.%d %% p ≡ (%s) %% p' % (chain, k, wrap(split_sum(side, k), '      ')))
            out.append('unfolding %s' % ' '.join(names[(side, k, m)] for m in parts))
            out.append('%s-split-%d x1 y1 x2 y2 x3 y3 = ring p p-pos (reify atom) refl' % (which, k))

    # B: symbolic in the coefficients.
    coef_names = [names[key] for key in names]
    VARS[:] = ['y3', 'x3'] + coef_names
    y3, x3 = Poly.var('y3'), Poly.var('x3')

    def side_poly(side, k):
        parts = (Ls if side == 'lc' else Rs)[k]
        s = Poly()
        for (i, j) in parts:
            m = Poly.const(1)
            for _ in range(i):
                m = m * x3
            for _ in range(j):
                m = m * y3
            s = s + m * Poly.var(names[(side, k, (i, j))])
        return s
    cubic3 = x3 * x3 * x3 + Poly.const(A) * x3 + Poly.const(B)
    cv3 = y3 * y3 - cubic3
    basis = groebner([cv3])
    d_defs = []
    cross = []
    for k, tag in ((0, 'x'), (1, 'y')):
        G = side_poly('lc', k) * side_poly('rc', 2) - side_poly('rc', k) * side_poly('lc', 2)
        rem, cof = reduce(G, basis)
        groups = collections.defaultdict(Poly)
        for e, v in rem.t.items():
            key = (e[1], e[0])  # (x3 exponent, y3 exponent)
            rest = (0, 0) + e[2:]
            groups[key] = groups[key] + Poly({rest: v})
        ds = []
        for (i, j), q in sorted(groups.items()):
            n = 'd%s_%d_%d' % (tag, i, j)
            d_defs.append((n, q))
            ds.append(((i, j), n, q))
        cross.append((k, tag, G, cof[0], ds))

    def coef_text(q):
        """A polynomial in the coefficients, each a call on x1 y1 x2 y2."""
        terms = []
        for e, v in sorted(q.t.items(), reverse=True):
            fs = []
            for n, ex in zip(VARS, e):
                if n in ('x3', 'y3'):
                    fs += [n] * ex
                else:
                    fs += ['%s x1 y1 x2 y2' % n] * ex
            m = ' * '.join('(%s)' % f if ' ' in f else f for f in fs)
            if not m:
                terms.append(num(v))
            elif v == 1:
                terms.append(m)
            else:
                terms.append('%s * %s' % (num(v), m))
        return ' + '.join(terms) if terms else '0'

    out.append('')
    out.append('-- ---- B: the cross differences, reduced by P3\'s curve equation, as sums of P3\'s monomials')
    out.append('-- times bilinear forms in the coefficients.')
    for n, q in d_defs:
        out.append('')
        out.append('pub %s : ℕ → ℕ → ℕ → ℕ → ℕ' % n)
        out.append('%s x1 y1 x2 y2 =' % n)
        out.append('    ' + wrap(coef_text(q), '    '))
    for k, tag, G, c3, ds in cross:
        upper = tag.upper()
        left = '(%s) * (%s) + (p - 1) * ((%s) * (%s))' % (split_sum('lc', k), split_sum('rc', 2), split_sum('rc', k), split_sum('lc', 2))
        cs = ['%s' % (mono_text(['x3', 'y3'], ij) or '1') for ij, _, _ in ds] + ['(%s)' % coef_text(c3)]
        ks = ['%s x1 y1 x2 y2' % n for _, n, _ in ds] + ['Cv x3 y3']
        hyps = ' → '.join('%s %% p ≡ 0' % kk for kk in ks)
        hnames = ['h%d' % i for i in range(len(ks))]
        zs = '(' + ', ('.join(hnames) + ', tt' + ')' * len(hnames)
        out.append('')
        out.append('pub cross-%s : (x1 y1 x2 y2 x3 y3 : ℕ) → %s →' % (upper, wrap(hyps, '      ')))
        out.append('    (%s) %% p ≡ 0' % wrap(left, '      '))
        out.append('unfolding %s' % ' '.join(n for _, n, _ in ds))
        out.append('cross-%s x1 y1 x2 y2 x3 y3 %s =' % (upper, ' '.join(hnames)))
        out.append('    ideal (%s)' % wrap(left, '      '))
        out.append('      (%s ∷ [])' % wrap(' ∷ '.join(cs), '       '))
        out.append('      (%s ∷ [])' % wrap(' ∷ '.join(ks), '       '))
        out.append('      %s (ring p p-pos (reify atom) refl)' % zs)

    out.append('')
    out.append('-- ---- C: each bilinear form is 0 modulo p and the curve equations of P1 and P2. The sum')
    out.append('-- x1 + y1 + x2 + y2 in front makes `reify` number those atoms 0 to 3.')
    for n, q in d_defs:
        # the coefficient definitions that it uses
        used = sorted({v for e in q.t for v, ex in zip(VARS, e) if ex and v not in ('x3', 'y3')})
        out.append('')
        out.append('pub %s-zero : (x1 y1 x2 y2 : ℕ) → Cv x1 y1 %% p ≡ 0 → Cv x2 y2 %% p ≡ 0 → %s x1 y1 x2 y2 %% p ≡ 0'
                   % (n.replace('_', '-'), n))
        out.append('unfolding %s %s' % (n, ' '.join(used)))
        out.append('%s-zero x1 y1 x2 y2 h1 h2 =' % n.replace('_', '-'))
        out.append('    let s : (x1 + y1 + x2 + y2 + %s x1 y1 x2 y2) %% p ≡ (x1 + y1 + x2 + y2) %% p =' % n)
        out.append('        ring-red p p-pos a b 3 ((1, 0) ∷ (3, 2) ∷ []) (reify atom) (curve-eqn x1 y1 h1, (curve-eqn x2 y2 h2, tt)) refl in')
        out.append('    add-cancel (x1 + y1 + x2 + y2) (%s x1 y1 x2 y2) s' % n)

    out.append('')
    out.append('-- ---- The identity on the chains themselves.')
    lchain = '(rcb_add (rcb_add (x1, y1, 1) (x2, y2, 1)) (x3, y3, 1))'
    rchain = '(rcb_add (x1, y1, 1) (rcb_add (x2, y2, 1) (x3, y3, 1)))'
    args = 'x1 y1 x2 y2 x3 y3'
    for k, tag, G, c3, ds in cross:
        upper = tag.upper()
        out.append('')
        out.append('pub chain-cross-%s : (x1 y1 x2 y2 x3 y3 : ℕ) → Cv x1 y1 %% p ≡ 0 → Cv x2 y2 %% p ≡ 0 → Cv x3 y3 %% p ≡ 0 →' % upper)
        out.append('    (%s.%d * %s.2 + (p - 1) * (%s.%d * %s.2)) %% p ≡ 0' % (lchain, k, rchain, rchain, k, lchain))
        out.append('chain-cross-%s x1 y1 x2 y2 x3 y3 c1 c2 c3 =' % upper)
        out.append('    cross4 _ _ _ _ _ _ _ _ (L-split-%d %s) (R-split-2 %s) (R-split-%d %s) (L-split-2 %s)' % (k, args, args, k, args, args))
        zs = ' '.join('(%s-zero x1 y1 x2 y2 c1 c2)' % n.replace('_', '-') for _, n, _ in ds)
        out.append('      (cross-%s %s %s c3)' % (upper, args, wrap(zs, '        ')))

    text = '\n'.join(out) + '\n'
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(here, 'p384', 'lemmas', 'AssocIds.antt')
    if '--check' in sys.argv[1:]:
        with open(path, encoding='utf-8') as f:
            same = f.read() == text
        print('AssocIds.antt is %s' % ('up to date' if same else 'out of date'))
        sys.exit(0 if same else 1)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)
    print('wrote %s: %d coefficients, %d bilinear forms, %d bytes' % (path, len(defs), len(d_defs), len(text)))


HEADER = """\
-- Generated by tools/assoc_identities.py; do not edit. The identity behind associativity, for
-- three affine points (x1 : y1 : 1), (x2 : y2 : 1), (x3 : y3 : 1) of the curve: with
-- L = rcb_add (rcb_add P1 P2) P3 and R = rcb_add P1 (rcb_add P2 P3), X_L Z_R ≡ X_R Z_L and
-- Y_L Z_R ≡ Y_R Z_L modulo p and the curve equations, in three layers (the script's header
-- says how). Assoc.antt puts them together.

from Prim.Native.Nat use ℕ, ◌%◌, ◌*◌, ◌+◌, ◌-◌
from std.List use [], ◌∷◌
from std.Path use refl, ◌≡◌
from Rattle.p384spec.specs.P384 use a, b, p
from Rattle.p384spec.specs.Lemmas.Ring use atom, ring
from Rattle.p384spec.specs.Lemmas.RingCurve use ring-red
from Rattle.p384spec.specs.Lemmas.Modp use Cv, add-cancel, cross4, curve-eqn, ideal, p-pos
from Rattle.p384.specs.Rcb use rcb_add
"""


if __name__ == '__main__':
    main()
