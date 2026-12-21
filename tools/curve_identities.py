#!/usr/bin/env python3
"""The polynomial identities modulo p behind the curve's laws, as AnTT lemmas.

Writes p384spec/lemmas/CurveIds.antt (the affine group law's identities, and the certificate that
x^3 - 3x + b has no root modulo p) and p384/lemmas/RcbIds.antt (the RCB formulas' identities).

Each lemma states G = 0 modulo p from hypotheses K_1 = 0, ..., K_m = 0 modulo p, and is proved
by `ideal G [c_1, ..., c_m] [K_1, ..., K_m] (hypotheses) (ring p p-pos (reify atom) refl)`:
Ring.antt's normaliser checks G = sum c_i K_i modulo p, where this script finds the cofactors
c_i by reducing G with one rewriting rule per hypothesis (a monomial of K_i by the rest of it).
A lemma with no hypothesis is an identity checked by the normaliser alone. Every expression here
carries both its AnTT text and its polynomial over GF(p); the polynomial of a twin's term is
this script's transliteration of it, so a transliteration that differs from the AnTT text makes
the normaliser refuse the lemma, never prove a false one.

    python3 -I tools/curve_identities.py            # writes both files
    python3 -I tools/curve_identities.py --check    # exits 1 if a file differs
"""
import os
import sys

PRIME = 2**384 - 2**128 - 2**96 + 2**32 - 1
B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
A = PRIME - 3

# ---- Polynomials over GF(p), in the variables of one lemma at a time.

VARS = []


class Poly:
    __slots__ = ('t',)

    def __init__(self, t=None):
        self.t = {k: v % PRIME for k, v in (t or {}).items() if v % PRIME}

    @staticmethod
    def var(name):
        e = [0] * len(VARS)
        e[VARS.index(name)] = 1
        return Poly({tuple(e): 1})

    @staticmethod
    def const(c):
        return Poly({tuple([0] * len(VARS)): c})

    def __add__(a, b):
        t = dict(a.t)
        for k, v in b.t.items():
            t[k] = (t.get(k, 0) + v) % PRIME
        return Poly(t)

    def __neg__(a):
        return Poly({k: -v for k, v in a.t.items()})

    def __sub__(a, b):
        return a + (-b)

    def __mul__(a, b):
        t = {}
        for k1, v1 in a.t.items():
            for k2, v2 in b.t.items():
                k = tuple(x + y for x, y in zip(k1, k2))
                t[k] = (t.get(k, 0) + v1 * v2) % PRIME
        return Poly(t)

    def iszero(a):
        return not a.t


def monomial(**e):
    t = [0] * len(VARS)
    for name, k in e.items():
        t[VARS.index(name)] = k
    return tuple(t)


def lead(q):
    """The leading monomial in the lexicographic order of VARS (the first variable highest)."""
    return max(q.t)


def reduce(g, basis):
    """basis: (polynomial K, combination) pairs, the combination a list of polynomials, one per
    hypothesis. Returns (remainder, cofactors) with g = remainder + sum(cof_j * hyp_j)."""
    nh = len(basis[0][1]) if basis else 0
    cof = [Poly() for _ in range(nh)]
    work = Poly(g.t)
    rest = Poly()
    while work.t:
        k = max(work.t)
        v = work.t[k]
        for K, comb in basis:
            m = lead(K)
            if all(x >= y for x, y in zip(k, m)):
                q = Poly({tuple(x - y for x, y in zip(k, m)): v * pow(K.t[m], -1, PRIME)})
                work = work - q * K
                for j in range(nh):
                    cof[j] = cof[j] + q * comb[j]
                break
        else:
            rest = rest + Poly({k: v})
            work = work - Poly({k: v})
    return rest, cof


def groebner(hyps):
    """Buchberger's completion of the hypotheses, each element with its combination of them."""
    nh = len(hyps)
    basis = []
    for j, K in enumerate(hyps):
        comb = [Poly() for _ in range(nh)]
        comb[j] = Poly.const(1)
        basis.append((K, comb))
    pairs = [(i, j) for i in range(len(basis)) for j in range(i)]
    while pairs:
        i, j = pairs.pop()
        (Ki, ci), (Kj, cj) = basis[i], basis[j]
        mi, mj = lead(Ki), lead(Kj)
        lcm = tuple(max(x, y) for x, y in zip(mi, mj))
        if all(min(x, y) == 0 for x, y in zip(mi, mj)):
            continue
        qi = Poly({tuple(x - y for x, y in zip(lcm, mi)): pow(Ki.t[mi], -1, PRIME)})
        qj = Poly({tuple(x - y for x, y in zip(lcm, mj)): pow(Kj.t[mj], -1, PRIME)})
        S = qi * Ki - qj * Kj
        comb = [qi * a - qj * b for a, b in zip(ci, cj)]
        r, c = reduce(S, basis)
        if r.t:
            comb = [a - b for a, b in zip(comb, c)]
            basis.append((r, comb))
            n = len(basis) - 1
            pairs += [(n, k) for k in range(n)]
            assert len(basis) < 40, 'completion does not end'
    return basis


# ---- Expressions: AnTT text and polynomial.

class E:
    def __init__(self, antt, poly):
        self.antt = antt
        self.poly = poly

    def __add__(a, b):
        b = lift(b)
        return E('%s + %s' % (a.antt, b.antt), a.poly + b.poly)

    def __radd__(a, b):
        return lift(b) + a

    def __mul__(a, b):
        b = lift(b)
        return E('%s * %s' % (par(a), par(b)), a.poly * b.poly)

    def __rmul__(a, b):
        return lift(b) * a

    def neg(a):
        return E('(p - 1) * %s' % par(a), -a.poly)

    def __sub__(a, b):
        return a + lift(b).neg()


def par(e):
    s = e.antt
    return s if is_atomic(s) else '(%s)' % s


def is_atomic(s):
    if s.isidentifier() or s.isdigit():
        return True
    if s.startswith('(') and s.endswith(')'):
        depth = 0
        for i, ch in enumerate(s):
            depth += ch == '('
            depth -= ch == ')'
            if depth == 0 and i < len(s) - 1:
                return False
        return True
    return False


def num(c):
    c %= PRIME
    if c < 2**64:
        return str(c)
    if PRIME - c < 2**64:
        return '(p - %d)' % (PRIME - c)
    return str(c)


def lift(x):
    if isinstance(x, E):
        return x
    return E(num(x), Poly.const(x))


def var(name):
    return E(name, Poly.var(name))


def rem(e):
    """e % p: the same polynomial."""
    return E('%s %% p' % par(e), e.poly)


def app(f, *args):
    return '%s %s' % (f, ' '.join(par(x) for x in args))


# The twin's field operations (P384.antt): fadd, fsub, fmul.
def fadd(x, y):
    return E(app('fadd', x, y), x.poly + y.poly)


def fsub(x, y):
    return E(app('fsub', x, y), x.poly - y.poly)


def fmul(x, y):
    x, y = lift(x), lift(y)
    return E(app('fmul', x, y), x.poly * y.poly)


# Modp.antt's formulas, with the inverse a variable.
def m(x):
    return E('%s %% p' % x.antt, x.poly)


def cl(x1, y1, x2, y2, i):
    return E(app('cl', x1, y1, x2, y2, i), (y2.poly - y1.poly) * i.poly)


def cx(x1, y1, x2, y2, i):
    l = cl(x1, y1, x2, y2, i).poly
    return E(app('cx', x1, y1, x2, y2, i), l * l - x1.poly - x2.poly)


def cy(x1, y1, x2, y2, i):
    l = cl(x1, y1, x2, y2, i).poly
    return E(app('cy', x1, y1, x2, y2, i), l * (x1.poly - cx(x1, y1, x2, y2, i).poly) - y1.poly)


def cw(x1, x2):
    return E(app('cw', x1, x2), x2.poly - x1.poly)


def tl(x1, y1, i):
    return E(app('tl', x1, y1, i), (Poly.const(3) * x1.poly * x1.poly + Poly.const(A)) * i.poly)


def tx(x1, y1, i):
    l = tl(x1, y1, i).poly
    return E(app('tx', x1, y1, i), l * l - Poly.const(2) * x1.poly)


def ty(x1, y1, i):
    l = tl(x1, y1, i).poly
    return E(app('ty', x1, y1, i), l * (x1.poly - tx(x1, y1, i).poly) - y1.poly)


def tw(y1):
    return E(app('tw', y1), Poly.const(2) * y1.poly)


def neg(y):
    return E(app('neg', y), -y.poly)


def cubic_poly(x):
    return x * x * x + Poly.const(A) * x + Poly.const(B)


def Cv(x, y):
    return E(app('Cv', x, y), y.poly * y.poly - cubic_poly(x.poly))


def cubic(x):
    return E(app('cubic', x), cubic_poly(x.poly))


# RCB Algorithms 4 and 6 for a = -3, as p384/specs/Rcb.antt transliterates AUCurves' chains:
# polynomials only, the AnTT text being the call of rcb_add or rcb_double itself.
def rcb_add_poly(P1, P2):
    X1, Y1, Z1 = P1
    X2, Y2, Z2 = P2
    cB = Poly.const(B)
    t0 = X1 * X2; t1 = Y1 * Y2; t2 = Z1 * Z2
    m3 = (X1 + Y1) * (X2 + Y2); t3f = m3 - (t0 + t1)
    m7 = (Y1 + Z1) * (Y2 + Z2); t4m = m7 - (t1 + t2)
    m11 = (X1 + Z1) * (X2 + Z2); xz = m11 - (t0 + t2)
    bz = cB * t2; u0 = xz - bz; u1 = u0 + u0; wv = u0 + u1; uu = t1 - wv; vv = t1 + wv
    bx = cB * xz; z3b = t2 + t2 + t2; s1 = bx - z3b - t0; s3 = s1 + s1 + s1
    x3b = t0 + t0 + t0; dd = x3b - z3b
    p1 = t4m * s3; p2 = dd * s3; p3 = vv * uu; p4 = t3f * vv; p5 = t4m * uu; p6 = t3f * dd
    return (p4 - p1, p3 + p2, p5 + p6)


def rcb_double_poly(P1):
    X1, Y1, Z1 = P1
    cB = Poly.const(B)
    t0 = X1 * X1; t1 = Y1 * Y1; t2 = Z1 * Z1; t3 = X1 * Y1 + X1 * Y1; zxz = X1 * Z1 + X1 * Z1
    y0 = cB * t2 - zxz; y2 = y0 + y0 + y0; x0 = t1 - y2; y4 = x0 * (t1 + y2); x1v = x0 * t3
    z3b = t2 + t2 + t2; w1 = cB * zxz - z3b - t0; w3 = w1 + w1 + w1
    dd = t0 + t0 + t0 - z3b; yz2 = Y1 * Z1 + Y1 * Z1
    return (x1v - yz2 * w3, y4 + dd * w3, (yz2 * t1) * Poly.const(4))


def triple(P):
    return '(%s, %s, %s)' % tuple(x.antt for x in P)


def rcb_add(P1, P2, k):
    return E('(rcb_add %s %s).%d' % (triple(P1), triple(P2), k), rcb_add_poly(tuple(x.poly for x in P1), tuple(x.poly for x in P2))[k])


def rcb_double(P1, k):
    return E('(rcb_double %s).%d' % (triple(P1), k), rcb_double_poly(tuple(x.poly for x in P1))[k])


# ---- Rendering.

def render_poly(q):
    if q.iszero():
        return '0'
    terms = []
    for k, v in sorted(q.t.items(), reverse=True):
        factors = [VARS[i] for i, e in enumerate(k) for _ in range(e)]
        if not factors:
            terms.append(num(v))
        elif v == 1:
            terms.append(' * '.join(factors))
        else:
            terms.append(' * '.join([num(v)] + factors))
    return ' + '.join(terms)


def wrap(text, indent, width=100):
    """Break a long line at ' + ' so that no line is much longer than width."""
    out, line = [], ''
    for part in text.split(' + '):
        piece = part if not line else ' + ' + part
        if line and len(indent) + len(line) + len(piece) > width:
            out.append(line + ' +')
            line = part
        else:
            line += piece
    out.append(line)
    return ('\n' + indent).join(out)


class Lemma:
    """`name`: for all binders, hyps (each `K % p ≡ 0`) imply goal.

    goal is ('zero', G) for G % p ≡ 0, or ('eq', L, R) for L % p ≡ R % p (no hypotheses)."""

    def __init__(self, name, comment, variables, binders, hyps, goal):
        self.name, self.comment, self.variables, self.binders = name, comment, variables, binders
        self.hyps, self.goal = hyps, goal


def render(lemma):
    VARS[:] = lemma.variables
    hyps = [(build(), rule) for build, rule in lemma.hyps]
    goal = lemma.goal()
    lines = ['-- ' + line for line in lemma.comment.split('\n')]
    stmt = ['%s →' % lemma.binders] + ['%s %% p ≡ 0 →' % par(K) for K, _ in hyps]
    if goal[0] == 'zero':
        stmt.append('%s %% p ≡ 0' % par(goal[1]))
    else:
        stmt.append('%s %% p ≡ %s %% p' % (par(goal[1]), par(goal[2])))
    lines.append('pub %s :' % lemma.name)
    lines.append('    ' + wrap(' '.join(stmt), '      ', 110).replace(' + ', ' + '))
    names = binder_names(lemma.binders)
    hnames = ['h%d' % (j + 1) for j in range(len(hyps))]
    head = '%s %s' % (lemma.name, ' '.join(names + hnames))
    if goal[0] == 'eq':
        assert not hyps
        assert (goal[1].poly - goal[2].poly).iszero(), lemma.name
        t = goal[2].antt
        if t.isdigit():
            lines.append('%s = ring p p-pos {t = %s} (reify atom) refl' % (head, t))
        else:
            lines.append('%s = ring p p-pos (reify atom) refl' % head)
        return '\n'.join(lines)
    G = goal[1]
    if not hyps:
        assert G.poly.iszero(), lemma.name
        lines.append('%s = ring p p-pos {t = 0} (reify atom) refl' % head)
        return '\n'.join(lines)
    basis = groebner([K.poly for K, _ in hyps])
    r, cof = reduce(G.poly, basis)
    assert r.iszero(), '%s: remainder with %d terms' % (lemma.name, len(r.t))
    check = Poly()
    for c, (K, _) in zip(cof, hyps):
        check = check + c * K.poly
    assert (check - G.poly).iszero(), lemma.name
    cs = ' ∷ '.join('(%s)' % render_poly(c) for c in cof) + ' ∷ []'
    ks = ' ∷ '.join(par(K) for K, _ in hyps) + ' ∷ []'
    zs = '(' + ', ('.join(hnames) + ', tt' + ')' * len(hnames)
    lines.append('%s =' % head)
    lines.append('    ideal %s' % wrap(par(G), '      ', 110))
    lines.append('      (%s)' % wrap(cs, '       ', 110))
    lines.append('      (%s)' % wrap(ks, '       ', 110))
    s_arg = ' {s = %s}' % G.antt if G.antt.isdigit() else ''
    lines.append('      %s (ring p p-pos%s (reify atom) refl)' % (zs, s_arg))
    return '\n'.join(lines)


def binder_names(binders):
    names = []
    for group in binders.split(')'):
        group = group.strip().lstrip('(')
        if ':' in group:
            names += group.split(':')[0].split()
    return names


# ---- The affine identities (p384spec/lemmas/CurveIds.antt).

def V(*names):
    return [var(n) for n in names]


def affine_lemmas():
    out = []
    pt = ['i', 'x2', 'y2', 'x1', 'y1']

    def chord_hyps():
        return [
            (lambda: Cv(var('x1'), var('y1')), {'y1': 2}),
            (lambda: Cv(var('x2'), var('y2')), {'y2': 2}),
            (lambda: cw(var('x1'), var('x2')) * var('i') - 1, {'i': 1, 'x2': 1}),
        ]

    def g_chord():
        x1, y1, x2, y2, i = V('x1', 'y1', 'x2', 'y2', 'i')
        return ('zero', Cv(cx(x1, y1, x2, y2, i), cy(x1, y1, x2, y2, i)))
    out.append(Lemma('chord-closed', 'The chord of two points of the curve meets it again: the sum is a point of the curve.',
                     pt, '(x1 y1 x2 y2 i : ℕ)', chord_hyps(), g_chord))

    def tangent_hyps():
        return [
            (lambda: Cv(var('x1'), var('y1')), {'y1': 2}),
            (lambda: tw(var('y1')) * var('i') - 1, {'i': 1, 'y1': 1}),
        ]

    def g_tangent():
        x1, y1, i = V('x1', 'y1', 'i')
        return ('zero', Cv(tx(x1, y1, i), ty(x1, y1, i)))
    out.append(Lemma('tangent-closed', 'So does the tangent at a point of the curve: the double is a point of the curve.',
                     ['i', 'x1', 'y1'], '(x1 y1 i : ℕ)', tangent_hyps(), g_tangent))

    def g_neg():
        x, y = V('x', 'y')
        return ('zero', Cv(x, neg(y)))
    out.append(Lemma('neg-on', '−P is a point of the curve with P.',
                     ['x', 'y'], '(x y : ℕ)', [(lambda: Cv(var('x'), var('y')), {'y': 2})], g_neg))

    out.append(Lemma('cubic-of-y0', 'A point of the curve with y ≡ 0 has x a root of the cubic.',
                     ['y', 'x'], '(x y : ℕ)', [(lambda: Cv(var('x'), var('y')), None), (lambda: var('y'), None)],
                     lambda: ('zero', cubic(var('x')))))

    out.append(Lemma('same-x', 'Two points of the curve with the same x: (y2 − y1)(y2 + y1) ≡ 0.',
                     ['y2', 'y1', 'x'], '(x y1 y2 : ℕ)', [(lambda: Cv(var('x'), var('y1')), None), (lambda: Cv(var('x'), var('y2')), None)],
                     lambda: ('zero', (var('y2') - var('y1')) * (var('y2') + var('y1')))))

    # qmul is the product modulo the cubic, at a root c.
    def g_qmul():
        c, a0, a1, a2, b0, b1, b2 = V('c', 'a0', 'a1', 'a2', 'b0', 'b1', 'b2')
        qa = c * c
        ev_a = a0 + a1 * c + a2 * qa
        ev_b = b0 + b1 * c + b2 * qa
        d3 = a1 * b2 + a2 * b1
        d4 = a2 * b2
        r0 = a0 * b0 + Poly_e(PRIME - B) * d3
        r1 = a0 * b1 + a1 * b0 + 3 * d3 + Poly_e(PRIME - B) * d4
        r2 = a0 * b2 + a1 * b1 + a2 * b0 + 3 * d4
        prod = E('qev (qmul (a0, a1, a2) (b0, b1, b2)) c', r0.poly + r1.poly * c.poly + r2.poly * c.poly * c.poly)
        return ('zero', prod - E('qev (a0, a1, a2) c * qev (b0, b1, b2) c', ev_a.poly * ev_b.poly))
    out.append(Lemma('qmul-root', 'qmul multiplies modulo the cubic: at a root c, qev (qmul A B) c ≡ qev A c · qev B c.',
                     ['c', 'a0', 'a1', 'a2', 'b0', 'b1', 'b2'], '(c a0 a1 a2 b0 b1 b2 : ℕ)',
                     [(lambda: cubic(var('c')), {'c': 3})], g_qmul))
    return out


def Poly_e(c):
    return E(num(c), Poly.const(c))


# x^p modulo the cubic, and polynomials u, v with u f + v (x^p − x) = 1 modulo p.
def pmod_mul(a, b, f):
    """Product of coefficient lists (lowest first) modulo the monic f, over GF(p)."""
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            r[i + j] = (r[i + j] + x * y) % PRIME
    return pmod(r, f)


def pmod(r, f):
    r = list(r)
    d = len(f) - 1
    while len(r) > d:
        c = r.pop()
        for k in range(d):
            r[len(r) - d + k] = (r[len(r) - d + k] - c * f[k]) % PRIME
    return r + [0] * (d - len(r))


def xp_mod(f):
    acc = [1, 0, 0]
    base = [0, 1, 0]
    e = PRIME
    while e:
        if e & 1:
            acc = pmod_mul(acc, base, f)
        base = pmod_mul(base, base, f)
        e >>= 1
    return acc


def poly_divmod(a, b):
    a = [x % PRIME for x in a]
    while a and a[-1] == 0:
        a.pop()
    q = [0] * max(len(a) - len(b) + 1, 1)
    inv = pow(b[-1], -1, PRIME)
    while len(a) >= len(b) and a:
        c = a[-1] * inv % PRIME
        k = len(a) - len(b)
        q[k] = c
        for i, y in enumerate(b):
            a[k + i] = (a[k + i] - c * y) % PRIME
        while a and a[-1] == 0:
            a.pop()
    return q, a


def padd(a, b):
    n = max(len(a), len(b))
    return [((a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0)) % PRIME for i in range(n)]


def pmul_plain(a, b):
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            r[i + j] = (r[i + j] + x * y) % PRIME
    return r


def bezout(f, g):
    """u, v with u f + v g = 1, or None."""
    r0, r1 = f[:], g[:]
    s0, s1 = [1], [0]
    t0, t1 = [0], [1]
    while any(r1):
        while r1 and r1[-1] == 0:
            r1.pop()
        q, r = poly_divmod(r0, r1)
        r0, r1 = r1, r
        s0, s1 = s1, padd(s0, [(-x) % PRIME for x in pmul_plain(q, s1)])
        t0, t1 = t1, padd(t0, [(-x) % PRIME for x in pmul_plain(q, t1)])
    while r0 and r0[-1] == 0:
        r0.pop()
    if len(r0) != 1:
        return None
    inv = pow(r0[0], -1, PRIME)
    return [x * inv % PRIME for x in s0], [x * inv % PRIME for x in t0]


def no_root_lemma():
    f = [B, A, 0, 1]  # x^3 + a x + b, lowest first
    r = xp_mod(f)
    g = padd(r, [0, PRIME - 1])
    assert bezout(f, g) is not None, 'the cubic has a root modulo p'

    def xp_minus_c():
        c = var('c')
        R = E('qev xp c', Poly.const(r[0]) + Poly.const(r[1]) * c.poly + Poly.const(r[2]) * c.poly * c.poly)
        return R + Poly_e(PRIME - 1) * c

    def hyps():
        return [(lambda: cubic(var('c')), None), (xp_minus_c, None)]
    return Lemma('xp-coprime', 'gcd(x³ + a x + b, x^p − x) = 1, so no c is a root of both: 1 is a combination of the two\n'
                 '(x^p reduced modulo the cubic is xp, which the kernel computes).',
                 ['c'], '(c : ℕ)', hyps(), lambda: ('zero', Poly_e(1))), r


def pw(c, k):
    e = Poly_e(1)
    for _ in range(k):
        e = e * c
    return e


# ---- The RCB identities (p384/lemmas/RcbIds.antt).

def rcb_lemmas():
    """The RCB formulas' identities. Every input to a chain is a variable or a product of
    variables: a constant input would let the kernel compute parts of the chain to numerals,
    which the normaliser cannot read as differences. The point at infinity is (X : Y : Z) with
    hypotheses X ≡ 0 and Z ≡ 0, which a caller instantiates with (0, Y, 0)."""
    out = []

    def P(x, y, Z):
        return (rem(x * Z), rem(y * Z), Z)

    def cv(xn, yn):
        return (lambda: Cv(var(xn), var(yn)), None)

    def inv(w, i='i'):
        return (lambda: w() * var(i) - 1, None)

    def zero_hyp(n):
        return (lambda: var(n), None)

    # Two affine points (x1 Z1 : y1 Z1 : Z1) and (x2 Z2 : y2 Z2 : Z2) with x1 ≠ x2: the chord.
    cvars = ['i', 'x2', 'y2', 'x1', 'y1', 'Z1', 'Z2']
    cb = '(x1 y1 Z1 x2 y2 Z2 i : ℕ)'

    def chord_hyps():
        return [cv('x1', 'y1'), cv('x2', 'y2'), inv(lambda: cw(var('x1'), var('x2')))]

    def S(k):
        x1, y1, Z1, x2, y2, Z2 = V('x1', 'y1', 'Z1', 'x2', 'y2', 'Z2')
        return rcb_add(P(x1, y1, Z1), P(x2, y2, Z2), k)

    def ch(e):
        x1, y1, x2, y2, i = V('x1', 'y1', 'x2', 'y2', 'i')
        return e(x1, y1, x2, y2, i)
    out.append(Lemma('chord-x', 'The sum of (x1 Z1 : y1 Z1 : Z1) and (x2 Z2 : y2 Z2 : Z2), points of the curve with x1 ≠ x2:\nX3 ≡ x Z3, where x is the chord\'s sum\'s x (i the inverse of x2 − x1).',
                     cvars, cb, chord_hyps(), lambda: ('zero', S(0) - ch(cx) * S(2))))
    out.append(Lemma('chord-y', 'And Y3 ≡ y Z3.', cvars, cb, chord_hyps(), lambda: ('zero', S(1) - ch(cy) * S(2))))

    def gz():
        x1, y1, Z1, x2, y2, Z2, i = V('x1', 'y1', 'Z1', 'x2', 'y2', 'Z2', 'i')
        w = cw(x1, x2)
        return ('zero', S(2) - Z1 * Z1 * Z2 * Z2 * w * w * w * cy(x1, y1, x2, neg(y2), i))
    out.append(Lemma('chord-z', 'And Z3 ≡ Z1² Z2² (x2 − x1)³ y\', where y\' is the y of P1 − P2, the chord\'s sum of P1 and −P2.',
                     cvars, cb, chord_hyps(), gz))

    # The same affine point twice, scaled by Z1 and by Z2, or doubled: the tangent.
    tvars = ['i', 'x1', 'y1', 'Z1', 'Z2']
    tb = '(x1 y1 Z1 Z2 i : ℕ)'

    def tangent_hyps():
        return [cv('x1', 'y1'), inv(lambda: tw(var('y1')))]

    def T(k):
        x1, y1, Z1, Z2 = V('x1', 'y1', 'Z1', 'Z2')
        return rcb_add(P(x1, y1, Z1), P(x1, y1, Z2), k)

    def D(k):
        x1, y1, Z1 = V('x1', 'y1', 'Z1')
        return rcb_double(P(x1, y1, Z1), k)

    def tg(e):
        x1, y1, i = V('x1', 'y1', 'i')
        return e(x1, y1, i)
    out.append(Lemma('twice-x', 'The sum of (x1 Z1 : y1 Z1 : Z1) and (x1 Z2 : y1 Z2 : Z2), a point of the curve: X3 ≡ x Z3,\nwhere x is the tangent\'s double\'s x (i the inverse of 2 y1).',
                     tvars, tb, tangent_hyps(), lambda: ('zero', T(0) - tg(tx) * T(2))))
    out.append(Lemma('twice-y', 'And Y3 ≡ y Z3.', tvars, tb, tangent_hyps(), lambda: ('zero', T(1) - tg(ty) * T(2))))

    def tz():
        y1, Z1, Z2 = V('y1', 'Z1', 'Z2')
        return ('zero', T(2) - 8 * Z1 * Z1 * Z2 * Z2 * y1 * y1 * y1)
    out.append(Lemma('twice-z', 'And Z3 ≡ 8 Z1² Z2² y1³.', ['x1', 'y1', 'Z1', 'Z2'], '(x1 y1 Z1 Z2 : ℕ)', [cv('x1', 'y1')], tz))
    dvars = ['i', 'x1', 'y1', 'Z1']
    db = '(x1 y1 Z1 i : ℕ)'
    out.append(Lemma('double-x', 'The double of (x1 Z1 : y1 Z1 : Z1), a point of the curve: X3 ≡ x Z3, where x is the\ntangent\'s double\'s x (i the inverse of 2 y1).',
                     dvars, db, tangent_hyps(), lambda: ('zero', D(0) - tg(tx) * D(2))))
    out.append(Lemma('double-y', 'And Y3 ≡ y Z3.', dvars, db, tangent_hyps(), lambda: ('zero', D(1) - tg(ty) * D(2))))

    def dz():
        y1, Z1 = V('y1', 'Z1')
        return ('zero', D(2) - 8 * Z1 * Z1 * Z1 * Z1 * y1 * y1 * y1)
    out.append(Lemma('double-z', 'And Z3 ≡ 8 Z1⁴ y1³.', ['x1', 'y1', 'Z1'], '(x1 y1 Z1 : ℕ)', [cv('x1', 'y1')], dz))

    # P1 and −P1: (x1 Z1 : y1 Z1 : Z1) and (x1 Z2 : y2 Z2 : Z2) with y2 ≡ −y1.
    ivars = ['i', 'y2', 'x1', 'y1', 'Z1', 'Z2']

    def inv_hyps(with_i):
        hs = [cv('x1', 'y1'), (lambda: var('y2') + var('y1'), None)]
        if with_i:
            hs.append(inv(lambda: tw(var('y1'))))
        return hs

    def N(k):
        x1, y1, y2, Z1, Z2 = V('x1', 'y1', 'y2', 'Z1', 'Z2')
        return rcb_add(P(x1, y1, Z1), P(x1, y2, Z2), k)
    out.append(Lemma('opposite-x', 'The sum of (x1 Z1 : y1 Z1 : Z1) and (x1 Z2 : y2 Z2 : Z2) with y2 ≡ −y1: X3 ≡ 0,',
                     ivars, '(x1 y1 y2 Z1 Z2 : ℕ)', inv_hyps(False), lambda: ('zero', N(0))))
    out.append(Lemma('opposite-z', 'Z3 ≡ 0,', ivars, '(x1 y1 y2 Z1 Z2 : ℕ)', inv_hyps(False), lambda: ('zero', N(2))))

    def ny():
        x1, y1, Z1, Z2, i = V('x1', 'y1', 'Z1', 'Z2', 'i')
        w = tw(y1)
        return ('zero', N(1) - Z1 * Z1 * Z2 * Z2 * w * w * w * ty(x1, y1, i))
    out.append(Lemma('opposite-y', 'and Y3 ≡ Z1² Z2² (2 y1)³ y\', where y\' is the y of 2 P1 (i the inverse of 2 y1).',
                     ivars, '(x1 y1 y2 Z1 Z2 i : ℕ)', inv_hyps(True), ny))

    # The point at infinity, (X : Y : Z) with X ≡ 0 and Z ≡ 0.
    def inf_hyps(*names):
        return [zero_hyp(n) for n in names]

    def II(k):
        X1, Y1, Z1, X2, Y2, Z2 = V('X1', 'Y1', 'Z1', 'X2', 'Y2', 'Z2')
        return rcb_add((X1, Y1, Z1), (X2, Y2, Z2), k)
    iib = '(X1 Y1 Z1 X2 Y2 Z2 : ℕ)'
    iiv = ['X1', 'Z1', 'X2', 'Z2', 'Y1', 'Y2']
    out.append(Lemma('inf-inf-x', 'The sum of two points at infinity, (X1 : Y1 : Z1) and (X2 : Y2 : Z2) with X1, Z1, X2, Z2 ≡ 0:\nX3 ≡ 0,', iiv, iib, inf_hyps('X1', 'Z1', 'X2', 'Z2'), lambda: ('zero', II(0))))
    out.append(Lemma('inf-inf-z', 'Z3 ≡ 0,', iiv, iib, inf_hyps('X1', 'Z1', 'X2', 'Z2'), lambda: ('zero', II(2))))

    def iiy():
        Y1, Y2 = V('Y1', 'Y2')
        return ('zero', II(1) - Y1 * Y1 * Y2 * Y2)
    out.append(Lemma('inf-inf-y', 'and Y3 ≡ Y1² Y2².', iiv, iib, inf_hyps('X1', 'Z1', 'X2', 'Z2'), iiy))

    def IA(k):
        X1, Y1, Z1, x2, y2, Z2 = V('X1', 'Y1', 'Z1', 'x2', 'y2', 'Z2')
        return rcb_add((X1, Y1, Z1), P(x2, y2, Z2), k)
    iab = '(X1 Y1 Z1 x2 y2 Z2 : ℕ)'
    iav = ['X1', 'Z1', 'x2', 'y2', 'Z2', 'Y1']

    def ia(k):
        def g():
            Y1, x2, y2, Z2 = V('Y1', 'x2', 'y2', 'Z2')
            c = y2 * Z2 * Z2 * Y1 * Y1
            return ('zero', IA(k) - (x2 * IA(2) if k == 0 else y2 * IA(2) if k == 1 else c))
        return g
    out.append(Lemma('inf-add-x', 'The sum of (X1 : Y1 : Z1) with X1, Z1 ≡ 0 and (x2 Z2 : y2 Z2 : Z2): X3 ≡ x2 Z3,', iav, iab, inf_hyps('X1', 'Z1'), ia(0)))
    out.append(Lemma('inf-add-y', 'Y3 ≡ y2 Z3,', iav, iab, inf_hyps('X1', 'Z1'), ia(1)))
    out.append(Lemma('inf-add-z', 'and Z3 ≡ y2 Z2² Y1².', iav, iab, inf_hyps('X1', 'Z1'), ia(2)))

    def AI(k):
        x1, y1, Z1, X2, Y2, Z2 = V('x1', 'y1', 'Z1', 'X2', 'Y2', 'Z2')
        return rcb_add(P(x1, y1, Z1), (X2, Y2, Z2), k)
    aib = '(x1 y1 Z1 X2 Y2 Z2 : ℕ)'
    aiv = ['X2', 'Z2', 'x1', 'y1', 'Z1', 'Y2']

    def ai(k):
        def g():
            x1, y1, Z1, Y2 = V('x1', 'y1', 'Z1', 'Y2')
            c = y1 * Z1 * Z1 * Y2 * Y2
            return ('zero', AI(k) - (x1 * AI(2) if k == 0 else y1 * AI(2) if k == 1 else c))
        return g
    out.append(Lemma('add-inf-x', 'The sum of (x1 Z1 : y1 Z1 : Z1) and (X2 : Y2 : Z2) with X2, Z2 ≡ 0: X3 ≡ x1 Z3,', aiv, aib, inf_hyps('X2', 'Z2'), ai(0)))
    out.append(Lemma('add-inf-y', 'Y3 ≡ y1 Z3,', aiv, aib, inf_hyps('X2', 'Z2'), ai(1)))
    out.append(Lemma('add-inf-z', 'and Z3 ≡ y1 Z1² Y2².', aiv, aib, inf_hyps('X2', 'Z2'), ai(2)))

    def DI(k):
        X, Y, Z = V('X', 'Y', 'Z')
        return rcb_double((X, Y, Z), k)
    dib = '(X Y Z : ℕ)'
    div_ = ['X', 'Z', 'Y']
    out.append(Lemma('double-inf-x', 'The double of (X : Y : Z) with X, Z ≡ 0: X3 ≡ 0,', div_, dib, inf_hyps('X', 'Z'), lambda: ('zero', DI(0))))
    out.append(Lemma('double-inf-z', 'Z3 ≡ 0,', div_, dib, inf_hyps('X', 'Z'), lambda: ('zero', DI(2))))

    def diy():
        Y, = V('Y')
        return ('zero', DI(1) - Y * Y * Y * Y)
    out.append(Lemma('double-inf-y', 'and Y3 ≡ Y⁴.', div_, dib, inf_hyps('X', 'Z'), diy))
    return out


SPEC_HEADER = """\
-- Generated by tools/curve_identities.py; do not edit. The polynomial identities modulo p of the
-- twin's affine group law (Modp.antt's formulas: cx, cy the chord's sum, tx, ty the tangent's
-- double, the inverses a variable i), and the certificate that x³ + a x + b has no root modulo
-- p. Each is checked by Ring.antt's normaliser, as G ≡ Σ cᵢ Kᵢ for hypotheses Kᵢ ≡ 0 (`ideal`).

from Prim.Native.Nat use ℕ, ◌%◌, ◌*◌, ◌+◌, ◌-◌
from std.List use [], ◌∷◌
from std.Path use refl, ◌≡◌
from Rattle.p384spec.specs.P384 use p
from Rattle.p384spec.specs.Lemmas.Ring use atom, ring
from Rattle.p384spec.specs.Lemmas.Modp use Cv, cubic, cw, cx, cy, ideal, neg, p-pos, qev, qmul, tw, tx, ty, xp
"""

RCB_HEADER = """\
-- Generated by tools/curve_identities.py; do not edit. The polynomial identities modulo p of the
-- RCB formulas (p384/specs/Rcb.antt) that Laws.antt uses: projective points scale out, and on
-- affine inputs the formulas give the twin's chord, tangent, inverse and identity cases
-- (p384spec/lemmas/Modp.antt's formulas, the inverses a variable i). Each is checked by
-- Ring.antt's normaliser, as G ≡ Σ cᵢ Kᵢ for hypotheses Kᵢ ≡ 0 (`ideal`).

from Prim.Native.Nat use ℕ, ◌%◌, ◌*◌, ◌+◌, ◌-◌
from std.List use [], ◌∷◌
from std.Path use refl, ◌≡◌
from Rattle.p384spec.specs.P384 use p
from Rattle.p384spec.specs.Lemmas.Ring use atom, ring
from Rattle.p384spec.specs.Lemmas.Modp use Cv, cw, cx, cy, ideal, neg, p-pos, tw, tx, ty
from Rattle.p384.specs.Rcb use rcb_add, rcb_double
"""


def files():
    bez, r = no_root_lemma()
    spec = [SPEC_HEADER.rstrip('\n')]
    for lemma in affine_lemmas() + [bez]:
        spec.append('')
        spec.append(render(lemma))
    rcb = [RCB_HEADER.rstrip('\n')]
    for lemma in rcb_lemmas():
        rcb.append('')
        rcb.append(render(lemma))
    return {
        os.path.join('p384spec', 'lemmas', 'CurveIds.antt'): '\n'.join(spec) + '\n',
        os.path.join('p384', 'lemmas', 'RcbIds.antt'): '\n'.join(rcb) + '\n',
    }


def main():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = files()
    stale = []
    for rel, text in out.items():
        path = os.path.join(here, rel)
        if '--check' in sys.argv[1:]:
            with open(path, encoding='utf-8') as f:
                if f.read() != text:
                    stale.append(rel)
        else:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(text)
            print('wrote %s' % rel)
    if '--check' in sys.argv[1:]:
        print('out of date: %s' % ', '.join(stale) if stale else 'up to date')
        sys.exit(1 if stale else 0)


if __name__ == '__main__':
    main()
