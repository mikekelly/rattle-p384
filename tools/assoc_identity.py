#!/usr/bin/env python3
"""Where the proof of associativity stopped: the identity it needs, and its size.

GroupLaws' associativity (p384spec/lemmas/Window.antt) is not proved. With RcbLaws proved
(p384/lemmas/Laws.antt), it would follow, for three affine points P1, P2, P3 of the curve, from
one identity of the complete formulas: with L = rcb_add (rcb_add P1 P2) P3 and
R = rcb_add P1 (rcb_add P2 P3), each point written (x : y : 1),

    X_L Z_R ≡ X_R Z_L  and  Y_L Z_R ≡ Y_R Z_L   modulo p and the three curve equations,

since L stands for (P1 + P2) + P3 and R for P1 + (P2 + P3) (add-good, twice), and two triples
with these cross products equal stand for the same point (if Z_L ≡ 0 then Y_L Z_R ≡ Y_R Z_L
gives Z_R ≡ 0, the coordinates being in the twin's representation). The cases with the point
at infinity hold by the twin's definition of add. No case analysis is needed, the formulas being
complete.

This script checks that identity over GF(p) with b as a number, and prints the sizes that kept
it out of this pass: the terms of L's and R's coordinates, of the products, of the reduced
products, and of the cofactors that would write it as Ring.antt's `ideal` asks (G = sum c_i K_i,
K_i the curve equations). The normaliser of Ring.antt spends more than the kernel's 50,000,000
steps a declaration on the two products alone (a test of X_L Z_R ≡ Z_R X_L met the limit), and
the cofactors run to tens of thousands of terms, megabytes of AnTT. What is missing is a
normaliser that reduces modulo y² = x³ + a x + b as it multiplies (so that no cofactor is
written), or a split of the identity into declarations that each stay under the limit.

    python3 -I tools/assoc_identity.py          # about three minutes
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import curve_identities as ci  # noqa: E402
from curve_identities import A, B, Poly, VARS, groebner, rcb_add_poly, reduce  # noqa: E402


def main():
    t0 = time.time()
    VARS[:] = ['y3', 'y2', 'y1', 'x3', 'x2', 'x1']
    y3, y2, y1, x3, x2, x1 = [Poly.var(v) for v in VARS]
    one = Poly.const(1)

    def cubic(x):
        return x * x * x + Poly.const(A) * x + Poly.const(B)
    curves = [y1 * y1 - cubic(x1), y2 * y2 - cubic(x2), y3 * y3 - cubic(x3)]
    basis = groebner(curves)
    L = rcb_add_poly(rcb_add_poly((x1, y1, one), (x2, y2, one)), (x3, y3, one))
    R = rcb_add_poly((x1, y1, one), rcb_add_poly((x2, y2, one), (x3, y3, one)))
    print('coordinates of L: %s terms; of R: %s' % ([len(c.t) for c in L], [len(c.t) for c in R]))
    ok = True
    for k, name in ((0, 'X'), (1, 'Y')):
        left = L[k] * R[2]
        right = R[k] * L[2]
        rl, _ = reduce(left, basis)
        rr, _ = reduce(right, basis)
        g = left - right
        rem, cof = reduce(g, basis)
        same = not rem.t
        ok = ok and same
        print('%s_L Z_R - %s_R Z_L: products of %d and %d terms, reduced %d and %d; the difference reduces to %s; '
              'cofactors of %s terms (%.0f s)' % (name, name, len(left.t), len(right.t), len(rl.t), len(rr.t),
                                                  '0' if same else '%d terms' % len(rem.t), [len(c.t) for c in cof],
                                                  time.time() - t0))
    print('the identity holds' if ok else 'the identity FAILS')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
