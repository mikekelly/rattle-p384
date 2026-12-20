"""Checks, mechanically, the claims of docs/PORTING.md that the port keeps its sources'
statements.

    python3 -I tools/check_port.py

- fiat-crypto (third_party/fiat-crypto/p384_64.rs against p384/src/fiat.rt). fiat's
  out-parameters are first read as the port's tuples, and `(*IndexConst(a).index(i))` as
  `a[i]`; the comparison is then of statements, as text:
  * fiat_p384_square is fiat_p384_mul with arg1 for arg2;
  * round 1 of fiat_p384_mul (x7 to x68) is the body of mul_round0;
  * rounds 2 to 6 are the body of mul_round, once each round's variables are renamed in the
    order of their first use, and round 2's `(x68 as u64)` is read as the previous round's
    sum of carries, which mul_round0 returns as its seventh word;
  * the end of fiat_p384_mul (x454 to x473) is the body of reduce, and so is the end of
    fiat_p384_add (x13 to x32), with `(x12 as u64)` for x453; the rest of fiat_p384_add is the
    port's;
  * fiat_p384_sub and fiat_p384_nonzero are the port's, statement for statement.
- AUCurves (third_party/aucurves/p384-safe-rust/src/g1_a3_extracted.rs against
  p384/src/curve.rt): the field operations of p384_g1_add_a3_extracted and
  p384_g1_double_a3_extracted, with their operands, are those of curve::add and curve::double,
  in the same order.

It prints what it compared and exits 1 at the first difference.
"""

import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
FIAT = os.path.join(ROOT, "third_party", "fiat-crypto", "p384_64.rs")
PORT = os.path.join(ROOT, "p384", "src", "fiat.rt")
EXTRACTED = os.path.join(ROOT, "third_party", "aucurves", "p384-safe-rust", "src", "g1_a3_extracted.rs")
CURVE = os.path.join(ROOT, "p384", "src", "curve.rt")


def body(text, signature):
    """The statements of the function that starts with `signature`, after its contract."""
    start = text.index(signature)
    start = text.index("\n{\n", start) + 3 if "\n{\n" in text[start:text.index("\n}\n", start)] else text.index("{\n", start) + 2
    end = text.index("\n}\n", start)
    return [line.strip() for line in text[start:end].split("\n") if line.strip()]


def fiat_statements(name):
    """fiat's statements, its out-parameters read as tuples."""
    lines, pending, out = body(open(FIAT).read(), f"pub const fn {name}("), [], []
    for line in lines:
        m = re.match(r"let mut (x\d+): (\w+) = 0;", line)
        if m:
            pending.append(m.group(1))
            continue
        line = re.sub(r"\(\*IndexConst\((arg\d)\)\.index\((\d)\)\)", r"\1[\2]", line)
        m = re.match(r"fiat_p384_(mulx|addcarryx|subborrowx)_u64\(&mut (x\d+), &mut (x\d+), (.*)\);", line)
        if m:
            op, a, b, args = m.groups()
            assert pending == [a, b], (pending, line)
            out.append(f"let ({a}, {b}): (u64, {'u64' if op == 'mulx' else 'u8'}) = {op}_u64({args});")
            pending = []
            continue
        m = re.match(r"fiat_p384_cmovznz_u64\(&mut (x\d+), (.*)\);", line)
        if m:
            assert pending == [m.group(1)], (pending, line)
            out.append(f"let {m.group(1)}: u64 = cmovznz_u64({m.group(2)});")
            pending = []
            continue
        assert not pending, (pending, line)
        if line.startswith("*IndexConst(&mut out1)") or line.startswith("*out1 ="):
            continue
        out.append(line.replace("fiat_p384_u1", "u8"))
    return out


def port_statements(signature):
    text = open(PORT).read()
    return [line for line in body(text, signature)
            if not line.startswith("*out1")
            and not re.match(r"let x\d+: u64 = (acc|arg1)\[\d\];", line)
            and not line.startswith("[")]


def canon(lines):
    names = {}

    def rename(m):
        names.setdefault(m.group(0), f"v{len(names)}")
        return names[m.group(0)]
    return [re.sub(r"\bx\d+\b", rename, line) for line in lines]


def check(what, ok):
    print(("same: " if ok else "DIFFERENT: ") + what)
    if not ok:
        sys.exit(1)


def main():
    mul = fiat_statements("fiat_p384_mul")
    square = fiat_statements("fiat_p384_square")
    check("fiat_p384_square is fiat_p384_mul with arg1 for arg2",
          [line.replace("arg2", "arg1") for line in mul] == square)

    starts = [i for i, line in enumerate(mul) if re.search(r"mulx_u64\(x\d+, arg2\[5\]\)", line)]
    final = next(i for i, line in enumerate(mul) if "subborrowx" in line)
    assert len(starts) == 6
    rounds = [mul[s:e] for s, e in zip(starts, starts[1:] + [final])]
    check("round 1 of fiat_p384_mul is mul_round0", rounds[0] == port_statements("fn mul_round0("))
    later = canon(port_statements("fn mul_round("))
    check("round 2 of fiat_p384_mul is mul_round, with (x68 as u64) as its seventh word",
          canon([line.replace("(x68 as u64)", "x68") for line in rounds[1]]) == later)
    for k in range(2, 6):
        check(f"round {k + 1} of fiat_p384_mul is mul_round", canon(rounds[k]) == later)
    reduce = port_statements("fn reduce(")
    check("the end of fiat_p384_mul (x454 to x473) is reduce", mul[final:] == reduce)

    add = fiat_statements("fiat_p384_add")
    port_add = port_statements("pub fn add(")
    check("the additions of fiat_p384_add (x1 to x12) are add's", add[:6] == port_add)
    tail = [line.replace("(x12 as u64)", "x12") for line in add[6:]]
    check("the end of fiat_p384_add (x13 to x32) is reduce, with (x12 as u64) for x453",
          canon(["x1 x3 x5 x7 x9 x11 x12"] + tail) == canon(["x441 x443 x445 x447 x449 x451 x453"] + reduce))
    check("fiat_p384_sub is sub", fiat_statements("fiat_p384_sub") == port_statements("pub fn sub("))
    check("fiat_p384_nonzero is nonzero",
          [line.replace("let x1: u64 = (", "let x1: u64 = ").replace("])))));", "]))));")
           for line in fiat_statements("fiat_p384_nonzero")] == port_statements("pub fn nonzero(")[:1])

    extracted = open(EXTRACTED).read()
    curve = open(CURVE).read()
    for fn, port_fn in [("p384_g1_add_a3_extracted", "pub fn add("), ("p384_g1_double_a3_extracted", "pub fn double(")]:
        i = extracted.index(f"pub fn {fn}")
        src = re.findall(r"p384_fp_(\w+)\((\w+)\.as_mut_ptr\(\), (\w+)\.as_ptr\(\), (\w+)\.as_ptr\(\)\)",
                         extracted[i:extracted.index("\n}\n", i)])
        j = curve.index(port_fn)
        ours = re.findall(r"fiat::(\w+)\(&mut (\w+), &(\w+), &(\w+)\)", curve[j:curve.index("\n}\n", j)])
        check(f"the {len(src)} field operations of {fn} are curve::{port_fn[7:-1]}'s", src == ours)


if __name__ == "__main__":
    main()
