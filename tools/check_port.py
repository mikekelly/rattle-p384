"""Checks, mechanically, the claims of docs/PORTING.md that the port keeps its sources'
statements. It compares text, so it says that the port performs its sources' operations, on the
same operands, in the same order; what those operations compute is the proofs' business.

    python3 -I tools/check_port.py

fiat-crypto, modulo p (third_party/fiat-crypto/p384_64.rs against p384/src/fiat.rt) and modulo
n (p384_scalar_64.rs against p384/src/fiatn.rt). fiat's out-parameters are read as the port's
tuples, `(*IndexConst(a).index(i))` as `a[i]`, and its six stores to out1 as one final
`*out1 = [...]` in the order of their indices. The port's calls of mul_round0, mul_round and
reduce are inlined: each callee's statements, with its scalar parameter replaced by the caller's
argument, each load `let x: u64 = acc[i];` replaced by the i-th word that the caller passed (so a
round reads the words that the round before returned, in the order returned), and its other
variables given fresh names; the words that it returns become the caller's. Each function so
rebuilt is compared with fiat's, statement by statement as text, up to a consistent renaming of
variables (every name replaced by the order of its first appearance in the function):
  * fiat_p384_mul is fiat.rt's mul, and fiat_p384_scalar_mul is fiatn.rt's: all 251
    statements, `arg1`'s six loads and the six stores;
  * fiat_p384_square (fiat_p384_scalar_square) is fiat_p384_mul (fiat_p384_scalar_mul) with arg1
    for arg2, and each port's square is the one call `mul(out1, arg1, arg1)`;
  * fiat_p384_add and fiat_p384_scalar_add are the ports' add, with reduce inlined;
    fiat_p384_sub and fiat_p384_scalar_sub are their sub;
  * fiat_p384_nonzero is fiat.rt's nonzero, up to the parentheses around its one expression,
    and fiat_p384_scalar_nonzero is fiat_p384_nonzero, so that fiat.rt's serves for n.
fiatn.rt calls fiat.rt's helpers: fiat_p384_scalar_addcarryx_u64, _subborrowx_u64, _mulx_u64 and
_cmovznz_u64, with their comments, are fiat_p384_'s, character for character, once the prefix
fiat_p384_scalar_ is read as fiat_p384_. fiatn.rt's constants are fiat's: R2 the six words by
which fiat_p384_scalar_to_montgomery multiplies, ONE_MONT the words of fiat_p384_scalar_set_one,
and N_MINUS_2 the words of fiat_p384_scalar_msat, less 2 (the proofs also prove each value).

AUCurves (third_party/aucurves/p384-safe-rust/src/g1_a3_extracted.rs against
p384/src/curve.rt), for p384_g1_add_a3_extracted and p384_g1_double_a3_extracted. Every line of
both bodies must be of a known form, so nothing goes uncompared:
  * the field operations, with their operands, in order: 43 and 34 of them;
  * the variables, in the order declared (each extracted buffer is declared zeroed; the port
    declares the inputs and cB by their values, and the temporaries zeroed);
  * which coordinate of which argument each input is read from, and which variable each
    coordinate of `out` is written from;
  * the `cB` literal, its 48 bytes read as six little-endian words, is field::B_MONT.

Not compared, and checked by reading (docs/PORTING.md): the contracts, comments and
attributes; fiat.rt's port of fiat's helpers addcarryx_u64, subborrowx_u64, mulx_u64 and
cmovznz_u64, which is described there; the constants other than B_MONT and fiatn.rt's, whose
values are proved instead; the functions of fiatn.rt that are not fiat's (to_montgomery,
from_montgomery, reduce_once, exponent_bit and invert); and the scalar multiplication
(p384/src/scalar.rt), whose changes are listed there.

It prints what it compared and exits 1 at the first difference.
"""

import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
FIAT = os.path.join(ROOT, "third_party", "fiat-crypto", "p384_64.rs")
PORT = os.path.join(ROOT, "p384", "src", "fiat.rt")
FIAT_N = os.path.join(ROOT, "third_party", "fiat-crypto", "p384_scalar_64.rs")
PORT_N = os.path.join(ROOT, "p384", "src", "fiatn.rt")
EXTRACTED = os.path.join(ROOT, "third_party", "aucurves", "p384-safe-rust", "src", "g1_a3_extracted.rs")
CURVE = os.path.join(ROOT, "p384", "src", "curve.rt")
FIELD = os.path.join(ROOT, "p384", "src", "field.rt")


def body(text, signature):
    """The statements of the function that starts with `signature`, after its contract."""
    start = text.index(signature)
    start = text.index("\n{\n", start) + 3 if "\n{\n" in text[start:text.index("\n}\n", start)] else text.index("{\n", start) + 2
    end = text.index("\n}\n", start)
    return [line.strip() for line in text[start:end].split("\n") if line.strip()]


def items(text):
    """The items of `[a, b, (c as u64)]`, split at its top-level commas."""
    assert text[0] == "[" and text[-1] == "]", text
    out, depth, current = [], 0, ""
    for ch in text[1:-1]:
        if ch == "," and depth == 0:
            out.append(current.strip())
            current = ""
            continue
        depth += (ch in "([") - (ch in ")]")
        current += ch
    return out + [current.strip()]


def fiat_statements(name, path=FIAT, prefix="fiat_p384_"):
    """fiat's statements, its out-parameters read as tuples and its stores as one."""
    lines, pending, out, stores = body(open(path).read(), f"pub const fn {name}("), [], [], []
    for line in lines:
        m = re.match(r"let mut (x\d+): (\w+) = 0;", line)
        if m:
            pending.append(m.group(1))
            continue
        line = re.sub(r"\(\*IndexConst\((arg\d)\)\.index\((\d)\)\)", r"\1[\2]", line)
        m = re.match(rf"{prefix}(mulx|addcarryx|subborrowx)_u64\(&mut (x\d+), &mut (x\d+), (.*)\);", line)
        if m:
            op, a, b, args = m.groups()
            assert pending == [a, b], (pending, line)
            out.append(f"let ({a}, {b}): (u64, {'u64' if op == 'mulx' else 'u8'}) = {op}_u64({args});")
            pending = []
            continue
        m = re.match(rf"{prefix}cmovznz_u64\(&mut (x\d+), (.*)\);", line)
        if m:
            assert pending == [m.group(1)], (pending, line)
            out.append(f"let {m.group(1)}: u64 = cmovznz_u64({m.group(2)});")
            pending = []
            continue
        assert not pending, (pending, line)
        m = re.match(r"\*IndexConst\(&mut out1\)\.index_mut\((\d)\) = (x\d+);", line)
        if m:
            stores.append((int(m.group(1)), m.group(2)))
            continue
        m = re.match(r"\*out1 = (x\d+);", line)
        if m:
            out.append(f"return {m.group(1)}")
            continue
        out.append(line.replace(f"{prefix}u1", "u8"))
    if stores:
        assert [i for i, _ in stores] == list(range(6)), stores
        out.append("*out1 = [" + ", ".join(v for _, v in stores) + "]")
    return out


class Port:
    """The port's fiat.rt or fiatn.rt, with its calls of mul_round0, mul_round and reduce inlined."""

    def __init__(self, path=PORT):
        self.text = open(path).read()
        self.calls = 0

    def inline(self, name, args):
        signature = re.search(rf"\nfn {name}\((.*?)\)", self.text).group(1)
        params = [p.split(":")[0].strip() for p in signature.split(", ")]
        assert len(params) == len(args), (name, args)
        self.calls += 1
        binding, acc = {}, None
        for param, arg in zip(params, args):
            if param == "acc":
                acc = arg
            elif param.startswith("arg"):
                assert arg == param, (name, param, arg)
            else:
                binding[param] = arg
        statements, result = [], None
        for line in body(self.text, f"fn {name}("):
            m = re.match(r"let (x\d+): u64 = acc\[(\d)\];", line)
            if m:
                binding[m.group(1)] = acc[int(m.group(2))]
            elif line.startswith("["):
                result = items(line)
            else:
                statements.append(line)
        offset = 1000 * self.calls

        def fresh(m):
            return binding.get(m.group(0), f"x{offset + int(m.group(0)[1:])}")
        return ([re.sub(r"\bx\d+\b", fresh, line) for line in statements],
                [re.sub(r"\bx\d+\b", fresh, word) for word in result])

    def statements(self, signature):
        out, words = [], {}
        for line in body(self.text, signature):
            m = re.match(r"let (r\d): \[u64; 7\] = (mul_round0|mul_round)\((.*)\);", line)
            if m:
                args = [words[a[1:]] if a.startswith("&r") else a for a in m.group(3).split(", ")]
                inlined, words[m.group(1)] = self.inline(m.group(2), args)
                out += inlined
                continue
            m = re.match(r"\*out1 = reduce\(&(.*)\)$", line)
            if m:
                acc = words[m.group(1)] if m.group(1) in words else items(m.group(1))
                inlined, result = self.inline("reduce", [acc])
                out += inlined + ["*out1 = [" + ", ".join(result) + "]"]
                continue
            out.append("return x1" if line == "x1" else line)
        return out


def helpers(path, prefix):
    """fiat's four helpers, with their comments, the prefix of their names read as fiat_p384_."""
    text = open(path).read()
    start = text.index(f"/// The function {prefix}addcarryx_u64 ")
    end = text.index(f"/// The function {prefix}mul ")
    return text[start:end].replace(prefix, "fiat_p384_")


def port_const(text, name):
    """The six words of a constant `const NAME: fe = [...];` of the port."""
    words = re.search(rf"\nconst {name}: fe = \[(.*?)\];", text, re.S).group(1)
    return [int(word.strip().removesuffix("u64"), 16) for word in words.split(",") if word.strip()]


def fiat_words(name, pattern):
    """The numbers that `pattern` finds in fiat's function `name`, in order."""
    return [int(v, 16) for v in re.findall(pattern, "\n".join(body(open(FIAT_N).read(), f"pub const fn {name}(")))]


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


COPY_IN = re.compile(r"for i in 0u64\.\.48u64 \{\s*let bv: u64 = (arg\d)\[\(\(i\.wrapping_add\((0|48|96)u64\)\)\) as usize\] as u64;"
                     r"\s*(\w+)\[\(i\) as usize\] = \(bv\) as u8\s*\};")
COPY_OUT = re.compile(r"for i in 0u64\.\.48u64 \{\s*let bv: u64 = (\w+)\[\(i\) as usize\] as u64;"
                      r"\s*out\[\(\(i\.wrapping_add\((0|48|96)u64\)\)\) as usize\] = \(bv\) as u8\s*\};")


def extracted_parts(fn):
    """The extracted function's variables, inputs, cB bytes, field operations and outputs;
    every line of its body must be one of these."""
    text = open(EXTRACTED).read()
    start = text.index(f"pub fn {fn}(")
    start = text.index("{\n", start) + 2
    text = text[start:text.index("\n}\n", start)]
    inputs = [(var, arg, int(offset) // 48) for arg, offset, var in COPY_IN.findall(text)]
    outputs = [(var, int(offset) // 48) for var, offset in COPY_OUT.findall(text)]
    text = COPY_OUT.sub("", COPY_IN.sub("", text))
    declared, ops, cb = [], [], None
    for line in (line.strip() for line in text.split("\n") if line.strip()):
        m = re.fullmatch(r"let mut (\w+): \[u8; 48\] = \[0; 48\];", line)
        if m:
            declared.append(m.group(1))
            continue
        m = re.fullmatch(r"unsafe \{ p384_fp_(\w+)\((\w+)\.as_mut_ptr\(\), (\w+)\.as_ptr\(\), (\w+)\.as_ptr\(\)\) \};", line)
        if m:
            ops.append(m.groups())
            continue
        m = re.fullmatch(r"cB\.copy_from_slice\(&\[(.*)\]\);", line)
        if m:
            assert cb is None
            cb = [int(byte.strip().removesuffix("u8")) for byte in m.group(1).split(",")]
            continue
        raise SystemExit(f"DIFFERENT: a line of {fn} of no known form: {line}")
    return declared, inputs, cb, ops, outputs


def port_parts(signature):
    """The same of curve.rt's function; every line of its body must be one of these."""
    declared, inputs, cb, ops, outputs = [], [], None, [], None
    for line in body(open(CURVE).read(), signature):
        m = re.fullmatch(r"let (\w+): fe = (arg\d)\.(\d);", line)
        if m:
            declared.append(m.group(1))
            inputs.append((m.group(1), m.group(2), int(m.group(3))))
            continue
        if line == "let cB: fe = field::B_MONT;":
            declared.append("cB")
            cb = "B_MONT"
            continue
        m = re.fullmatch(r"let mut (\w+): fe = \[0u64; 6\];", line)
        if m:
            declared.append(m.group(1))
            continue
        m = re.fullmatch(r"fiat::(\w+)\(&mut (\w+), &(\w+), &(\w+)\);", line)
        if m:
            ops.append(m.groups())
            continue
        m = re.fullmatch(r"\*out = \((\w+), (\w+), (\w+)\)", line)
        if m:
            outputs = [(var, i) for i, var in enumerate(m.groups())]
            continue
        raise SystemExit(f"DIFFERENT: a line of curve::{signature[7:-1]} of no known form: {line}")
    return declared, inputs, cb, ops, outputs


def main():
    mul = fiat_statements("fiat_p384_mul")
    square = fiat_statements("fiat_p384_square")
    check("fiat_p384_square is fiat_p384_mul with arg1 for arg2",
          [line.replace("arg2", "arg1") for line in mul] == square)
    port = Port()
    rebuilt = port.statements("pub fn mul(")
    check(f"fiat_p384_mul ({len(mul) - 1} statements, then the stores) is mul, with mul_round0, five calls of "
          f"mul_round and reduce inlined", len(mul) == 252 and canon(mul) == canon(rebuilt))
    check("the port's square is mul(out1, arg1, arg1)", body(port.text, "pub fn square(") == ["mul(out1, arg1, arg1)"])
    check("fiat_p384_add is add, with reduce inlined", canon(fiat_statements("fiat_p384_add")) == canon(port.statements("pub fn add(")))
    check("fiat_p384_sub is sub", canon(fiat_statements("fiat_p384_sub")) == canon(port.statements("pub fn sub(")))
    check("fiat_p384_nonzero is nonzero",
          [line.replace("let x1: u64 = (", "let x1: u64 = ").replace("])))));", "]))));")
           for line in fiat_statements("fiat_p384_nonzero")] == port.statements("pub fn nonzero("))

    check("fiat_p384_scalar_addcarryx_u64, _subborrowx_u64, _mulx_u64 and _cmovznz_u64 are fiat_p384_'s, up to the "
          "prefix of their names", helpers(FIAT_N, "fiat_p384_scalar_") == helpers(FIAT, "fiat_p384_"))
    n_args = (FIAT_N, "fiat_p384_scalar_")
    mul_n = fiat_statements("fiat_p384_scalar_mul", *n_args)
    check("fiat_p384_scalar_square is fiat_p384_scalar_mul with arg1 for arg2",
          [line.replace("arg2", "arg1") for line in mul_n] == fiat_statements("fiat_p384_scalar_square", *n_args))
    port_n = Port(PORT_N)
    check(f"fiat_p384_scalar_mul ({len(mul_n) - 1} statements, then the stores) is fiatn::mul, with mul_round0, five "
          f"calls of mul_round and reduce inlined", len(mul_n) == 252 and canon(mul_n) == canon(port_n.statements("pub fn mul(")))
    check("fiatn's square is mul(out1, arg1, arg1)", body(port_n.text, "pub fn square(") == ["mul(out1, arg1, arg1)"])
    check("fiat_p384_scalar_add is fiatn::add, with reduce inlined",
          canon(fiat_statements("fiat_p384_scalar_add", *n_args)) == canon(port_n.statements("pub fn add(")))
    check("fiat_p384_scalar_sub is fiatn::sub",
          canon(fiat_statements("fiat_p384_scalar_sub", *n_args)) == canon(port_n.statements("pub fn sub(")))
    check("fiat_p384_scalar_nonzero is fiat_p384_nonzero",
          fiat_statements("fiat_p384_scalar_nonzero", *n_args) == fiat_statements("fiat_p384_nonzero"))
    r2 = fiat_words("fiat_p384_scalar_to_montgomery", r"mulx_u64\(&mut x(?:7|9|11|13|15|17), &mut x\d+, x6, (0x[0-9a-f]+)\);")
    check("fiatn's R2 is the six words by which fiat_p384_scalar_to_montgomery multiplies",
          len(r2) == 6 and port_const(port_n.text, "R2") == r2[::-1])
    one = fiat_words("fiat_p384_scalar_set_one", r"index_mut\(\d\) = \(?(0x[0-9a-f]+)")
    check("fiatn's ONE_MONT is fiat_p384_scalar_set_one's words", port_const(port_n.text, "ONE_MONT") == one)
    msat = fiat_words("fiat_p384_scalar_msat", r"index_mut\(\d\) = \(?(0x[0-9a-f]+)")
    value = lambda words: sum(w << (64 * i) for i, w in enumerate(words))
    check("fiatn's N_MINUS_2 is fiat_p384_scalar_msat's n, less 2",
          len(msat) == 7 and value(port_const(port_n.text, "N_MINUS_2")) == value(msat) - 2)

    b_mont = re.search(r"pub const B_MONT: fe = \[(.*?)\];", open(FIELD).read(), re.S).group(1)
    b_mont = [int(word.strip().removesuffix("u64"), 16) for word in b_mont.split(",") if word.strip()]
    for fn, signature, count in [("p384_g1_add_a3_extracted", "pub fn add(", 43),
                                 ("p384_g1_double_a3_extracted", "pub fn double(", 34)]:
        declared, inputs, cb, ops, outputs = extracted_parts(fn)
        port_declared, port_inputs, port_cb, port_ops, port_outputs = port_parts(signature)
        name = f"curve::{signature[7:-1]}"
        check(f"the {count} field operations of {fn}, with their operands, are {name}'s, in order",
              len(ops) == count and ops == port_ops)
        check(f"the {len(declared)} variables of {fn} are {name}'s, in the order declared", declared == port_declared)
        check(f"{name} reads {', '.join(f'{v} from {a}.{i}' for v, a, i in inputs)} and writes "
              f"{', '.join(v for v, _ in outputs)} to out, as {fn} does", inputs == port_inputs and outputs == port_outputs)
        words = [int.from_bytes(bytes(cb[8 * i:8 * i + 8]), "little") for i in range(6)]
        check(f"the cB literal of {fn}, read as six little-endian words, is field::B_MONT",
              port_cb == "B_MONT" and len(cb) == 48 and words == b_mont)


if __name__ == "__main__":
    main()
