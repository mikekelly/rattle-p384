#!/usr/bin/env python3
"""Planted bugs, rerunnable: each is one textual change, made in a disposable copy and refused
by a proof. One JSON line per bug: its name, whether it applied, the exit status of the check,
and the declarations or goals that the refusal names. Nothing here writes to this checkout.

    python3 -I tools/plant.py list

    # Bugs in the code and the code's specification: each built with proofs, by Bazel, in a
    # disposable copy of this repository's HEAD (the copy needs user.bazelrc, if one is used):
    mkdir ../rattle-p384-plant && git archive HEAD | tar -x -C ../rattle-p384-plant
    cp user.bazelrc ../rattle-p384-plant/ 2>/dev/null
    python3 -I tools/plant.py code ../rattle-p384-plant [NAME ...]

    # Bugs that the curve laws' lemmas refuse (p384spec/lemmas, p384/lemmas): each checked by
    # AnTT itself, the checker of Rattle's build (../rattle/rattle/build/cargo/release/antt),
    # on a copy of the twin, the code's specification and the lemma files, laid out under the
    # module names that the build gives them, in a new directory:
    python3 -I tools/plant.py lemmas ../rattle-p384-plant-lemmas [NAME ...]

For `code`, the command is `bazel build //p384 //p384/kats //p384spec/kats` in the copy; if
RATTLE_CPUS names a taskset CPU list and ../rattle-http/tools/slice-lock exists, it runs
through that lock. For `lemmas`, the copy holds only what those lemmas import, with
`RattleGenerated.Prelude` replaced by a stub that defines its `⊤` as `Unit`, as the Prelude
does: the files that need the rest of Rattle's logic (SignTwin.antt, VerifyTwin.antt,
Affine.antt, which reach rattle-sha2) are left out. After a run, remove the copies (and, for
`code`, its Bazel output base).
"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RATTLE = ROOT.parent / 'rattle'
ANTT = RATTLE / 'rattle' / 'build' / 'cargo' / 'release' / 'antt'
SLICE_LOCK = ROOT.parent / 'rattle-http' / 'tools' / 'slice-lock'

# name: (file, old, new, what)
CODE = {
    'mont-constant': ('p384/src/fiat.rt', 'mulx_u64(x17, 0x100000001)', 'mulx_u64(x17, 0x100000003)',
                      'Montgomery constant −p⁻¹ mod 2^64 as 0x100000003 in a round of fiat::mul'),
    'b-word': ('p384/src/field.rt', '0x081188719d412dccu64', '0x081188719d412dcdu64',
               'one word of b (B_MONT) changed by 1'),
    'add-no-reduce': ('p384/src/fiat.rt', '    *out1 = reduce(&[x1, x3, x5, x7, x9, x11, (x12 as u64)])\n',
                      '    *out1 = [x1, x3, x5, x7, x9, x11]\n', 'fiat::add without its conditional subtraction of p'),
    'add-swap': ('p384/src/curve.rt', 'fiat::sub(&mut X3, &p4, &p1);', 'fiat::sub(&mut X3, &p1, &p4);',
                 'X3 = p1 − p4 for p4 − p1 in curve::add'),
    'no-on-curve': ('p384/src/ecdh.rt', 'if !on_curve(&xm, &ym) {', 'if false && !on_curve(&xm, &ym) {',
                    'the on-curve check skipped in decode_point'),
    'no-x-range': ('p384/src/ecdh.rt', 'if field::lt(&x, &p) != 1u8 || field::lt(&y, &p) != 1u8 {',
                   'if field::lt(&y, &p) != 1u8 {', 'the check x < p dropped in decode_point'),
    'digit-shift': ('p384/src/scalar.rt', '(((i % 16usize) * 4usize) as u32)', '(((i % 16usize) * 4usize + 1usize) as u32)',
                    'the window\'s digit read one bit too high'),
    'invert-chain': ('p384/src/field.rt', 'square_times(&mut t, &acc, 94u32);', 'square_times(&mut t, &acc, 93u32);',
                     'one squaring too few in the inversion chain (93 for 94)'),
    'table-entry': ('p384/src/scalar.rt', 'let before: point = t[j - 2usize];', 'let before: point = t[j - 1usize];',
                    'the table\'s odd entry from t[j − 1] for t[j − 2]'),
    'drbg-separator': ('p384/src/signing.rt', 'drbg_input(&v_e, 1u8, seed)', 'drbg_input(&v_e, 0u8, seed)',
                       'RFC 6979 step f\'s separator 0x00 for 0x01'),
    'no-s-range': ('p384/src/verifying.rt', '    if !ecdh::scalar_valid(&s) {\n', '    if !ecdh::scalar_valid(&r) {\n',
                   's\'s range unchecked in verify (r checked twice)'),
    'rcb-spec-swap': ('p384/specs/Rcb.antt', '    let X3 = fsub p4 p1 in\n', '    let X3 = fsub p1 p4 in\n',
                      'the code\'s specification\'s rcb_add with X3 = p1 − p4 (the code still computes p4 − p1)'),
}

P_Q = '19173790298027098165721053155794528970226934547887232785722672956982046098136719667167519737147526097'
N_Q = '3055465788140352002733946906144561090641249606160407884365391979704929268480326390471'
LEMMAS = {
    'p-cert-factor': ('p384spec/lemmas/Primality.antt', 'p-prime = pocklington p 2 [ %s ]' % P_Q,
                      'p-prime = pocklington p 2 [ %s ]' % (P_Q[:-1] + '9'), 'p\'s certificate with a wrong prime factor of p − 1'),
    'n-cert-factor': ('p384spec/lemmas/Primality.antt', 'n-prime = pocklington n 2 [ %s ]' % N_Q,
                      'n-prime = pocklington n 2 [ %s ]' % (N_Q[:-1] + '3'), 'n\'s certificate with a wrong prime factor of n − 1'),
    'pocklington-size': ('p384spec/lemmas/Pocklington.antt', '&& ltb N (prod qs * prod qs) &&', '&& true &&',
                         'Pocklington\'s check without F² > N'),
    'twin-b': ('p384spec/specs/P384.antt', 'a85c8edd3ec2aef\n', 'a85c8edd3ec2aee\n', 'the twin\'s b with its last digit changed'),
    'twin-chord': ('p384spec/specs/P384.antt', '    let x = fsub (fsub (fmul l l) x1) x2 in\n', '    let x = fsub (fmul l l) x1 in\n',
                   'the twin\'s chord without its − x2'),
    'twin-tangent': ('p384spec/specs/P384.antt', '    let x = fsub (fmul l l) (fmul 2 x1) in\n', '    let x = fsub (fmul l l) (fmul 3 x1) in\n',
                     'the twin\'s tangent with 3 x1 for 2 x1'),
    'twin-finv': ('p384spec/specs/P384.antt', 'finv x = fpow x (p - 2)', 'finv x = fpow x (p - 3)', 'the twin\'s inverse as x^(p − 3)'),
    'twin-n': ('p384spec/specs/P384.antt', 'accc52973\n', 'accc52975\n', 'the twin\'s n with its last digit changed'),
    'rcb-add': ('p384/specs/Rcb.antt', '    let X3 = fsub p4 p1 in\n', '    let X3 = fsub p1 p4 in\n', 'rcb_add with X3 = p1 − p4'),
    'rcb-double': ('p384/specs/Rcb.antt', '    let Z3 = fadd p4 p4 in\n', '    let Z3 = fadd p4 p3 in\n', 'rcb_double with Z3 = p4 + p3'),
    'qmul': ('p384spec/lemmas/Modp.antt', 'A.2 * B.0 + 3 * (A.2 * B.2)', 'A.2 * B.0 + 2 * (A.2 * B.2)',
             'the product modulo the cubic with x⁴ ≡ 2x² − b x'),
    'ringcurve-lower': ('p384spec/lemmas/RingCurve.antt', 'mlow (k ∷ e) zero = (k - 2) ∷ e', 'mlow (k ∷ e) zero = (k - 1) ∷ e',
                        'the reducing normaliser lowering y\'s exponent by 1 for y² → x³ + a x + b'),
    'assoc-coefficient': ('p384/lemmas/AssocIds.antt', 'lc_0_0_0 x1 y1 x2 y2 =\n    (p - 243) *', 'lc_0_0_0 x1 y1 x2 y2 =\n    (p - 242) *',
                          'one coefficient of associativity\'s identity off by one'),
    'ring-sub': ('p384spec/lemmas/Ring.antt', 'norm m (sub a b) = padd (norm m a) (pscale (m - 1) [] (norm m b))',
                 'norm m (sub a b) = padd (norm m a) (norm m b)', 'the normaliser reading x − y as x + y'),
}

LEMMA_FILES = {
    'p384spec/specs': ['P384', 'ModN'],
    'p384spec/lemmas': ['Pow', 'PowN', 'Window', 'Primes', 'Pocklington', 'Primality', 'Fermat', 'Ring', 'RingCurve', 'Modp', 'CurveIds',
                        'Curve', 'Order'],
    'p384/specs': ['Field', 'Rcb', 'Ecdh'],
    'p384/lemmas': ['Twin', 'RcbIds', 'Laws', 'AssocIds', 'Assoc'],
}


def run(cmd, cwd, timeout=14400):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def refusals(text):
    keep = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith('error') or s.startswith('goal ') or re.search(r': [A-Za-z]+: in `', s) or 'DependsOnUnadmitted' in s:
            keep.append(s[:240])
    return keep


def declaration_at(base, rel, line):
    """The declaration of an AnTT file that holds a line: the nearest line above it that starts
    a declaration at the left margin."""
    try:
        lines = (base / rel).read_text(encoding='utf-8').splitlines()
    except OSError:
        return None
    for text in reversed(lines[:line]):
        if text and not text[0].isspace() and not text.startswith(('--', 'from ', 'use ', 'unfolding', 'mod ')):
            words = text.split()
            return words[1] if words[0] in ('pub', 'abbrev', 'unfoldable') and len(words) > 1 else words[0]
    return None


def refused_names(text, base=None):
    """The declarations and functions that a refusal names: `f` has goals ..., ... in `d`, or the
    declaration at a location that an error points to."""
    text = '\n'.join(l for l in text.splitlines() if ': note:' not in l and 'DependsOnUnadmitted' not in l)
    names = re.findall(r'`([^`\s]+)` has goals', text) + re.findall(r'\(in `([^`]+)`\)', text) + re.findall(r': [A-Za-z]+: in `([^`]+)`', text)
    if base is not None:
        for rel, line in re.findall(r'--> (\S+\.antt):(\d+):\d+', text):
            d = declaration_at(base, rel, int(line))
            if d:
                names.append('%s (%s)' % (d, rel))
    out = []
    for n in names:
        if n not in out:
            out.append(n)
    return out


def patch(path, old, new):
    text = path.read_text(encoding='utf-8')
    if text.count(old) != 1:
        return None
    path.write_text(text.replace(old, new), encoding='utf-8')
    return text


def code(target, names):
    if target == ROOT:
        raise SystemExit('the disposable copy must not be this checkout')
    cmd = ['bazel', 'build', '//p384', '//p384/kats', '//p384spec/kats']
    if os.environ.get('RATTLE_CPUS') and SLICE_LOCK.exists():
        cmd = [str(SLICE_LOCK), os.environ['RATTLE_CPUS'], '--'] + cmd
    for name in names or CODE:
        rel, old, new, what = CODE[name]
        path = target / rel
        original = patch(path, old, new)
        if original is None:
            print(json.dumps({'bug': name, 'applied': False}), flush=True)
            continue
        try:
            rc, text = run(cmd, target)
        finally:
            path.write_text(original, encoding='utf-8')
        print(json.dumps({'bug': name, 'what': what, 'file': rel, 'applied': True, 'build_rc': rc,
                          'refused': refused_names(text, target)[:12], 'messages': refusals(text)[:4]}, ensure_ascii=False), flush=True)


STUB = '-- A stand-in for RattleGenerated.Prelude: its ⊤ is Unit.\nabbrev pub ⊤ : Type 0\n⊤ = Unit\n'


def lay_out(base):
    """The lemma files under the module names that Rattle's build gives them."""
    if base.exists():
        shutil.rmtree(base)
    (base / 'stub' / 'src').mkdir(parents=True)
    (base / 'stub' / 'antt-project.json').write_text(json.dumps(
        {'name': 'RattleGenerated', 'mounts': {'std': str(RATTLE / 'antt' / 'lib'), 'native': str(RATTLE / 'antt' / 'lib' / 'native')},
         'native-extensions': ['nat']}))
    (base / 'stub' / 'src' / 'Lib.antt').write_text('pub mod Prelude\n')
    (base / 'stub' / 'src' / 'Prelude.antt').write_text(STUB)
    proj = base / 'project'
    src = proj / 'src'
    (proj).mkdir()
    (proj / 'antt-project.json').write_text(json.dumps(
        {'name': 'Rattle', 'mounts': {'std': str(RATTLE / 'antt' / 'lib'), 'native': str(RATTLE / 'antt' / 'lib' / 'native'),
                                      'RattleGenerated': str(base / 'stub')}, 'native-extensions': ['nat']}))
    for crate in ('p384spec', 'p384'):
        (src / crate / 'specs' / 'Lemmas').mkdir(parents=True)
    (src / 'Lib.antt').write_text('pub mod p384spec\npub mod p384\n')
    for crate in ('p384spec', 'p384'):
        (src / (crate + '.antt')).write_text('pub mod specs\n')
        specs = LEMMA_FILES[crate + '/specs']
        lemmas = LEMMA_FILES[crate + '/lemmas']
        (src / crate / 'specs.antt').write_text(''.join('pub mod %s\n' % m for m in specs + ['Lemmas']))
        (src / crate / 'specs' / 'Lemmas.antt').write_text(''.join('pub mod %s\n' % m for m in lemmas))
        for m in specs:
            shutil.copy(ROOT / crate / 'specs' / (m + '.antt'), src / crate / 'specs' / (m + '.antt'))
        for m in lemmas:
            shutil.copy(ROOT / crate / 'lemmas' / (m + '.antt'), src / crate / 'specs' / 'Lemmas' / (m + '.antt'))
    return proj


def copy_path(proj, rel):
    crate, kind, name = rel.split('/')
    sub = 'specs' if kind == 'specs' else 'specs/Lemmas'
    return proj / 'src' / crate / sub / name


def lemmas(target, names):
    if target == ROOT or ROOT in target.parents:
        raise SystemExit('the disposable copy must be outside this checkout')
    proj = lay_out(target)
    env = dict(os.environ, ANTT_CACHE_DIR=str(target / 'cache'))
    cmd = [str(ANTT), 'check', '-j', '2', 'src']
    rc, text = run(cmd, proj)
    print(json.dumps({'bug': None, 'what': 'the copy as it is', 'check_rc': rc, 'refused_by': refusals(text)[:8]}), flush=True)
    if rc != 0:
        raise SystemExit('the copy does not check as it is')
    for name in names or LEMMAS:
        rel, old, new, what = LEMMAS[name]
        path = copy_path(proj, rel)
        original = patch(path, old, new)
        if original is None:
            print(json.dumps({'bug': name, 'applied': False}), flush=True)
            continue
        try:
            p = subprocess.run(cmd, cwd=proj, capture_output=True, text=True, env=env, timeout=7200)
            rc, text = p.returncode, p.stdout + p.stderr
        finally:
            path.write_text(original, encoding='utf-8')
        print(json.dumps({'bug': name, 'what': what, 'file': rel, 'applied': True, 'check_rc': rc,
                          'refused': refused_names(text)[:40]}, ensure_ascii=False), flush=True)


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ('list', 'code', 'lemmas'):
        raise SystemExit(__doc__)
    if sys.argv[1] == 'list':
        for kind, table in (('code', CODE), ('lemmas', LEMMAS)):
            for name, (rel, _, _, what) in table.items():
                print('%-7s %-18s %-34s %s' % (kind, name, rel, what))
        return
    target = pathlib.Path(sys.argv[2]).resolve()
    names = sys.argv[3:]
    (code if sys.argv[1] == 'code' else lemmas)(target, names)


if __name__ == '__main__':
    main()
