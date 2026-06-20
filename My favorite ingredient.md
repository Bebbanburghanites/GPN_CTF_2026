# My favorite ingredient

- **Category:** REV
- **Difficulty:** Medium (149 points, 35 solves)
- **Event:** GPN CTF / GPN24
- **Files Provided:** `my-favorite-ingredient.zip`
- **Tools Used:** `file`, `strings`, Ghidra/objdump for static reading, Intel SDE (`sde64 -skx`), a binary patcher, Python (linear algebra over Z/256)

## Overview

The handout is a single 64-character flag checker. It takes your guess on the command line, runs it through a transform, and prints either `Incorrect flag.` or `Correct flag!`. The description is one line: "Just one ingredient that makes the magic." The flag, once I had it, spells out what the ingredient is. It is not subtle once you read it. It is fairly cruel before that.

The whole challenge is one function — `matvec_mul_bitslice` — about 27,000 instructions of AVX-512 that look like a wall of `vpternlogd`. Underneath all of it is a 64x64 linear map mod 256. The trick is getting yourself in a position to see that, and the first two things I believed about this binary were both wrong.

## Initial Recon

The attachment is named `.zip` and is not a zip.

```text
my-favorite-ingredient.zip: gzip compressed data
```

Inside the gzip is a tar, inside the tar is the binary. ELF x86-64, PIE, and — small mercy — not stripped. The symbols tell most of the story up front:

```text
main
verify_flag
matvec_mul_vectorized
matvec_mul_bitslice
```

Strings give the protocol and the length:

```text
Usage: %s <flag>
Flag must be %d characters long.
Incorrect flag.
Correct flag!
```

The length constant is `0x40`. Sixty-four characters.

Reading `main` statically: it checks `argv[1]` is 64 bytes, copies the flag into a stack buffer with a single 64-byte zmm move, `memcpy`s a 4096-byte "matrix" out of `.rodata` at `0x31170`, loads a 64-byte "target" from `0x32170`, and calls:

```text
verify_flag(flag, 0x40, matrix=0x31170-copy, target=0x32170-copy)
```

`verify_flag` does three things. It runs a `prep` pass over the 64 flag bytes (a `vpunpck` / `vpmullw 0x00c5` / `vpand 0xff00` / `vpackuswb` / `vpaddb 0x65` sequence). It calls `matvec_mul_vectorized(matrix, prep_result, output)`. Then it compares, byte by byte, `output[i] == NOT(target[i])` — the bitwise complement of each target byte.

I pulled the static data out for safekeeping:

```text
matrix.bin   = 4096 bytes @ .rodata 0x31170
target.bin   = 64 bytes   @ .rodata 0x32170
  466a7e9c8cd93af040da80427bf779bcc159388aff9138374c854ed7244dd108
  b61e1664f792a8684ca6bbc37c5ff0a0677c6261b50a8f281f739c9c25887642
roworder.bin = 64-byte permutation of 0..63 @ 0x321b0
```

Then I tried to run it, and that is where the trouble started.

```text
SIGILL
```

The binary is AVX-512. EVEX-encoded zmm registers, k-masks, `vpternlogd` everywhere. My host is an i9-14900HX, which has the silicon, but WSL2/Hyper-V masks AVX-512 out of the guest CPUID — no `avx512f` flag, so every logical CPU faults on the first 512-bit instruction. The zmm move in `main` dies before the program does anything interesting. A `gdb` "run" reaches a SIGILL at `main+0x27` and nothing past it is real.

I went looking for an emulator. qemu-user does not implement AVX-512 in its TCG backend — `TCG doesn't support requested feature avx512f`, faulting at the first EVEX `0x62` byte even with `-cpu max,+avx512f`. Same on a `debian:sid` qemu 11.0.1 in Docker. No passwordless sudo to build anything, and building qemu would not have helped anyway because the AVX-512 TCG support simply is not there upstream. I wrote "STATUS: NO FLAG RECOVERED. Hard-blocked on AVX-512 execution." in my notes and meant it.

That was the first thing I was wrong about.

## Key Insight

There were two false beliefs to clear before this challenge opened up. Both of them felt solid at the time.

**False belief #1: I cannot run the binary.** I had spent real time on qemu, Docker, and the idea of writing a symbolic interpreter for a 31k-instruction circuit. Before committing to that last one I went through the local `tools/` directory — and Intel SDE was already sitting in `CTF_Scraper/tools/intel-sde/`. SDE is the correct AVX-512 emulator, and it runs this binary without complaint:

```bash
tools/intel-sde/sde64 -skx -- ./my-favorite-ingredient AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
Incorrect flag.
```

`-skx` is Skylake-X, which has the AVX-512 subset this binary uses. The "hard blocker" was a tool I already owned. Check your own toolbox before you build a workaround for a problem you do not have.

**False belief #2: `prep` collapses each character to one bit.** Reading `prep` statically, the `vpmullw 0x00c5` / `vpand 0xff00` / `vpaddb 0x65` chain looks like it saturates each input character to either `0x64` or `0x65` — one bit per char. If that were true, the checker could only ever constrain 64 bits of a 64-character flag, and the exact printable string would be unrecoverable. I built a whole linear-algebra theory on top of that and none of it was consistent.

Once I could actually run the thing, I patched it to dump the real `prep` buffer and looked. `prep` is a **bijection** — each of the 95 printable ASCII characters maps to a distinct byte, 95 distinct outputs. And `matvec_mul_vectorized` then applies `t = (13 * prep(c) + 0xdf) & 0xff` to each prepped byte, and that composite maps every printable character right back to its own ASCII value. The matvec operates on the **raw flag bytes**. Static intuition had read the saturation backwards.

**The actual insight:** the `vpternlogd` wall is not GF(2) linear algebra. Imm8 `0x69` is `a ^ b ^ c` — the sum bit of a full adder. `0x71` and `0x2b` are the carry terms. Strung together across the bit-planes, this network is plain integer addition with carry propagation, done bit-sliced. The whole `matvec_mul_bitslice` blob computes:

```text
out = c0 + M * flag   (mod 256)
```

where `M` is a 64x64 integer matrix baked into the instruction stream as immediates (the `matrix` pointer passed in `rdi` is never actually dereferenced — the compiler constant-folded the matrix into the code), and `c0` is the constant you get from a zero-ish input. The comparison target is `~target[i]` per byte. I confirmed superposition held: changing one input byte by +1, +2, +5 moved the output linearly, and multi-byte changes added up. It is a mod-256 affine map. That is the entire challenge.

The earlier dead end was treating it as GF(2): I had read the 4096-byte `.rodata` block as a 512x64 GF(2) matrix and tried every layout — input/output bit orderings, target vs NOT-target, `b` vs `1-b`. Nothing was consistent, because the `.rodata` block is not the linear map. The map is the code.

## Exploitation Plan

With the binary running and the structure understood, the plan is mechanical:

1. Patch the binary to dump the 64-byte matvec output instead of just printing pass/fail.
2. Use the patched binary as an oracle to recover `M` and `c0` column by column.
3. Solve `M * flag = (~target - c0) (mod 256)` for the flag bytes.
4. Verify against the original, unpatched binary.

## Walkthrough

### Patching the binary into an oracle

I injected a `write(1, %rsp, 64)` followed by `exit` at virtual address `0x1209`, which is right after the `matvec_mul_vectorized` call and before the compare ladder. The output buffer is at `%rsp` at that point. For this PIE the file offset equals the virtual address, so the patch goes straight in:

```python
# patch.py (core)
with open('my-favorite-ingredient', 'rb') as f:
    data = bytearray(f.read())

# mov rax,1; mov rdi,1; lea rsi,[rsp]; mov rdx,64; syscall;
# xor rdi,rdi; mov rax,60; syscall
patch = bytes.fromhex(
    "48c7c001000000 48c7c701000000 488d3424 48c7c240000000 0f05"
    "48c7c700000000 48c7c03c000000 0f05".replace(" ", "")
)
data[0x1209:0x1209+len(patch)] = patch
with open('mfi_patched', 'wb') as f:
    f.write(data)
```

Now `sde64 -skx -- mfi_patched <flag>` writes the raw 64-byte matvec output to stdout. That is the oracle.

### Recovering the matrix

For a mod-256 affine map, the constant term is the output at a fixed reference input, and each column is the delta from bumping one input byte by one. I used `0x01` as the reference value (any fixed value works; the deltas are what matter) and bumped each position to `0x02`:

```python
# matrec.py (core)
import subprocess
from concurrent.futures import ProcessPoolExecutor

SDE = "tools/intel-sde/sde64"
BIN = "_work/cc/fav/mfi_patched"

def run_flag(flag_bytes):
    r = subprocess.run([SDE, "-skx", "--", BIN, flag_bytes.decode('latin1')],
                       capture_output=True, timeout=60)
    return r.stdout[:64]

ref = bytes([0x01] * 64)
c0  = run_flag(ref)

M = []
with ProcessPoolExecutor(max_workers=4) as pool:
    futs = []
    for i in range(64):
        col = bytearray(ref); col[i] = 0x02
        futs.append(pool.submit(run_flag, bytes(col)))
    for fut in futs:
        out_i = fut.result()
        M.append(bytes((a - b) % 256 for a, b in zip(out_i, c0)))
# M[i] is column i: the response to input byte i, minus the constant
```

That is 65 SDE runs total — one reference plus 64 columns. Each run is roughly 15 seconds and SDE is memory-heavy, so I kept it to 4 workers and killed stray `sde64`/`mfi` processes between batches. More than six in parallel and the host load spiked past 30 and everything crawled.

### Solving the system

The target the binary wants is `~target[i]`, so the right-hand side is `(~target[i] - c0[i]) mod 256`. Solving a linear system mod 256 is not a field problem, so I solved it the standard way — Hensel lifting, one GF(2) bit-plane at a time, lifting the solution up through all 8 planes:

```python
# matsolve3.py (core)
with open('target.bin', 'rb') as f:
    target = f.read(64)

rhs = bytes(((~t & 0xff) - c0[j]) & 0xff for j, t in enumerate(target))

flag_bytes = hensel_solve(M, rhs)   # 8 GF(2) planes, lifted; deterministic
flag = bytes(y + 1 for y in flag_bytes)  # undo the +1 reference offset
print(flag.decode())
```

The solve is deterministic and instant once `M` is in hand. The `+1` at the end undoes the reference offset — I built the system around `0x01` as the baseline input, so the recovered `y_i` is `flag_i - 1`.

### Confirming

The real test is the original binary, not the patched one:

```bash
tools/intel-sde/sde64 -skx -- ./my-favorite-ingredient <recovered-flag>
Correct flag!
```

It printed `Correct flag!`. The flag itself, decoded, is a sentence about needing just one instruction. The challenge name and the flag are the same joke: the 64x64 matrix is the single constant-folded instruction sequence. The matrix is the code.

## Solve Script

The pipeline is three small scripts, run in order:

```text
patch.py     -> writes mfi_patched: inject write(1,%rsp,64)+exit at vaddr 0x1209
matrec.py    -> 65 SDE runs (ref=0x01*64, then +1 per byte); builds M and c0
matsolve3.py -> solve M*y = (~target - c0) mod 256 via Hensel lifting;
                flag = y + 1; verify against the ORIGINAL binary
```

The cores of all three are shown above. `hensel_solve` is ordinary linear algebra over Z/2 done eight times with carry lifting between planes — nothing exotic, just not a field so you cannot Gaussian-eliminate it in one pass.

## Flag Path

1. Confirm SDE is present and runs the original: `sde64 -skx -- ./my-favorite-ingredient AAAA...` returns `Incorrect flag.`
2. Patch in the matvec-output dump at `0x1209` to get an oracle.
3. Recover `c0` and the 64 columns of `M` with 65 oracle runs.
4. Solve `M * flag = (~target - c0) (mod 256)`, add back the reference offset.
5. Run the recovered string through the original binary; it prints `Correct flag!`.

The recovered flag is of the form `GPNCTF{...}` and reads as a sentence about a single instruction. Value redacted here: `GPNCTF{[flag omitted]}` — confirmed by the binary printing `Correct flag!`.

## Lessons Learned

Two of these transfer.

Inventory your own tools before you build a workaround. I burned real time on qemu, Docker CPU flags, and the prospect of a 31k-instruction symbolic interpreter, while the exact AVX-512 emulator I needed was already in `tools/`. The blocker was never real.

Static intuition about SIMD saturation can be exactly backwards. I "proved" `prep` was one bit per character by reading the instructions, and it was a bijection. Once I could run the code, dumping the real buffer settled it in seconds. When you can turn the binary into an oracle, do that before you trust a hand-derived model of it.

And the obvious one: a wall of `vpternlogd` is not automatically GF(2). Imm `0x69` is the full-adder sum bit; with the right carry terms next to it, you are looking at integer addition wearing a logic-gate costume. Check whether superposition holds mod 256 before you commit to bit-level linear algebra.

## Alternatives and Dead Ends

**The AVX-512 execution rabbit hole.** qemu-user (no AVX-512 TCG), Docker with `-cpu max,+avx512f` (same), the half-started plan to write a symbolic interpreter for the bitslice circuit, even attempting to install a BDD package for it. All of it was wasted, because SDE was already on disk.

**The GF(2) matrix model.** Reading `.rodata 0x31170` as a 512x64 GF(2) matrix and solving `C*p = ~target` across every bit-ordering, target/NOT-target, and `b` vs `1-b` convention. Nothing was consistent. I also tried GF(256) byte-matrix selection conventions indexed by `row_order` with `&0xf3` masking. Also nothing. The reason is the same in both cases: the `.rodata` block is not the linear map, and the arithmetic is mod-256 integer, not GF(2). The map is baked into the instructions, and the only sane way to extract it is to use the binary as an oracle.
