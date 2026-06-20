# Just Follow the Recipe

- **Category:** Crypto (tagged crypto / misc / hard)
- **Difficulty:** Hard
- **Event:** GPN CTF / GPN24
- **Files Provided:** `justfollowtherecipe.zip` (gzip-tar: `main.c`, `mat.c`, `mat.h`, a `Dockerfile`, and a precompiled `challenge` binary)
- **Tools Used:** `python3`, `file`/`tar`, `gdb`, fpylll, G6K (built from source in Docker), `ncat --ssl` / OpenSSL for the TLS socket

## Overview

This is an Ajtai/SIS (Short Integer Solution) lattice hash. The server picks a random 64x164 matrix `A` over `Z_12289`, a short secret `s` with every entry in `{0..9}`, prints `t = A·s mod Q`, and dares you to invert it. Recover `s`, hand it back, get the flag. The math is a textbook bounded-SIS / unique-SVP problem, and I had a working solver for it inside the first afternoon.

Then I spent two more days finding out why my working solver didn't work. The challenge description ends with "The binary is there for a reason, LOOK at it." It is not being cute. The shipped binary's matrix multiply is a compiler-mangled lie, and the entire challenge is about noticing that the oracle you trust is computing the wrong thing.

The flag spells it out, redacted here as `[flag omitted]`, but the theme is "compilers are your friend, they would never."

## Initial Recon

The handout claims to be a zip; `file` says otherwise.

```bash
file attachments/justfollowtherecipe.zip
# gzip compressed data ...  (it's a gzip-tar, not a zip)
tar xzf attachments/justfollowtherecipe.zip
```

Inside: `main.c`, `mat.c`, `mat.h`, a `Dockerfile`, and a precompiled `challenge`. Reading `main.c` lays the whole scheme out with no ambiguity:

```c
#define N  64
#define M  164
#define Q  12289
#define beta 10
```

`setup_challenge()` builds a random `64x164` matrix `A`, reduces it mod `Q`, draws a secret of length 164 with each entry taken mod `beta=10` (so digits `0..9`), computes the target with the **naive** multiply, and prints it:

```c
flag_hash = create_vec64(MatRows(A));
// not performance critical, so we can use the naive version
mat_mul_naive(flag_hash, A, secret_vec);
vec64_mod(flag_hash, Q);
```

Three menu options:

- **0) Check your work** — you submit a 164-vector; exact match with `secret_vec` prints `getenv("FLAG")`. A wrong guess prints the secret and `exit(0)`s.
- **1) Hash a single vector** — runs `hash_single(msg)`, which calls `mat_mul` (note: the *other* multiply) and reduces mod `Q`.
- **2) Hash multiple vectors** — `multi_hash`, a batched version, up to 100 vectors per call.

And the clock:

```c
int main() {
    alarm(200);
    setup_challenge();
    ...
```

200 seconds wall-clock from connect to submit. The Docker setup runs `socat ... fork EXEC:/challenge/challenge`, so every TCP connection is a fresh process with a fresh secret and its own fresh alarm. There is no splitting the work across connections.

The connection itself is TLS on 443 to a per-team instance host:

```bash
ncat --ssl <instance>.gpn24.ctf.kitctf.de 443
# pwntools: remote('<instance>.gpn24.ctf.kitctf.de', 443, ssl=True)
```

The math is immediately recognizable as bounded SIS. The map `s -> A·s mod Q` is injective here (`|{0..9}^164| = 10^164` is vastly smaller than `Q^64 ~= 10^266`), so the short pre-image is unique. That makes it a unique-SVP / BDD lattice problem, which I know how to solve.

## Key Insight

The naive attack is obvious and wrong, and the gap between those two facts is the entire challenge.

The obvious attack: recover `A` column by column. `hash_single(e_i)` should return column `i` of `A`, because hashing a unit vector picks out one column. 164 unit-vector queries, pipelined over TLS, recover all of `A` in about 1.3 seconds. Then solve the lattice, submit. Clean.

It worked perfectly offline. I built `challenge` from the provided source, pointed my solver at it, and it recovered the exact leaked secret every time (`match=True`). On the **live** service it never solved — my recovered short vector satisfied `A_recovered·s != t`. No short vector existed for the `(A, t)` pair I was holding, which can only mean the `A` I recovered was not the `A` that produced `t`.

So I finally LOOKED at the binary, with `gdb`. Here is the multiply the oracle actually runs (`mat.c`):

```c
void mat_mul(struct vec64 *res, struct matrix *mat, struct vec32 *src_vect) {
  ...
  size_t MM = mat->cols;
  int blk = 0;
  for (blk = 0; blk < ((int)MM - 4); blk += 4) {     // <-- note: MM-4, and overlapping +=4
    for (int i = 0; i < NN; i++) {
      result[blk + 0] += src[i] * (unsigned long)BB[i * MM + blk + 0];
      result[blk + 1] += src[i] * (unsigned long)BB[i * MM + blk + 1];
      result[blk + 2] += src[i] * (unsigned long)BB[i * MM + blk + 2];
      result[blk + 3] += src[i] * (unsigned long)BB[i * MM + blk + 3];
    }
  }
  for (; blk < MM; blk++) { ... }                     // tail
}
```

`mat_mul_naive` is a plain `j` then `i` double loop with no blocking. On a self-compiled binary the two functions return identical results — at `-O2`/`-O3` the source `mat_mul` is correct. But the *shipped* binary was compiled such that the AVX2 auto-vectorizer turned that hand-blocked, `blk += 4`-with-`MM-4`-bound loop into something that does not compute the same function. The banner uses `mat_mul_naive`; option 1 uses the vectorized `mat_mul`. They disagree. That is the bug, and the flag rubs it in: compilers are your friend, they would never.

## Exploitation Plan

1. Characterize the buggy `mat_mul` by probing the shipped binary under `gdb`, so I know exactly what the oracle returns.
2. Find a query path that yields the **true** columns of `A` despite the bug.
3. Recover the true `A`, read the true `t` from the banner.
4. Solve bounded SIS for `s` with a lattice sieve fast enough to fit inside `alarm(200)`.
5. Submit `s` via option 0.

## Walkthrough

### What the buggy multiply actually returns

I probed the shipped `mat_mul` directly in `gdb`: set the matrix data to `data[m] = m`, call `mat_mul`, read the result. The pattern for an output row `k`:

- `k < 60` with `k % 4 in {0, 1}`: returns the **sum of two consecutive true product rows**.
- `k < 60` with `k % 4 in {2, 3}`: returns `0`.
- `k = 60..63`: exact.

So option 1 doesn't give you columns of `A`; it gives you a contaminated projection. Counting the independent functionals, option 1 yields only about 34 clean linear equations on `A`. That is nowhere near enough to reconstruct a 64x164 matrix, and it is not even enough to set up a correct uSVP instance (with so few clean equations the centered secret's norm exceeds the kernel's first minimum, so there's no unique short vector to find). This is exactly why every offline run "verified correct" and every live run silently failed — offline the oracle was self-consistent with the banner; live it was not.

### Why option 2 gives clean columns

`multi_hash` (option 2) is structured differently. From `main.c`:

```c
struct vec32 **multi_hash(size_t n, struct vec32 **msgs) {
  struct matrix *B = create_matrix(MatCols(A), n);     // your n messages as columns
  ...
  struct matrix *B_t = transpose_matrix(B);
  struct matrix *A_t = transpose_matrix(A);
  ...
  for (size_t col = 0; col < MatCols(A_t); col++) {
    struct vec32 *a_col = mat_get_col(A_t, col);
    mat_mul(acc, B_t, a_col);                            // buggy mult, but over B_t (our data)
    ...
  }
  ...
}
```

The crucial detail: the buggy `mat_mul` here multiplies `B_t` (built from the messages **I** supply) against a column of `A^T`. The "block of 4" contamination is applied along the message dimension, which I control, while the read of `A`'s entries stays exact. With the number of messages set to `n`, the slot-to-result pairing depends only on `n`, not on the secret content — it's a fixed permutation I can characterize once.

I did that with a second `gdb` probe: `data[m] = m`, `msg_i = e_i`, `n = 100`. Every input slot mapped cleanly to a single result index. I saved that mapping as `opt2_invmap_n100.json`. With it, sending `msg_slot = e_col` reads the **true** column `col` of `A`.

Two option-2 calls cover all 164 columns:

- one call with `n = 100`, slots `0..99` -> columns `0..99`,
- one call with `n = 64`, slots `0..63` -> columns `100..163`.

Validation on the local binary: the reconstructed `A` satisfies `A·leaked_secret == banner_t` for all 64 entries. That is the recovery that actually matches the banner.

### Parsing the option-2 output

The server output is hostile to a naive line split. The first result line is glued directly onto the option-2 prompt with no newline, and each result is 64 ints. The parse that worked: split on `'max 100): '`, cut the trailing menu at `'0) Check'`, then `rsplit('ours:', 1)` to peel off the leading prompt fragment, then group the ints in chunks of 64 and apply `opt2_invmap_n100.json` to put slots back in column order. (The same "glued to `ours:`" hazard bit me on the option-1 path too — a whole-line `int()` chokes on the first token `ours:7505`.)

### Solving the bounded SIS

With the true `A` and `t = A·s mod Q`, this is unique-SVP. I built the q-ary kernel lattice and Kannan-embedded the centered secret:

1. GF(Q) RREF of `A`: 64 pivot columns, 100 free columns. The kernel `{x : A·x ≡ 0 mod Q}` gives a 164x164 basis.
2. Particular solution `s0` for the coset `A·x ≡ t` (free vars = 0, solve pivots).
3. Kannan embedding centered at `c = 4` (midpoint of `0..9`), target `c·1 - s0`, with embedding coordinate `1`. The centered secret is the unique short vector; the lattice's first minimum is far larger, so there is a real gap.
4. Gram-Schmidt with `float_type="ld"`. This is mandatory: double precision (`"d"`) **silently** returns a garbage short vector (norm ~440 instead of ~36) on `Q`-sized entries, with no error. This cost real debugging time before I trusted it.
5. Reduce with G6K progressive sieve / adaptive SVP pump, `TARGET_NORM` around `1.5x` the expected `||short||^2`.
6. Decode and submit.

The decode has its own trap. The short vector the lattice hands back is `±` the centered body, and the sign isn't fixed by the reduction. Decoding one sign gives `s`; the other gives `9 - s` (the complement). My solver was provably correct offline yet silently rejected valid live hits because it only tested one sign. The fix is to test both `s` and `9 - s` against `A·s == t` (and the `[0,9]` bound):

```python
# short-vector body decodes to s OR 9-s; test both
s1 = (sign * body + 9) // 2
s2 = 9 - s1
for cand in (s1, s2):
    if all(0 <= x <= 9 for x in cand) and (A @ cand) % Q == t:
        return cand
```

### Beating alarm(200)

fpylll enumeration-based BKZ solves this, but it needs the full progressive schedule from a low block size, and that reaches the solving block (~bs38-42) only at ~218-230 seconds — just over the alarm. Every shortcut I tried (start higher, skip blocks, fewer loops) reached a high block faster but dropped basis quality below the uSVP threshold and didn't solve. Parallel connections made it worse, not better: 16 workers thrash memory bandwidth and everyone misses the deadline; 3-4 workers run near solo speed but still don't clear bs42 reliably in time.

Sieving is the intended tool. G6K does block size ~45 in this dimension in seconds-to-tens-of-seconds on many cores. The problem was building it: `pip install g6k` needs the fplll headers and a working autotools chain, and the bare WSL environment had no sudo and a hardcoded `/usr/bin/autom4te` that broke deb-extracted autotools. The fix was a Docker container (`ubuntu:24.04`, root + apt) with G6K built from source against the system `python3-fpylll` (deps: `python3-scipy`, `python3-six`). I also rebuilt it with `--with-max-sieving-dim=192` to clear the dimension warning. (`flatter` builds too, but fast LLL alone does not lower the uSVP block size — sieving is what wins.)

On the winning connection the whole thing finished in **49.9 seconds**: ~1.4 s to recover the true `A`, ~48.5 s for the G6K solve. Comfortably under 200.

## Solve Script

The live pipeline (`attack_real.py`) ties together the option-2 recovery, the lattice solve, and the submit. The recovery and solver helpers (`opt2_lib.py`, `g6ksolve.py`) and the static probe output (`opt2_invmap_n100.json`) live in the shared `_work/cc/recipe` workspace (gitignored). Sketch:

```python
import ssl, socket, json
from opt2_lib import recover_true_A      # uses opt2_invmap_n100.json
from g6ksolve import solve               # GF(Q) RREF -> Kannan embed -> G6K sieve

HOST, PORT = "<instance>.gpn24.ctf.kitctf.de", 443

# 1) connect over TLS, read banner -> t = mat_mul_naive(A_true, secret) mod Q
ctx = ssl.create_default_context()
ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
sock = ctx.wrap_socket(socket.create_connection((HOST, PORT)), server_hostname=HOST)
t = read_banner_vector(sock)             # 64 ints after "Break this hash..."

# 2) recover the TRUE A via two option-2 calls (n=100 then n=64), invmap-corrected
A = recover_true_A(sock)                 # 64 x 164, validated A @ secret == t offline
assert (A @ s == t for the local check)  # 64/64 on the local binary

# 3) bounded-SIS solve: kernel lattice + Kannan embed (c=4, K=1),
#    GSO float_type="ld" (NOT "d"), G6K adaptive sieve, decode both s and 9-s
s = solve(A, t, Q=12289, beta=10)        # returns 164 ints in [0,9]

# 4) submit via option 0
submit_option0(sock, s)                  # -> "Impossible the recipe was a lie.\n" + FLAG
print(read_flag(sock))                   # GPNCTF{...}  -> [flag omitted]
```

Sample submit response, flag redacted:

```text
Impossible the recipe was a lie.
[flag omitted]
```

## Flag Path

1. Spawn an instance; connect over TLS (`ncat --ssl <host> 443`).
2. Read the 64-int banner — that is the true `t = mat_mul_naive(A, secret) mod Q`.
3. Do **not** trust option 1. Use option 2 (two calls, `n=100` then `n=64`) with unit-vector messages and the `opt2_invmap_n100.json` permutation to recover the true `A`.
4. Solve bounded SIS (`A·s ≡ t mod 12289`, `s ∈ [0,9]^164`) with a Kannan-embedded uSVP lattice reduced by G6K; decode testing both `s` and `9 - s`.
5. Submit the 164 ints via option 0. On exact match the server prints `getenv("FLAG")`.

Flag value redacted: `[flag omitted]` (confirmed on the scoreboard).

## Lessons Learned

The transferable one: when a challenge ships both source and a binary and then tells you to look at the binary, the divergence between them *is* the challenge. A precompiled binary is the ground truth the server runs; the source can be a cleaned red herring that compiles to a different function. I lost two days to a solver that was correct against a binary I built myself, because the bug only exists in the shipped artifact.

Two smaller ones worth keeping: fpylll with `float_type="d"` fails silently on large-modulus lattices (always use `"ld"` and sanity-check the returned norm), and a Kannan short vector's sign ambiguity means you must test both `s` and its complement `9 - s` before deciding the solve "didn't work."

## Alternatives and Dead Ends

- **Option 1 unit-vector recovery.** The obvious approach, and the trap. The buggy `mat_mul` folds pairs of output rows (`k%4 in {0,1}` -> sum of two true rows, `k%4 in {2,3}` -> 0, `k=60..63` exact), leaving ~34 clean equations — not enough to reconstruct `A` or to make the uSVP gap exist. Correct offline, useless live.
- **fpylll-only solve.** Correct but ~218-230 s, just over `alarm(200)`. No schedule both reached solving quality and fit the clock.
- **Parallel connections.** Each connection has its own secret and alarm, but many simultaneous BKZ runs thrash memory bandwidth; 16 workers were far slower per-worker, 3-4 near solo speed but still not reliably under the alarm.
- **CVP / Babai nearest-plane after LLL or BKZ-35.** Fails: the q-ary GS profile has tail norms below the per-coordinate target error, so rounding goes wrong. Needs uSVP via Kannan, not plain CVP.
- **Wrong-guess secret leak (option 0).** A wrong guess prints `secret_vec` then `exit(0)` — but the process dies and the next connection regenerates the secret, so it can't be leaked-then-reused. Pure dead end.
- **z3 / MILP digit formulations.** Tried direct integer feasibility (`x_j in [0,9]`, per-row quotient variables) with z3 and `scipy.optimize.milp`. Both timed out (`unknown` / no feasible point) even on a known local sample. The lattice is the only practical route.
- **flatter (fast LLL).** Builds, but does not lower the required uSVP block size; sieving is the part that matters.
