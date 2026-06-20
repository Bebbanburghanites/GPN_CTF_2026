# Organized

**Category:** Misc (OTHER_MISC) — tagged easy
**Difficulty:** "easy" by the tag; 207 points, 21 solves, which is the giveaway that the tag is lying a little
**Event:** GPN CTF (GPN24)
**Files Provided:** `organized.zip` (6.4 MB)
**Tools Used:** `file`, `gunzip`/`tar`, Python with NumPy (popcount, FFT, reshape), `strings`, `binwalk`

## Overview

The description is two sentences of friendly taunting:

> Wait, isn't this just a file of random data?
>
> Well, maybe you just don't appreciate the organization in your life...

So: a file that looks random but isn't. The whole challenge is in the word "organized." The data has structure; you just can't see it until you find the right axis to look along. The low solve count for an "easy" misc is the tell. The idea is simple once it lands. Getting there is not, mostly because the obvious instinct — render it as an image — is a dead end the author clearly anticipated.

The short version: `organized.zip` is gzip lying about being a zip, it unpacks to a 7.65 MB blob, an FFT of the per-byte popcount hands you the row width, each row is one symbol in a four-symbol alphabet, you throw out the clock pulses, and the remaining symbols are base-4 ASCII. The flag is in there, organized like a serial data stream, header and all.

## Initial Recon

First thing, before anything clever, check what the file actually is.

```bash
$ file organized.zip
organized.zip: gzip compressed data, ...
```

It is not a zip. It is gzip. This is a recurring GPN24 misc joke — the container lies about its format — so `unzip` fails and `file` saves you. gzip stores the original size mod 2^32 in its footer, which read out as 7,652,352, close enough to the real payload to confirm nothing's truncated.

```bash
$ tar -xzf organized.zip
# organized/  organized/data
$ wc -c organized/data
7650000 organized/data
```

One file: `organized/data`, exactly 7,650,000 bytes. Factor it:

```
7,650,000 = 2^4 · 3^2 · 5^5 · 17
```

Lots of clean divisors, which screams "this reshapes into a grid." Hold that thought.

`strings` and `binwalk` first, because if there's a literal flag or an embedded file I'd rather find it in ten seconds than after an hour of signal processing.

```bash
$ strings organized/data | grep -i gpnctf
$ binwalk organized/data
```

Nothing. No flag text, no file signatures, no headers. Whatever's in here is encoded, not hidden.

Entropy is around 6.55 bits/byte — high, but not the flat 8.0 of true random. The byte histogram is where it gets interesting. Value `0` is roughly 20% of the file, and the single-bit values — `1, 2, 4, 8, 16, 32, 64, 128` — are all over-represented. That's a strange mix: a lot of *sparse* bytes (few set bits) sitting next to a lot of *full-random* bytes. The file is not uniformly anything. Some regions are nearly empty, some are noisy. That non-uniformity is the structure the description is daring you to find.

## Key Insight

Density isn't constant across the file, and it isn't constant within a row either. That's two separate observations, and the challenge needs both.

The first one — density varies periodically — gives you the geometry. The second — within a noisy stretch, the noise sits on the *left* or the *right* — gives you a second bit per row, and that second bit is the entire difference between solving this and grinding base-3 forever.

I'll take them in order, because that's the order they actually showed up.

## Exploitation Plan

1. Find the repeat period of the density signal so I know the row width.
2. Reshape into rows. Classify each row by how dense it is *and* where the dense part sits.
3. Identify which rows are data and which are a periodic clock, and drop the clock.
4. Map the remaining symbols to base-4 digits, group into characters, decode ASCII.

## Walkthrough

### Finding the period with an FFT

The natural first move on a file that's "secretly an image" is to render it as one. I did. Every plausible dimension from the factorization — 2550×3000, 3000×2550, 2500×3060, 3060×2500, 1700×4500 — produced horizontal banding and nothing else. Structured, clearly. Readable, no. (This is exactly where the other write-up of this challenge stalled, and where I'd have stalled too if I'd kept staring at grayscale.)

The banding was the hint, though. Banding means a vertical period. So instead of guessing dimensions, measure the period directly. Compute the popcount (number of set bits, 0–8) of every byte, turn that into a 1-D signal, and FFT it.

```python
import numpy as np

data = open('organized/data', 'rb').read()
popcounts = np.array([bin(b).count('1') for b in data], dtype=float)
spectrum = np.abs(np.fft.rfft(popcounts))
# dominant peak at frequency len(data)/25000 -> period = 25000
```

Strong fundamental at a period of **25,000 bytes**. And 7,650,000 / 25,000 = **306**. So the file is a grid: 306 rows of 25,000 columns. Note that 306 = 6 × 51, not a power of two — this is a hand-built layout, not an image dimension. The factorization that looked like an image hint was a partial red herring; the real shape comes out of the spectrum, not out of guessing aspect ratios.

### Classifying each row

Reshape to 306 × 25,000. For each row, measure two things:

- **total** — how many columns are "high-density" (popcount above ~2.5).
- **centroid** — the horizontal center of mass of those high-density columns.

Total tells you how much noise is in the row. Centroid tells you *where* the noise is. Plot both and the rows fall into exactly six clusters:

| Class | total (~) | centroid (~) | meaning |
|-------|-----------|--------------|---------|
| A | 950 | — | empty row (all sparse) |
| B | 11,150 | ~18,200 | half-full, noise on the RIGHT |
| C | 11,150 | ~6,800 | half-full, noise on the LEFT |
| D | 21,400 | — | full noisy row |
| m1 | 3,000 | — | periodic marker |
| m2 | 13,200 | — | periodic marker |

B and C are the crux. They have the *same* density — both about half-full — and the only thing distinguishing them is whether the noise block sits in the right half or the left half. If you measure density alone, B and C collapse into one symbol and you're left with three levels. That's the trap.

### Dropping the clock

m1 and m2 don't carry data. They repeat on a fixed cadence — a clock or framing pulse — 49 of each, 98 marker rows total. Strip them. What's left is **208 data rows**, each one a symbol from {A, B, C, D}.

### Why four symbols and not three

This is the part that decides the challenge, so it's worth being blunt about it.

If you only read density, your alphabet is {empty, half, full} — three levels, base-3. Four base-3 digits top out at 80. ASCII `{` is 123 and `}` is 125. You physically cannot encode the braces of `GPNCTF{...}` with three levels and four-digit groups. I confirmed this the hard way before I trusted it: I swept all 24 symbol-to-digit permutations in base-3 (and base-5, treating the markers as data), every grouping, both endiannesses, offset shifts, column-major reshapes — none of it produced `GPNCTF` or even `CTF{`. The math says it can't, and the brute force agreed.

The missing bit is position. B-versus-C — left-half versus right-half noise — is a second independent bit riding on top of density. Density gives you {0, half, full}; position splits "half" into two. That's four symbols, base-4, and four base-4 digits reach 255. Full printable ASCII. The braces are back on the menu.

### Decoding

Map the four symbols to digits. The mapping isn't obvious a priori, so brute-force the 24 permutations and keep the one that yields printable text starting with `GPNCTF`. The winner:

```
A -> 0
B -> 2
C -> 1
D -> 3
```

Group four symbols per character, least-significant digit first, read as base-4:

```python
symbol_map = {'A': 0, 'B': 2, 'C': 1, 'D': 3}
out = []
for i in range(0, len(data_symbols), 4):
    group = data_symbols[i:i+4]
    val = sum(symbol_map[s] * (4 ** j) for j, s in enumerate(group))
    out.append(chr(val))
print(''.join(out))
```

The decode starts with `8N1` — eight data bits, no parity, one stop bit, the canonical serial-port framing string. The author built the whole thing like a serial bitstream and signed it with the framing convention. It comes from the first twelve rows; it is not corruption and it is not part of the flag. After it:

```
8N1GPNCTF{...redacted...}
```

The flag begins right after the `8N1` header. I'm not printing the value here.

## Solve Script

The end-to-end logic, with the sample output redacted:

```python
import numpy as np

data = np.frombuffer(open('organized/data', 'rb').read(), dtype=np.uint8)

# 1. row width from the popcount spectrum (= 25000 -> 306 rows)
pc = np.unpackbits(data.reshape(-1, 1), axis=1).sum(axis=1).astype(float)
# (period 25000 confirmed by np.fft.rfft(pc); reshape accordingly)
W = 25000
rows = pc.reshape(-1, W)            # 306 x 25000

# 2. per-row density + centroid of the high-density columns
hi = rows > 2.5
total = hi.sum(axis=1)
cols = np.arange(W)
centroid = (hi * cols).sum(axis=1) / np.maximum(total, 1)

# 3. classify A/B/C/D + markers, drop the periodic markers,
#    leaving 208 data symbols (classification by the cluster table above)

# 4. base-4 decode, 4 symbols/char LSB-first
symbol_map = {'A': 0, 'B': 2, 'C': 1, 'D': 3}
out = []
for i in range(0, len(data_symbols), 4):
    g = data_symbols[i:i+4]
    out.append(chr(sum(symbol_map[s] * 4**j for j, s in enumerate(g))))
print(''.join(out))   # 8N1GPNCTF{...redacted...}
```

## Flag Path

1. `file organized.zip` -> gzip; `tar -xzf` -> `organized/data` (7,650,000 bytes).
2. Popcount the bytes, FFT the result, read the period 25,000 -> reshape to 306 × 25,000.
3. Classify each row by density and by left/right centroid into {A, B, C, D, m1, m2}.
4. Drop the m1/m2 clock rows -> 208 base-4 symbols.
5. Map A,B,C,D -> 0,2,1,3; group four per character, LSB-first base-4 -> ASCII.
6. Strip the leading `8N1` serial header. The remaining text is the flag.

The decoder prints the flag; I'm not including the value here. It's confirmed in the local `flag.txt`.

## Lessons Learned

- Banding in a grayscale render is not a failure state. It's a measurement: there's a vertical period. Stop guessing aspect ratios and FFT the density signal to read the period off directly.
- When a decode can't reach the characters you *know* must be in the answer (braces, here), that's not bad luck, it's proof your alphabet is too small. Count the reachable range before you brute-force. Four base-3 digits max at 80; `{` is 123. The math told me to go find another bit before I'd wasted the time.
- Two rows with identical density can still be different symbols. Density and position are independent channels. Measure both.

## Alternatives and Dead Ends

- **Treat it as a real zip.** `unzip` fails outright. It's gzip. `file` first, always.
- **Render as a grayscale or bit-packed image.** Tried 2550×3000, 3000×2550, 2500×3060, 3060×2500, 1700×4500. Horizontal banding every time, nothing legible. The encoding is deliberately not an image.
- **Sort rows by popcount and render.** Makes the left/right density step very pretty. Yields no text.
- **Conway's Game of Life.** A reasonable read of "organization" — run GoL on the bit planes (nonzero, bit0, high-bit) for dozens of generations at several sizes. Went nowhere.
- **Per-row density only (base-3 / base-5).** The big one. All 24 symbol permutations, 4-trit and 5-trit groupings, both endiannesses, offset shifts, column-major reshapes (6×51, 51×6, 17×18, ...). No `GPNCTF`, no `CTF{`. Root cause is arithmetic: four base-3 digits cap at 80, can't encode the braces. The fix is the B/C left-vs-right centroid split, which is the whole point of the challenge.
- **strings / binwalk on `data`.** No literal flag, no embedded file. Encoded, not hidden.
