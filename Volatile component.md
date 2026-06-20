# Volatile component

**Category:** Misc (OTHER_MISC)
**Difficulty:** Medium
**Event:** GPN CTF / GPN24
**Files Provided:** None. Live socket service over TLS:443, plus a GitHub repo I was given pull access to.
**Tools Used:** ncat/openssl (socket banner), git, GitHub issue/comment webhooks, shell (`dd`, `strings`, `grep -oP`, `xxd`)

## Overview

The flavor text on this one is a chemistry lecture about garlic. Diallyl disulfide, vapor pressure 1 mmHg at 20 C, "even if most of it is removed, some traces might remain." Read past the smell and it's telling you the whole solve: a value gets written, someone tries to scrub it, and a residual trace lingers somewhere they didn't clean.

The title says "Volatile component," which is the kind of thing that makes you reach for Volatility and a memory dump. There's no dump here and no forensics image. The volatile component is literally volatile memory — a live process's address space. The flag gets printed into a GitHub Actions runner, the workflow redacts it off disk, and the raw bytes keep sitting in the runner process's RAM long after the filesystem is clean. I read them out of `/proc/<pid>/mem`.

## Initial Recon

No handout. Connecting to the service drops you into a GitHub-account-gated workflow, the same shape as a couple of other GPN24 misc challenges. The banner asks for a GitHub username and warns, politely, not to test against the final instance. I was handed an account with pull access to the target repo:

```
GPNCTF24-3/21282736_digihax_volatile-component-challenge
```

Pull access only. That detail matters later — I couldn't edit anything.

The one file worth reading is the workflow:

```
.github/workflows/issue-comment.yml
```

The control flow:

1. Triggered by an issue-comment event.
2. Prints `secrets.FLAG` to the runner log.
3. Runs a `sed -i` pass over files under `/home/runner`, finding `GPNCTF{...}` and replacing it.
4. Then runs a shell step that interpolates **my issue-comment body** into an `echo`.

So my injected shell runs *after* the redaction sweep. The flag has already been printed and then supposedly scrubbed from disk by the time I get to execute anything. That's the box I had to solve inside.

## Key Insight

The workflow is a print -> redact -> run-my-code pipeline. There are two places the flag could survive, and only one of them is real.

The disk window — between the print step and the sed step — would be perfect, except I run strictly after sed by design, and with pull-only access I can't reorder the workflow to land before it. So the log files and the `_temp/*.sh` staging scripts that held the secret are already overwritten when my code starts. Racing the redaction isn't an option either; the steps are sequential, not concurrent.

The window that actually survives is process memory. `sed -i` rewrites files. It does not touch the address space of any running process. The runner orchestration — `Runner.Listener` and `Runner.Worker` — had already loaded `secrets.FLAG` into memory when it processed the dispatch and injected the secret into the job. Those processes run for the whole job. Nothing wiped their heap.

So the correct question isn't "can I beat the redaction," it's "what did the redaction never reach." The answer is RAM. Garlic field, smell lingers.

## Exploitation Plan

1. Drive the workflow by filing issues / comments, since the comment body is my code-execution surface.
2. Encode anything I exfiltrate, because GitHub masks known secret values in log output — a raw `GPNCTF{...}` in stdout gets replaced with `***`.
3. Skip the disk approaches quickly (they're already redacted) and go to process memory.
4. Walk every readable process's `/proc/<pid>/maps`, dump each range from `/proc/<pid>/mem`, and grep for the flag — skipping the redacted placeholder.

## Walkthrough

### Filesystem sweeps, all dead ends

I tried the obvious disk paths first to confirm they were closed.

A broad `grep` of `/` for `GPNCTF{` timed out before producing anything — the runner filesystem is too large to scan that way. Lesson logged: be surgical.

I searched the block devices (`/dev/root`, `/dev/sda`, `/dev/sda1`) for raw flag bytes, base64-encoding matches to dodge the outbound log masking. Root is ext4 on `/dev/sda1` mounted with `discard`. No remnants. This was the wrong threat model anyway — the flag was never *deleted* from a file in the classic sense, sed replaced it in place, and discard kills the carving approach on top of that.

I grepped `/proc/kcore` for kernel memory. Nothing there either.

I targeted the highest-value disk artifacts directly: `_diag/Worker_*.log` and the two `_temp/*.sh` scripts that staged the secret-injection step. Those were the most promising sources and they came back already scrubbed by the redaction step. Confirmed empty.

I also tested whether `${{ secrets.FLAG }}` placed inside an issue body would get re-expanded by GitHub's template engine. It does not — it printed the literal string. No recursive expression injection.

### Process memory, narrow first

I scanned memory for runner-related process names and hex-encoded any `GPNCTF{...}` match. This only turned up `GPNCTF{REDACTED}` — the placeholder string sed had written to disk and the runner had re-read back into memory. Close, but that's the scrubbed value, not the secret.

The miss was the name filter. `Runner.Listener` reports an inconsistent `comm` string depending on how the .NET runtime names the thread, so filtering by process name dropped the one process that mattered.

### Process memory, wide

I dropped the name filter and walked every readable process map, hex-encoding raw matches and explicitly skipping anything containing the literal `REDACTED`. This is the one that landed. The raw flag was in the `Runner.Listener` process heap — loaded when it first processed the workflow dispatch and injected the secret, and never touched by the disk-only sed pass.

```
PID=<runner_listener_pid> COMM=Runner.Listener MATCH=<hex of GPNCTF{...}>
```

Decoding the hex gave the flag, which is itself a long sentence continuing the garlic theme — something to the effect of diallyl disulfide penetrating through most common glove types and giving chefs a garlic allergy. On theme to the end.

## Solve Script

The exfiltration ran as the injected issue-comment body. Walk every PID, dump each non-huge memory range, strings it, grep for the flag, skip the redacted placeholder, and hex-encode the survivor so GitHub's masking can't eat it:

```sh
for pid in $(ls /proc/ | grep -E '^[0-9]+$'); do
  comm=$(cat /proc/$pid/comm 2>/dev/null || true)
  maps="/proc/$pid/maps"
  mem="/proc/$pid/mem"
  [ -r "$maps" ] || continue
  while IFS= read -r line; do
    range=$(echo "$line" | grep -oP '^[0-9a-f]+-[0-9a-f]+' | head -1)
    [ -z "$range" ] && continue
    start=0x${range%-*}; end=0x${range#*-}
    size=$(( end - start ))
    [ "$size" -gt 10485760 ] && continue
    dd if="$mem" bs=1 skip="$start" count="$size" 2>/dev/null \
      | strings \
      | grep -oP 'GPNCTF\{[^}]+\}' \
      | while IFS= read -r match; do
          echo "$match" | grep -q 'REDACTED' && continue
          echo "PID=$pid COMM=$comm MATCH=$(echo -n "$match" | xxd -p | tr -d '\n')"
        done
  done < "$maps"
done
```

Decoded output (value redacted):

```
PID=<runner_listener_pid> COMM=Runner.Listener MATCH=<hex>  ->  GPNCTF{...}
[flag omitted]
```

## Flag Path

File an issue/comment to trigger the workflow, let it print-then-redact, and run the memory sweep above as the injected comment body. The script walks every readable `/proc/<pid>/mem` range, finds the unredacted `GPNCTF{...}` living in the `Runner.Listener` heap, and hex-encodes it on the way out so GitHub's log masking can't blank it. Decode the hex to get the flag. The confirmed value is in the private `flag.txt`; it is not reproduced here.

## Lessons Learned

The transferable bit: when something "removes" a secret, ask what surface the removal actually covers. `sed -i` is a filesystem operation. It says nothing about the heap of a process that already read the value. Disk scrub and memory scrub are different operations, and a workflow that does one and not the other leaks.

Two smaller, portable habits paid off. Don't `grep /` — it times out; go straight for the named processes and files. And when you exfiltrate through a system that masks known secret strings, encode before you print, every time.

## Alternatives and Dead Ends

- Patching the workflow to print the flag before the sed step: blocked by pull-only repo access.
- Racing the redaction: impossible, the steps are sequential and my code runs after sed by design.
- Block-device carving on `/dev/sda1`: wrong model — the flag was replaced in place, not deleted, and the ext4 `discard` mount kills carving anyway.
- `/proc/kcore` kernel memory grep: nothing.
- `${{ secrets.FLAG }}` recursive expansion via issue body: GitHub prints it literally, no re-expansion.
- Narrow process-memory scan filtered by `comm`: missed `Runner.Listener` because its `comm` string is inconsistent under the .NET runtime. Widening to all readable processes was what caught it.
