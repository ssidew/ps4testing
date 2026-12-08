# 14.04 — guess ladder

Goal: get from "14.04 is out of range" to "a chain actually runs", using your console
as the oracle. Each rung has a *precise* expected outcome, so one run tells us a lot.

Rules used here:
- No invented "bug". Every guess below is a consequence of real code in
  `ArabPixel/WebKitty@main` (`src/wobkot/`, `src/wobkot/ps4/`).
- Nothing writes kernel memory until userland ARW is proven on 14.04.
- A failed kernel rung can panic the console (hard reset). It does not brick it.

---

## What the real chain actually is

Kernel stage (`src/wobkot/ps4/afterglow.js`) is an **`/dev/apm` clone UAF**:

1. `open("/dev/apm")`, then two `open("/dev/apm0")` clones.
2. `kevent(EV_ADD)` on the kqueue registers a `knote` whose `kn_hook` points at
   `apm_clone_data`.
3. Closing the aliased `/dev/apm0` drops `apm_clone_data` while `kn_hook` still
   references it → UAF.
4. `sendmsg` sprays a crafted `msghdr`/`iovec` (7 iovecs = 0x70 bytes, enough for
   the 0x68-byte `apm_clone_data`) over the freed slot.
5. The second `kevent` does `KN_LIST_LOCK(kn)` → calls through
   `kn_knlist->kl_lock` with `rdi = kl_lockarg`, which the spray controls. PS4
   kernels have no SMEP/SMAP, so this pivots into a userland ROP stack.
6. ROP leaks `kq->fdp->fdt_ofiles`, walks `file->f_data` for the two pipe fds, and
   rewires the victim pipe buffer to the master's → kernel arbitrary R/W.
7. `kernel_base = kview(kq).read(0x60) - impl.k_kl_lock`, then ucred patch + payload.

So the only per-firmware values the kernel stage needs are:

| key | 11.02 | 13.02 | 14.02 | 14.04 |
|---|---|---|---|---|
| `k_kl_lock` | 0xe6c20 | 0xe6c60 | 0xe6c30 | **?** |
| `k_jmp_qword_ptr_rsi` | 0x704d5 | 0xcf7868 | 0xcf3f44 | **?** |

All `wk_*` ROP gadgets resolve from the **11.02 bucket** for every firmware up to
14.02 — the exploit assumes WebKit gadget offsets are stable across that range.
If that assumption held to 14.04, the userland half works unchanged.

---

## Rung 1 — does the JSC primitive exist on 14.04? (safe)

File: `probe.html`. Runs the **verbatim** `arw.init()` from
`src/wobkot/userland.js` with 14.02/11.02 constants. No kernel code.

Seven instrumented stages: addrof leak → fakeobj/`history.state` → container forge →
fake array read → master vector → jscell swap → `fix_victim(-1)`.

| outcome | meaning | next rung |
|---|---|---|
| `RESULT: JSC primitive ALIVE` | 14.02 WebKit bug + layouts survived 14.04 | Rung 2 |
| fails at 1–3 | structure-ID/leak path changed | not portable; needs a WebKit delta |
| fails at 4 (`victim length mismatch`) | `Int32Array` layout/`StructureID` shifted | port layout constants only |
| fails at 5–7 | `TypedArray` mode/offset shifted | port `wk_TypedArray_*` only |

That failure line is the whole point: it names the exact constant to re-measure.

---

## Rung 2 — kernel base without trusting `k_kl_lock`

The chain computes `base = kl_lock_ptr - k_kl_lock`. A wrong `k_kl_lock` gives a
wrong base, and every later write lands in the wrong place → panic. Avoid the guess:

**A leaked function pointer gives the offset modulo 2 MiB.**
If the kernel image is 2 MiB-aligned (standard for the PS4/FreeBSD loader), then
for `ptr = base + off` with `off < 0x200000`:

```
base = ptr & ~0x1fffff        // no offset table needed at all
off  = ptr - base             // recovered k_kl_lock, for free
```

So the afterglow ROP can self-calibrate: read `kl_lock` from the knlist, mask to
2 MiB, and use that as base. Validation is available immediately — read `base` and
check for the kernel image header; on mismatch, step ±2 MiB and retest.

This is the main original idea in this port. It turns two unknown offsets into
zero unknowns for the base calculation. `k_jmp_qword_ptr_rsi`/`k_shellcode` still
matter for the post-ARW steps (ucred patch, payload jump), but the base must be
right first, and this gives it.

Candidates if masking fails (in order): `0xe6c30` (14.02), `0xe6c00`, `0xe6c60`
(13.02), `0xe6c90` — the value has only ever moved in 0x30 steps.

---

## Rung 3 — does `/dev/apm` still allow the UAF?

Independent of offsets: the kernel must still let you `open("/dev/apm0")` twice,
reg `EVFILT_READ` on it, close the alias, and keep `kn_hook` dangling. If that path
was hardened, the chain dies *before* any ROP; the log stops after the first
`kevent`/`close`, which is distinguishable from a ROP/panic failure.

---

## What to send back

After each run, the useful facts are only:

1. last `[n/7]` line that printed,
2. the `RESULT:` line,
3. for rung 2/3: whether the console panicked or the tab just errored.

That is enough to pick the next rung without guessing.

---

## Rung 4 — the aio race gate (14.04 evidence, decoded)

The first lapse run on this console ended at:

```
Attempt AIO double free race...        x128
poll_err: 0x00020003                   x125     <-- outs[0]
delete_ret: 0x0                        x125
preclose_poll: 0x4                     x125
tcp_state: 5 (CLOSE_WAIT)              x125
poll_err: 0x00010004 / delete_ret: 0x4 x3
worker aio_multi_delete: min 1 / med 1 / max 6 ms
close(): 423 calls, 0-5 ms
RESULT: lapse stopped -- AIO double free failed !!
```

### What the slots actually are

`lapse.js` reads one `Uint32Array` named `outs`, written from three places:

| slot | written by | notes |
|---|---|---|
| `outs[0]` | the **pre-close** `process_aio(AIO_OP_CANCEL \| AIO_OP_POLL)` forwarding poll (128 ids, base address) | lapse never clears it |
| `outs[1]` | the **race** poll (main thread) and the worker's `aio_multi_delete` -- both are handed `outs.buffer.data().add(4)` | last writer wins |
| `outs[0]` again | the **post-gate** `process_aio(AIO_OP_DELETE, aio_ids, which_req)` -- one id | this overwrites the stale value |

```js
if (outs[0] !== SCE_KERNEL_ERROR_ESRCH && tcp_state !== TCPS_ESTABLISHED) {
  process_aio(AIO_OP_DELETE, aio_ids, which_req);   // second delete, writes outs[0]
  won_race = true;
}
...
const race_errs = outs.slice(0, 2);      // [delete #2 result, race slot]
if (race_errs.every(v => v === 0)) { /* real win */ }
```

So the gate compares the **stale forwarding slot**, and the verify reads two
different facts: `outs[0]` = did the second delete succeed (the double free),
`outs[1]` = did the main thread's poll reach the request before the worker
deleted it.

On 14.02 the forwarding poll leaves `outs[0] = 0`, so the gate reduces to
"`tcp_state` moved off ESTABLISHED" and both verify terms are real results.

On 14.04 the same forwarding poll leaves `outs[0] = 0x00020003`. Because the gate
is `!==` against `0x80020003`, the stale value **passes**, for entirely the wrong
reason: the sign bit is missing from this kernel's errno, not because anything
was freed. So on this console the gate is not the useful filter it was designed
to be -- it lets through attempts where the race was lost. The verify still
catches those, which is why the log ends at `AIO double free failed !!` instead
of a panic.

### Which half failed -- the thing the last log could not answer

The previous probe printed `outs[0]` at `poll_err` time. At that moment `outs[0]`
is still the stale forwarding value, so every attempt looked identical
(`0x00020003`) no matter what the race actually did. `delete_ret: 0x0` was
`outs[1]`, the race slot.

`js/race.js` now records the two verify terms separately, at the moment they are
written:

| column | read where | means |
|---|---|---|
| `poll` | right after the race poll | `0` = main thread reached the req while it was alive; `ESRCH` = worker deleted first |
| `gate` | did a single-id delete run on the main thread | `blocked` = the gate rejected the attempt before any delete |
| `del2` | `outs[0]` right after that delete | `0` = the second delete succeeded -> double free |
| `slot` | `outs[1]` at the same instant | `0` = the race condition the chain wants |

A win needs `del2 == 0 && slot == 0`. Anything else names the broken half.

### Why the errno form is not the fix

Translating `0x00020003 -> 0x80020003` would make the gate *reject* every
attempt (`=== SCE_KERNEL_ERROR_ESRCH` for a value that is not an error at all).
Mode `shim` can do it anyway, because it is the honest way to test whether the
gate is the blocker: with the shim on, `gate=blocked` rows disappear and the
`del2`/`slot` columns are unchanged.

### Rungs

| rung | mode | what a reading means |
|---|---|---|
| A | `control` | the truth with nothing touched. If `poll==0` on most attempts but `del2 != 0`, the race is won at the poll and lost in the gap after it |
| B | `shim` | same table with the gate forced open. Identical `del2`/`slot` columns mean the gate was never the blocker |
| C | `timing` / `timing2` | the worker starts its delete later. If `del2==0` appears, the gap between poll and delete was the problem |
| D | `yields` | `sched_yield` 0/1/3. Yield 0 is the tightest main-thread path; a rising `poll==ESRCH` count with more yields confirms the yield count is a real knob |
| E | past the loop | `find_rthdr_twins` / `leak_kaddrs` / `make_karw` run. From here every stop is a **14.04 offset** question, not timing |

Rung E is the interesting one: those three functions are `kaddrs`-dependent
(`k_evf_cv_desc`, `k_filedesc_ofiles`, `k_pid`). If the race clears and the chain
dies inside `find_rthdr_twins`, the failure names the table entry to port.

