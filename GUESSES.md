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

Two lapse runs on this console ended with the same shape:

```
Attempt AIO double free race...          x128
poll_err: 0x00020003                     x125   <- outs[0] = ESRCH, sign bit stripped
poll_err: 0x00010004                     x3
tcp_state: 5 (CLOSE_WAIT)                x123
tcp_state: 4 (ESTABLISHED)               x5
gate reached the second delete:          0/128
RESULT: lapse stopped -- AIO double free failed !!
```

### What the slots actually are

`process_aio(op, ids, offset, count)` in `lapse.js` always writes through
`outs.buffer.data()`, whatever the op and whatever the id offset is. **`outs` is
never offset.** It is one `Uint32Array(AIO_MAX_NUM)` holding one `u32` per id, and
that `u32` is the request **state**, not an errno:

| value | meaning |
|---|---|
| `0x00000000` | request still pending — nothing was done to it |
| `0x00000003` | `AIO_STATE_COMPLETE` (lapse's `outs.indexOf(3)` scan relies on this) |
| `0x00000004` | `AIO_STATE_ABORTED` — what a cancel, or a close on the last fd, leaves behind |
| `0x80020003` | `SCE_KERNEL_ERROR_ESRCH` — the id is no longer in the kernel's table |

So the four writes per attempt all land in `outs[0]`, and the worker — handed
`outs.buffer.data().add(4)` — is the only writer of `outs[1]`:

| call | ids | lands in |
|---|---|---|
| `process_aio(CANCEL \| POLL)` before the close | 3 (all) | `outs[0]` |
| `process_aio(POLL, aio_ids, which_req)` after the close | 1 | `outs[0]` — **the gate reads this** |
| `process_aio(DELETE, aio_ids, which_req)` behind the gate | 1 | `outs[0]` — `race_errs[0]` |
| the worker's `aio_delete` | 1 | `outs[1]` — `race_errs[1]`, written after `await` |

```js
if (outs[0] !== SCE_KERNEL_ERROR_ESRCH && tcp_state !== TCPS_ESTABLISHED) {
  process_aio(AIO_OP_DELETE, aio_ids, which_req);   // second delete, writes outs[0]
  won_race = true;
}
...
const race_errs = outs.slice(0, 2);      // [main delete result, worker delete result]
if (race_errs.every(v => v === 0)) { /* real win */ }
```

A win therefore needs three facts at once: the race poll saw the request **alive**
(`0`), the socket left ESTABLISHED, and **both** deletes returned `0`. Anything
else names the broken half.

### What the 14.04 log says

* The pre-close `cancel|poll` leaves `outs[0] = 4` — `AIO_STATE_ABORTED`, which is
  what a cancel does to a pending request. Not an errno, not an `EINTR`.
* `poll_err` on 125 attempts was `0x00020003`: **the same ESRCH, sign bit gone**.
  That is the race poll, not a stale slot, so the worker's `aio_delete` had
  already removed the id before the main thread polled — 125 times out of 128.
* Because `outs[0] == ESRCH`, the gate's first term rejects the attempt and the
  second delete never runs. `gate reached the second delete: 0/128` is the same
  fact seen from the other side.
* `tcp_state` was 5 (CLOSE_WAIT) on 123 attempts, so the SO_LINGER close did its
  job and the gate's *second* term was never the blocker. On the 5 attempts that
  stayed at 4, that term blocked instead — which changes nothing, the first term
  had already rejected them.

The published 14.02 order is: close → spawn worker → `sched_yield()` → poll →
gate → delete. At RTP both threads sit on `MAIN_CORE`, so that single yield hands
the core to the worker and it finishes first. 14.02 tolerates it because the
window is wide enough that the poll still returns `0` sometimes; 14.04 does not.
The yield is the lever, and it is now a mode instead of a hardcoded line.

### The columns

| column | read where | means |
|---|---|---|
| `poll` | `poll_err:` — lapse's own line | `0` = main reached the req while alive; `ESRCH` = worker deleted first; `4` = close aborted it |
| `pre` | after the pre-close `cancel\|poll` | should be `4`; anything else means the cancel path changed |
| `gate` | did a single-id delete run on the main thread | `ran` = the gate opened |
| `del2` | `race_errs[0]` | `0` = the main delete succeeded -> the double free actually happened |
| `worker` | `race_errs[1]` | `0` = the worker's delete also succeeded -> both halves of verify |
| `tcp` | `tcp_state:` | `4` blocks the gate on its own; `5` means the close worked |
| `delay` / `yield` | per attempt | which knob setting produced the row |

The report also counts blocked attempts by term (`blocked by term 1 (poll==ESRCH)`
vs `term 2 (tcp==4)`), so "the gate stayed shut" is never ambiguous again.

### Rungs

| rung | mode | what a reading means |
|---|---|---|
| A | `control` | the truth with nothing touched. `gate 0/128` with `poll==ESRCH` everywhere is what the console already printed |
| B | `noyield` | the `sched_yield` is skipped, so the poll runs before the worker wakes. If `poll==0` and `gate=ran` appear, the ordering lever is confirmed and the worker was the one winning |
| C | `timing` / `timing2` | the worker starts its delete 40 us … 10 ms later while the main thread still yields once. This is the mode that can produce `del2==0` **and** `worker==0` |
| D | `yields` | `sched_yield` 0/1/3. Rising `poll==ESRCH` with more yields proves the count is a real knob |
| E | past the loop | `find_rthdr_twins` / `leak_kaddrs` / `make_karw` run. From here every stop is a **14.04 offset** question, not timing |

Rung E is the interesting one: those three functions are `kaddrs`-dependent
(`k_evf_cv_desc`, `k_filedesc_ofiles`, `k_pid`). If the race clears and the chain
dies inside `find_rthdr_twins`, the failure names the table entry to port.

### Why the errno form is not the fix

Translating `0x00020003 -> 0x80020003` would make the gate *reject* more, not
less: it would turn a real ESRCH into a match. The gate is not the blocker —
`poll==ESRCH` is. Mode `shim` still exists as the honest A/B (force `outs[0]=0`
right before lapse reads it): if the `del2`/`worker` columns do not change with
the shim on, the gate was never the problem.

## Rung 5 - the second clock (noyield log, decoded)

`noyield` on the same console, 128 attempts, and the first term of the gate
stops rejecting:

```
poll == 0x00010004 raw EINTR       128/128
tcp  == 4 (ESTABLISHED)            128/128
gate = blocked                     128/128
blocked by term 2 (tcp==4)         128/128
```

Three facts, and they change the model:

* **`0x00010004` is what 14.04 calls "still there".** It is not an errno and it
  is not the pre-close `ABORTED (4)`. 14.02 returned plain `0` for a live
  request; 14.04 splits the word (`hi=0x0001 lo=0x0004`). The gate compares
  against `0x80020003`, so `0x00010004` passes term 1 on its own. The poll is
  no longer the blocker — dropping the yield fixed exactly what it was supposed
  to fix.
* **`tcp_state` is now 4 on every attempt**, where `control` gave 5 on 123.
  lapse reads `TCP_INFO` from `connected_sock` — the *accept* side — never from
  the socket it just closed. `close(client_sock)` hands the FIN to netisr, and
  netisr needs a scheduler turn to pull it off the loopback queue. The single
  `sched_yield` was giving it that turn. Removing it starves netisr, so the
  accept socket never reaches `CLOSE_WAIT`.
* **So there are two clocks, not one.** The poll wants no yield (worker must
  not delete first); `tcp_state` wants a yield (netisr must process the FIN).
  One `sched_yield` cannot serve both, which is why `control` and `noyield`
  each block the gate on a different term and neither ever opens it.

### The lever: yield *inside* close()

lapse's order is

```
close(client_sock)  ->  race_worker.execute('aio_delete')  ->  sched_yield  ->  poll
```

There is a gap between the close and the worker spawn that no yield currently
uses. A `sched_yield` there is given to netisr only — the worker's delete has
not been posted yet, so it cannot lose the race. That is mode `settle`:

| mode | close settle (yields) | lapse yield | purpose |
|---|---|---|---|
| `settle` | `0 / 1 / 3 / 8` | 0 | **first run** — 0 is the A/B, so one run shows whether settle moves `tcp` at all |
| `settle2` | `20 / 60` | 0 | if 8 is not enough, netisr needs more than a scheduler turn |
| `late` | `1 / 3` | 0 | settle plus a 40 us worker delay in case the worker still lands first |

The per-attempt bucket in the report prints `gate x/y`, `tcp != 4 x/y` and
`live poll x/y` for each settle count, so "did it work" is one line, not an
argument.

**What a win looks like:** any row with `del2 == 0` and `worker == 0` under
`gate=ran`. That is the double free, and from there the chain moves to
`find_rthdr_twins` — which is an offset port, not a timing question.



