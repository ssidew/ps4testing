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
