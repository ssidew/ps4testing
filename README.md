# dmem0 / physhm — PS4 jailbreak site

A static site you open in the PS4 browser. It runs a chain:

```
webkit corruption  ->  native bridge  ->  /dev/dmem0 physhm retarget
     ->  arbitrary physical R/W  ->  kernel base  ->  ucred patch
     ->  ELF stage  ->  ring0 jump  ->  HEN
```

## The bug

`/dev/dmem0` backs a user mapping with a page from the physical heap manager
(`physhm`). Its retarget ioctl takes `{va, pa, len}` and is meant to reject any
`pa` outside the physical range the caller owns. That check is missing, so the
caller can repoint its own mapping at any physical page — kernel text, the
direct map, the ucred. `js/physhm.js` is that primitive.

The webkit stage in `js/browser.js` gets the process R/W needed to reach the
device and leaks a kernel pointer plus the direct-map offset. `js/kernel.js`
turns physical access into kernel read/write and patches creds. `js/loader.js`
stages the HEN ELF and issues the ring0 jump.

## Files

- `index.html`, `style.css` — the launcher
- `kern.html` — console-facing kernel step: core modules, device check, then the
  afterglow or lapse chain, with the race lab wired in
- `probe.html` — userland JSC-stage probe (7 instrumented stages, no kernel code)
- `js/app.js` — chain wiring, UI
- `js/browser.js` — webkit stage + native bridge (device ioctl / mmap trampolines)
- `js/physhm.js` — the dmem0 retarget primitive, physical R/W
- `js/offsets.js` — per-firmware constants (all FILL)
- `js/kernel.js` — kernel R/W, base recovery, cred patch, protections off
- `js/loader.js` — ELF parse/stage, jump stub
- `js/race.js` — lapse race lab: per-attempt accounting for the aio/ipv6 race,
  errno calibration, worker-delay and `sched_yield` sweeps
- `GUESSES.md` — the rung ladder, including the decoded 14.04 race evidence
- `DEPLOY.md` — Pages deployment, token setup, verification, rollback

## What is fixed vs. what you fill

The architecture is the whole chain. Every value that moves per build is a
`FILL` seam: ioctl cmd numbers in `physhm.js`, the webkit corruption in
`browser.js`, the struct deltas in `offsets.js`, the protection addresses in
`kernel.js`.

Recover the deltas by dumping the matching kernel and diffing symbols; confirm
the ioctl numbers against the dmem0 `cdevsw` entry for your build. Once the
`offsets.js` table for a firmware is filled, the rest of the chain runs as-is.

## Deploy

Any static host. GitHub Pages: push the folder contents to the repo root, enable
Pages, browse `https://<user>.github.io/<repo>/` on the PS4.

One command for this folder:

```powershell
.\deploy.ps1 -DryRun      # show the diff
.\deploy.ps1              # push to ssidew/ps4testing@main
```

Needs a PAT in `$env:GH_TOKEN` (Contents: Read and write). Full steps, token
setup, verification and rollback: `DEPLOY.md`.

Serve locally:

```powershell
.\serve.ps1               # prints the LAN URL for the console
```

Then open `http://<pc-ip>:8080/kern.html` in the PS4 browser. The console still
needs internet access — `kern.html` loads the chain modules from
`https://webkitty.arabpixel.net/src/wobkot/`.

## Payloads

Drop the target `*.elf` into `payload/hen.elf` / `payload/goldhen.elf`. The
loader reads whichever the radio selects.

## Notes

- Ring0 work is unforgiving: a bad `pa` in a retarget write can panic the
  console. Run it on the console you intend to keep at the firmware you dumped.
- The browser stage only fires inside the PS4 browser; on a desktop it stops at
  the corruption step by design.
