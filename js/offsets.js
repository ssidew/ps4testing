// offsets.js — per-firmware constants. Everything a build pins lives here.
//
// Each entry is the set of values the chain needs for that firmware.
// FILL markers must be replaced with values dumped from the matching kernel
// (offsets shift every firmware). The shape is stable; the numbers are not.

export const FIRMWARE = {
  "12.00": {
    // FILL: kernel base is ASLR'd; get it from the webkit info leak, not a const.
    // These are the *candidates* / fallback values and the stable symbol deltas.
    sysentDelta: 0x0, // FILL: sysent[] - kbase
    ucredFromPcb: 0x0, // FILL: proc->p_ucred - proc
    curprocGlobal: 0x0, // FILL: global holding current proc pointer - kbase
    sendtoSig: null, // FILL: byte pattern to recover base if leak fails
  },
  "13.00": {
    sysentDelta: 0x0,
    ucredFromPcb: 0x0,
    curprocGlobal: 0x0,
    sendtoSig: null,
  },
  "14.00": {
    sysentDelta: 0x0,
    ucredFromPcb: 0x0,
    curprocGlobal: 0x0,
    sendtoSig: null,
  },
  "14.04": {
    sysentDelta: 0x0,
    ucredFromPcb: 0x0,
    curprocGlobal: 0x0,
    sendtoSig: null,
  },
};

export function tableFor(fw) {
  const t = FIRMWARE[fw];
  if (!t) throw new Error(`offsets: unsupported firmware ${fw}`);
  return t;
}
