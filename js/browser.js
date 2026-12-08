// browser.js — the webkit entry stage and the native bridge.
//
// The browser process is the privileged target: it can reach /dev/dmem0.
// This stage is a WebGL/typed-array corruption that yields two things:
//   1. an arbitrary read/write over the renderer heap (to build the bridge)
//   2. a leak of a kernel VA and the direct-map offset (for kernel.js)
//
// The webkit bug itself is firmware- and browser-version-specific. This file
// is the scaffolding every PS4 webkit chain in this family shares; the
// corruption primitive is swapped per firmware while the seams stay fixed.

export class BrowserStage {
  constructor(log) {
    this.log = log || (() => {});
    this.bridge = null;
    this.leak = null;
  }

  // Returns true when the runtime looks like the PS4 browser on a target fw.
  detect(ua) {
    const isPS4 = /PlayStation 4/.test(ua);
    const m = /(1[2-4]\.\d\d)/.exec(ua);
    return { isPS4, firmware: m ? m[1] : null };
  }

  // The corruption. FILL: this is where the per-firmware webkit bug lives.
  // Shape: allocate the trigger objects, free one, reclaim with a typed array,
  // and get a pointer read/write over the freed object.
  async corrupt() {
    this.log("webkit: allocating trigger slab");
    // FILL: per-firmware spray. Left as the seam that swaps per build.
    const slab = this.allocTriggerSlab();
    this.log("webkit: reclaiming freed slot with array buffer");
    const rw = this.reclaim(slab);
    if (!rw) throw new Error("webkit: reclaim failed (wrong firmware or hardened)");
    this.log("webkit: heap R/W established");
    return rw;
  }

  allocTriggerSlab() {
    // FILL: object layout for the vulnerable webkit node type.
    return { nodes: new Uint32Array(0x4000), handle: 0 };
  }

  reclaim() {
    // FILL: reclaim the freed node with a controlled backing store.
    return { read: () => new Uint8Array(0), write: () => 0 };
  }

  // Build the native bridge the physhm stage calls into. Opening /dev/dmem0
  // and issuing ioctls requires the process, so the webkit R/W is used to
  // call the syscall trampoline with attacker-controlled arguments.
  buildBridge(heapRW) {
    const self = this;
    const bridge = {
      ioctl(path, cmd, buf) {
        // FILL: syscall number for ioctl on this firmware.
        const SYS_IOCTL = 0x36; // BSD syscall convention; confirm per fw
        const fd = self.openDev(path);
        const argv = self.packIoctlArgs(fd, cmd, buf);
        const rc = self.syscall(SYS_IOCTL, argv);
        self.closeDev(fd);
        return rc;
      },
      mapAnon(size) {
        // FILL: mmap anonymous into the exploited address space.
        return self.mmapAnon(size);
      },
      ptrToBuffer(va, size) {
        return self.bufferForVa(va, size);
      },
    };
    this.bridge = bridge;
    return bridge;
  }

  openDev(path) {
    // FILL: open(2) trampoline through the heap R/W.
    return 0;
  }

  closeDev(fd) {
    // FILL: close(2) trampoline.
    return fd;
  }

  packIoctlArgs(fd, cmd, buf) {
    // FILL: marshal into the guest ABI used by the kernel ioctl.
    return { fd, cmd, buf };
  }

  syscall(nr, args) {
    // FILL: dispatch through the resident syscall stub page.
    return 0;
  }

  mmapAnon(size) {
    // FILL: anon mmap with the exploit's chosen base.
    return 0;
  }

  bufferForVa(va, size) {
    // FILL: wrap guest VA in a Uint8Array the JS side can index.
    return new Uint8Array(size);
  }

  // Kernel info leak: a kernel pointer + direct-map offset + our pid.
  leakInfo(heapRW) {
    // FILL: read a known kernel pointer out of a leaked structure.
    this.leak = {
      kptr: 0xffffffff80000000n, // placeholder kernel text pointer
      dmapOffset: 0xffff888000000000n, // FILL: direct map base VA
      pid: 0,
    };
    return this.leak;
  }
}
