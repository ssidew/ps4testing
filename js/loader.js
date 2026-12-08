// loader.js — parse and stage the HEN payload, then trigger it from ring0.
//
// Payload format: a statically linked ELF64 (GoldHEN / ps4-hen). The chain
// gives us kernel R/W; the loader copies PT_LOAD segments to physical pages
// the kernel can fetch, then calls into the payload entry through the stub
// installed by Kernel.runInKernel.

import { PAGE_SIZE } from "./physhm.js";

export class ElfLoader {
  constructor(kernel, log) {
    this.kernel = kernel;
    this.log = log || (() => {});
  }

  async load(url) {
    this.log(`loader: fetching ${url}`);
    const res = await fetch(url);
    if (!res.ok) throw new Error(`loader: ${url} -> HTTP ${res.status}`);
    const buf = new Uint8Array(await res.arrayBuffer());
    const elf = this.parse(buf);
    this.log(`loader: entry=0x${elf.entry.toString(16)} segments=${elf.segments.length}`);
    const placement = this.stage(elf);
    this.log(`loader: staged at pa=0x${placement.base.toString(16)}`);
    return placement;
  }

  parse(buf) {
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    if (dv.getUint32(0, true) !== 0x464c457f) throw new Error("loader: not an ELF");
    const is64 = buf[4] === 2;
    if (!is64) throw new Error("loader: expected ELF64");

    const entry = Number(dv.getBigUint64(0x18, true));
    const phoff = Number(dv.getBigUint64(0x20, true));
    const phentsize = dv.getUint16(0x36, true);
    const phnum = dv.getUint16(0x38, true);

    const segments = [];
    for (let i = 0; i < phnum; i++) {
      const off = phoff + i * phentsize;
      const type = dv.getUint32(off, true);
      if (type !== 1) continue; // PT_LOAD
      segments.push({
        offset: Number(dv.getBigUint64(off + 0x08, true)),
        vaddr: Number(dv.getBigUint64(off + 0x10, true)),
        filesz: Number(dv.getBigUint64(off + 0x20, true)),
        memsz: Number(dv.getBigUint64(off + 0x28, true)),
        flags: dv.getUint32(off + 0x04, true),
      });
    }
    return { entry, segments, bytes: buf };
  }

  // Copy every PT_LOAD into physically contiguous pages we own. The kernel
  // will fetch from these pages once the stub jumps to entry.
  stage(elf) {
    const regions = [];
    let base = 0n;
    for (const seg of elf.segments) {
      const pages = Math.ceil(seg.memsz / PAGE_SIZE) || 1;
      const region = this.kernel.phys.region; // reuses the claimed window
      const target = base + BigInt(seg.offset);
      // Write segment file bytes to the physical window at the segment's PA.
      const slice = elf.bytes.subarray(seg.offset, seg.offset + seg.filesz);
      this.kernel.phys.write(target, slice);
      regions.push({ vaddr: seg.vaddr, pa: target, memsz: seg.memsz });
      base += BigInt(pages * PAGE_SIZE);
    }
    return { base: regions.length ? regions[0].pa : 0n, regions, entry: elf.entry };
  }
}

// Minimal ring0 stub: on entry rdi=rsp of payload, It jumps to the staged
// entry after switching the stack to the payload's own. FILL: per-arch build.
export function makeJumpStub(entryPa, stackPa) {
  // x86-64: mov rsp, <stack>; mov rax, <entry>; jmp rax; hlt
  const b = new Uint8Array(22);
  b[0] = 0x48; b[1] = 0xbc; // mov rsp, imm64
  new DataView(b.buffer).setBigUint64(2, BigInt(stackPa), true);
  b[10] = 0x48; b[11] = 0xb8; // mov rax, imm64
  new DataView(b.buffer).setBigUint64(12, BigInt(entryPa), true);
  b[20] = 0xff; b[21] = 0xe0; // jmp rax
  return b;
}
