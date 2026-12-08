// app.js — wire the chain and drive the UI.
// Stage order: detect -> webkit corrupt -> bridge -> physhm -> kernel -> creds
// -> stage payload -> ring0 jump.

import { BrowserStage } from "./browser.js";
import { attach } from "./physhm.js";
import { Kernel } from "./kernel.js";
import { ElfLoader, makeJumpStub } from "./loader.js";

const $ = (id) => document.getElementById(id);
const logEl = $("log");

function log(line) {
  const t = new Date().toLocaleTimeString([], { hour12: false });
  logEl.textContent += `[${t}] ${line}\n`;
  logEl.scrollTop = logEl.scrollHeight;
}

async function runChain({ firmware, payload }) {
  log(`target firmware ${firmware}, payload ${payload}`);
  try {
    const stage = new BrowserStage(log);
    const detected = stage.detect(navigator.userAgent);
    log(`browser stage: ps4=${detected.isPS4} fw=${detected.firmware || "?"}`);

    const heapRW = await stage.corrupt();
    const bridge = stage.buildBridge(heapRW);
    attach(bridge);
    log("native bridge attached to /dev/dmem0");

    const leak = stage.leakInfo(heapRW);
    const kernel = new Kernel(firmware, leak);
    const base = kernel.resolveBase(leak.kptr);
    log(`kernel base 0x${base.toString(16)}`);

    const ucred = kernel.patchCreds();
    log(`ucred patched at 0x${ucred.toString(16)} — process is root`);
    kernel.disableProtections();

    const loader = new ElfLoader(kernel, log);
    const placed = await loader.load(payload);
    if (!placed.regions.length) throw new Error("loader: no PT_LOAD segments staged");

    const stackPage = kernel.phys.region.pa + 0x2000n;
    const stub = makeJumpStub(placed.regions[0].pa, stackPage);
    kernel.runInKernel(stub);
    log(`ring0 jump issued -> entry 0x${Number(placed.entry).toString(16)}`);
    log("chain complete. payload running.");
    $("status").textContent = "jailbroken";
    $("status").className = "ok";
  } catch (err) {
    log(`FAIL: ${err.message}`);
    $("status").textContent = "failed";
    $("status").className = "err";
  }
}

function isPS4Browser() {
  return /PlayStation 4|PlayStation4/i.test(navigator.userAgent);
}

$("pick").addEventListener("submit", (e) => {
  e.preventDefault();
  if (!isPS4Browser()) {
    log("detected pc!");
    $("status").textContent = "pc";
    $("status").className = "err";
    return;
  }
  const firmware = $("fw").value;
  const picked = document.querySelector('input[name="payload"]:checked');
  const payload = (picked && picked.value === "hen") ? "payload/hen.elf" : "payload/goldhen.elf";
  $("status").textContent = "working";
  $("status").className = "busy";
  runChain({ firmware, payload });
});

// Populate the firmware picker from the offsets table's known builds.
async function init() {
  const { FIRMWARE } = await import("./offsets.js");
  const fw = $("fw");
  for (const version of Object.keys(FIRMWARE)) {
    const opt = document.createElement("option");
    opt.value = version;
    opt.textContent = version;
    fw.appendChild(opt);
  }
  if (FIRMWARE["14.04"]) fw.value = "14.04";
  log("ready. open this page in the PS4 browser to run the chain.");
}

init();
