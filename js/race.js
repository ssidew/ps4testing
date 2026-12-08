/* js/race.js -- lapse race lab (14.04)
 *
 * Instrumentation and retiming for the aio/ipv6 chain. Nothing here writes
 * kernel memory; every wrapper calls the real syscall in the real order and
 * records what it returned.
 *
 * WHAT LAPSE ACTUALLY MEASURES
 * ----------------------------
 * `process_aio(op, ids, offset, count)` writes every result through
 * `outs.buffer.data()` -- outs[0] -- whatever the op or the id offset is.
 * The worker is the only writer of outs[1], because lapse hands it
 * `outs.buffer.data().add(4)`.
 *
 *   count 3  cancel|poll   before the close   -> outs[0]
 *   count 1  poll          after the close    -> outs[0]   (the gate reads this)
 *   count 1  delete        behind the gate    -> outs[0]   (race_errs[0])
 *   worker   delete        its own context    -> outs[1]   (race_errs[1])
 *
 * The gate is
 *
 *   if (outs[0] !== 0x80020003 && tcp_state !== 4) { delete(ids, 1); won = true }
 *
 * so a win needs the single-id poll to come back with the request still there,
 * the socket to have moved off ESTABLISHED, and then both deletes to return 0.
 *
 * The 14.04 logs read, in order:
 *
 *   control (one sched_yield)  poll == 0x80020003 ESRCH on 128/128, gate blocked
 *   noyield  (no sched_yield)  poll == 0x00010004 on 128/128 (alive), but
 *                              tcp_state == 4 ESTABLISHED, gate blocked on term 2
 *
 * So there are two clocks in this loop, not one. The worker is pinned to
 * MAIN_CORE at RTP and one yield is enough to let its delete finish before the
 * poll; zero yields keeps the poll alive but also starves netisr, so the FIN
 * from close(client_sock) is still sitting on the loopback queue when lapse
 * reads TCP_INFO from connected_sock. lapse reads the *accept* side.
 *
 * The lever is therefore the yield inside close(): it fires after the FIN is
 * sent and before race_worker.execute('aio_delete') is called, so it can give
 * the core to netisr without giving it to the worker.
 *
 * Public API (window.Race):
 *   Race.install({ mode, log })   capture the table, calibrate, wrap
 *   Race.hookThread()             wrap Thread.prototype.execute
 *   Race.report(log)              folded table + verdict
 *   Race.debug(line)              consume a logger.debug line (true = eaten)
 *   Race.begin() / Race.result()
 */
(function (global) {
  "use strict";
  if (global.Race) return;

  /* ------------------------------------------------------------------ */
  /* errno                                                               */
  /* ------------------------------------------------------------------ */
  var ERRNO = {
    1: "EPERM", 2: "ENOENT", 3: "ESRCH", 4: "EINTR", 5: "EIO", 6: "ENXIO",
    7: "E2BIG", 8: "ENOEXEC", 9: "EBADF", 10: "ECHILD", 11: "EDEADLK",
    12: "ENOMEM", 13: "EACCES", 14: "EFAULT", 15: "ENOTBLK", 16: "EBUSY",
    17: "EEXIST", 18: "EXDEV", 19: "ENODEV", 20: "ENOTDIR", 21: "EISDIR",
    22: "EINVAL", 23: "ENFILE", 24: "EMFILE", 25: "ENOTTY", 26: "ETXTBSY",
    27: "EFBIG", 28: "ENOSPC", 29: "ESPIPE", 30: "EROFS", 31: "EMLINK",
    32: "EPIPE", 33: "EDOM", 34: "ERANGE", 35: "EAGAIN", 36: "EINPROGRESS",
    37: "EALREADY", 38: "ENOTSOCK", 39: "EDESTADDRREQ", 40: "EMSGSIZE",
    41: "EPROTOTYPE", 42: "ENOPROTOOPT", 43: "EPROTONOSUPPORT",
    44: "ESOCKTNOSUPPORT", 45: "EOPNOTSUPP", 46: "EPFNOSUPPORT",
    47: "EAFNOSUPPORT", 48: "EADDRINUSE", 49: "EADDRNOTAVAIL",
    50: "ENETDOWN", 51: "ENETUNREACH", 52: "ENETRESET", 53: "ECONNABORTED",
    54: "ECONNRESET", 55: "ENOBUFS", 56: "EISCONN", 57: "ENOTCONN",
    58: "ESHUTDOWN", 59: "ETOOMANYREFS", 60: "ETIMEDOUT", 61: "ECONNREFUSED",
    62: "ELOOP", 63: "ENAMETOOLONG", 64: "EHOSTDOWN", 65: "EHOSTUNREACH",
    66: "ENOTEMPTY", 67: "EPROCLIM", 68: "EUSERS", 69: "EDQUOT",
    70: "ESTALE", 71: "EREMOTE", 72: "EBADRPC", 73: "ERPCMISMATCH",
    74: "EPROGUNAVAIL", 75: "EPROGMISMATCH", 76: "EPROCUNAVAIL",
    77: "ENOLCK", 78: "ENOSYS", 79: "EFTYPE", 80: "EAUTH", 81: "ENEEDAUTH",
    82: "EIDRM", 83: "ENOMSG", 84: "EOVERFLOW", 85: "ECANCELED",
    86: "EILSEQ", 87: "ENOATTR", 88: "EDOOFUS", 89: "EBADMSG",
    90: "EMULTIHOP", 91: "ENOLINK", 92: "EPROTO", 93: "ENOTCAPABLE"
  };

  var ESRCH_SCE = 0x80020003;     // what lapse compares outs[0] against
  var TCP_ESTABLISHED = 4;
  var TCP_CLOSE_WAIT = 5;         // TCPS_ESTABLISHED / TCPS_CLOSE_WAIT in the kernel

  function u32(v) { return Number(v) >>> 0; }

  function hex(v, w) {
    var s = u32(v).toString(16);
    while (w && s.length < w) s = "0" + s;
    return "0x" + s;
  }

  function pad(v, w) {
    var s = String(v);
    while (s.length < w) s = " " + s;
    return s;
  }

  function pct(a, b) { return b ? Math.round(a * 100 / b) + "%" : "0%"; }

  function isErr(v, n) { return v !== null && v !== undefined && (u32(v) & 0xffff) === n; }

  function decode(v) {
    v = u32(v);
    if (v === 0) return "0";
    var base = v & 0xffff0000, low = v & 0xffff;
    var name = ERRNO[low] || ("errno " + low);
    if (base === 0x80020000) return "SCE_KERNEL_ERROR_" + name;
    if (base === 0x00020000) return "SCE_KERNEL_ERROR_" + name + " [no sign bit]";
    if (base === 0x80010000) return "SCE_" + name + " [base 0x8001]";
    if (v < 0x10000) return name + " [" + v + "]";
    return "raw " + name;
  }

  /* a poll slot is not always an errno: 3 and 4 are aio states here
   * (AIO_STATE_COMPLETE / AIO_STATE_ABORTED), so name them as states.
   * 14.04 hands back a *tagged* word for a live request -- 0x00010004,
   * 0x00020003 -- so split the halves and name both instead of calling
   * the whole thing an errno. */
  var AIO_STATE = { 0: "alive/0", 1: "state 1", 2: "state 2", 3: "COMPLETE", 4: "ABORTED" };

  function pollName(v) {
    if (v === null || v === undefined) return "?";
    v = u32(v);
    var low = v & 0xffff, high = (v >>> 16) & 0xffff;
    if (!(v & 0x80000000) && high > 0 && low < 8) {
      return "split hi=" + hex(high, 4) + " lo=" + hex(low, 4) +
             " (lo=" + (AIO_STATE[low] || low) + ")";
    }
    if (isErr(v, 3)) return decode(v);
    if (v < 8) return AIO_STATE[v] + " (" + v + ")";
    return decode(v);
  }

  /* ------------------------------------------------------------------ */
  var S = {
    on: false,
    mode: "control",
    rows: [],
    spin: [0],
    yields: [1],
    settle: [0],
    shim: false,
    shimTcp: false,
    log: function () {},
    cal: null,
    outsBase: null,   // address of outs[0], learned from the first poll
    forward: null,    // what the forwarding poll left in outs[0]
    workerSpin: null, // the delay list baked into the registered worker
    closes: [],
    calls: [],
    dropped: 0
  };

  var raw = {};

  function log(m, cls) {
    try { S.log(m, cls); } catch (e) {}
  }

  /* ------------------------------------------------------------------ */
  function callReal(real, args) { return real.invoke.apply(real, args); }

  function view(addr) {
    if (typeof arw === "undefined" || !arw || !addr) return null;
    try { return arw.view(addr); } catch (e) { return null; }
  }

  function readU32(addr, index) {
    var v = view(addr);
    if (!v) return null;
    try { return u32(v.getUint32(index * 4, true)); } catch (e) { return null; }
  }

  function writeU32(addr, index, value) {
    var v = view(addr);
    if (!v) return false;
    try { v.setUint32(index * 4, u32(value), true); return true; } catch (e) { return false; }
  }

  /* the whole 4-word window a single-id result can occupy. If the kernel
   * fills SceKernelAioResult entries (8 bytes of return_value + state) the
   * state shows in word 2; if it fills one u32 per id, word 0 is the whole
   * answer. One dump settles the layout. */
  function words(addr, n) {
    var v = view(addr);
    if (!v) return null;
    var out = [];
    for (var i = 0; i < (n || 4); i++) {
      try { out.push(u32(v.getUint32(i * 4, true))); } catch (e) { break; }
    }
    return out;
  }

  function wstr(list) {
    if (!list || !list.length) return "-";
    var parts = [];
    for (var i = 0; i < list.length; i++) parts.push(hex(list[i], 8));
    return parts.join(" ");
  }

  function readU8(addr, off) {
    var v = view(addr);
    if (!v) return null;
    try { return v.getUint8 ? v.getUint8(off) : null; } catch (e) { return null; }
  }

  function writeU8(addr, off, val) {
    var v = view(addr);
    if (!v) return false;
    try { if (v.setUint8) { v.setUint8(off, val & 0xff); return true; } } catch (e) {}
    return false;
  }

  function capture(name) {
    if (raw[name]) return raw[name];
    var real = null;
    try { real = fn[name]; } catch (e) {}
    if (!real || typeof real.invoke !== "function") return null;
    raw[name] = real;
    return real;
  }

  function wrap(name, handler) {
    var real = capture(name);
    if (!real) return false;
    fn[name] = {
      addr: real.addr, id: real.id, chain: real.chain,
      invoke: function () { return handler(real, arguments); }
    };
    return true;
  }

  /* lapse declares `outs` at top level, so other scripts see it as a global
   * lexical binding. Referencing it before lapse loads throws -- guard it. */
  function globalOuts(i) {
    try { return u32(outs[i]); } catch (e) { return null; }
  }

  /* ------------------------------------------------------------------ */
  function row() { return S.rows.length ? S.rows[S.rows.length - 1] : null; }

  function nextRow() {
    var r = {
      n: S.rows.length + 1,
      poll: null,    // outs[0] right after the single-id race poll
      plog: null,    // outs[0] as lapse itself logged it (`poll_err:`)
      pre: null,     // outs[0] from the pre-close cancel|poll
      gate: false,   // did lapse reach the second delete?
      del2: null,    // outs[0] right after the gate's delete  (race_errs[0])
      slot: null,    // outs[1] right after the gate's delete
      fin0: null,    // outs[0] at `race_errs:` -- after `await race_task`
      fin1: null,    // outs[1] at `race_errs:` -- the worker's own result
      shimmed: false,
      tcpFaked: false,
      wPre: null, wPoll: null, wDel: null, wEnd: null,
      tcp: null, spin: null, work: null, yields: null, settle: null
    };
    S.rows.push(r);
    return r;
  }

  /* sweep index comes from the attempt number, so buckets cannot drift */
  function tick() { return Math.max(0, S.rows.length - 1); }

  /* ------------------------------------------------------------------ */
  /* calibration: what form does errno 3 take on this kernel?            */
  /* ------------------------------------------------------------------ */
  function probeBogus(id, kind) {
    var ids = new Uint32Array(1), out = new Uint32Array(8);
    ids[0] = id;
    var ia = ids.buffer.data(), oa = out.buffer.data();
    try {
      if (kind === "poll") raw.aio_multi_poll.invoke(ia, 1, oa);
      else if (kind === "delete") raw.aio_multi_delete.invoke(ia, 1, oa);
    } catch (e) {
      return { call: kind, id: id, threw: String((e && e.message) || e) };
    }
    return { call: kind, id: id, outs0: u32(out[0]), w: words(oa, 8) };
  }

  function calibrate() {
    var cal = { probes: [], bogus: null, form: "unknown", note: "" };
    if (!raw.aio_multi_poll) {
      cal.note = "aio_multi_poll unavailable -- encoding not observable";
      return cal;
    }
    cal.probes.push(probeBogus(0xdeadbe01, "poll"));
    cal.probes.push(probeBogus(0xdeadbe01, "delete"));

    for (var i = 0; i < cal.probes.length; i++) {
      var p = cal.probes[i];
      if (p.call === "poll" && p.outs0 && isErr(p.outs0, 3)) { cal.bogus = p.outs0; break; }
    }
    if (cal.bogus === null) {
      cal.note = "bogus id did not produce errno 3 -- encoding not observable";
    } else if (cal.bogus === ESRCH_SCE) {
      cal.form = "sce";
      cal.note = "dead id polls as " + hex(cal.bogus, 8) + " -- SCE form, matches lapse's constant";
    } else {
      cal.form = "low";
      cal.note = "dead id polls as " + hex(cal.bogus, 8) +
                 " -- errno 3 without the sign bit; lapse compares " + hex(ESRCH_SCE, 8) +
                 ", so its gate passes on the stale slot for the wrong reason";
    }
    return cal;
  }

  /* ------------------------------------------------------------------ */
  /* worker rewrite: spin, then delete, report both durations            */
  /* ------------------------------------------------------------------ */
  function workerSource(original) {
    return [
      "() => {",
      "  var SPIN = " + JSON.stringify(S.spin) + ";",
      "  var k = (self.__raceN | 0); self.__raceN = k + 1;",
      "  var i = k % SPIN.length, sp = SPIN[i];",
      "  var P = (typeof performance !== 'undefined' && performance.now) ? performance : Date;",
      "  var hi = (P !== Date);",
      "  var t0 = P.now();",
      "  if (sp > 0) {",
      "    if (hi) { while (P.now() - t0 < sp) {} }",
      "    else { for (var j = 0, lim = sp * 400; j < lim; j++) {} }",
      "  }",
      "  var t1 = P.now();",
      "  var r = (" + original + ")();",
      "  return [i, t1 - t0, P.now() - t1, r];",
      "}"
    ].join("\n");
  }

  /* ------------------------------------------------------------------ */
  /* settle = how many sched_yield calls run *inside* close(), after the real
   * close returns and before lapse spawns the worker. That window is the only
   * one where the CPU can be handed to netisr without handing it to the
   * worker's delete, so it is the only lever that moves tcp_state off
   * ESTABLISHED without costing the poll. */
  var MODES = {
    control: { label: "control -- 14.02 order, measure only",       spin: [0],                 yields: [1],       settle: [0],          shim: false, shimTcp: false },
    noyield: { label: "skip sched_yield (poll runs first)",         spin: [0],                 yields: [0],       settle: [0],          shim: false, shimTcp: false },
    settle:  { label: "yield in close 0/1/3/8, skip lapse yield",   spin: [0],                 yields: [0],       settle: [0, 1, 3, 8], shim: false, shimTcp: false },
    settle2: { label: "yield in close 20/60, skip lapse yield",     spin: [0],                 yields: [0],       settle: [20, 60],     shim: false, shimTcp: false },
    shim:    { label: "force term 1 open (outs[0]=0)",              spin: [0],                 yields: [1],       settle: [0],          shim: true,  shimTcp: false },
    shim2:   { label: "open both gate terms (no yield)",            spin: [0],                 yields: [0],       settle: [0],          shim: true,  shimTcp: true  },
    shim2y:  { label: "open both gate terms (yield 1)",             spin: [0],                 yields: [1],       settle: [0],          shim: true,  shimTcp: true  },
    timing:  { label: "worker delay 0/40/150/500 us",               spin: [0, 40, 150, 500],   yields: [1],       settle: [0],          shim: false, shimTcp: false },
    timing2: { label: "worker delay 1/3/10 ms",                     spin: [1000, 3000, 10000], yields: [1],       settle: [0],          shim: false, shimTcp: false },
    yields:  { label: "sched_yield 0/1/3",                          spin: [0],                 yields: [0, 1, 3], settle: [0],          shim: false, shimTcp: false },
    both:    { label: "delay 150/500 us + yield 0/1",               spin: [150, 500],          yields: [0, 1],    settle: [0],          shim: false, shimTcp: false },
    late:    { label: "settle close 1/3 + worker delay 0/40 us",    spin: [0, 40],             yields: [0],       settle: [1, 3],       shim: false, shimTcp: false }
  };

  function install(opts) {
    opts = opts || {};
    S.mode = MODES[opts.mode] ? opts.mode : "control";
    var mode = MODES[S.mode];
    S.spin = mode.spin.slice();
    S.yields = mode.yields.slice();
    S.settle = (mode.settle && mode.settle.length) ? mode.settle.slice() : [0];
    S.log = opts.log || S.log;
    S.rows = []; S.closes = []; S.calls = []; S.dropped = 0;
    S.outsBase = null; S.forward = null; S.workerSpin = null;

    if (typeof fn === "undefined" || !fn) {
      log("    race lab: no syscall table -- install after rop.init()", "bad");
      S.on = false;
      return false;
    }
    S.on = true;

    capture("aio_multi_poll");
    capture("aio_multi_delete");
    capture("aio_multi_cancel");
    capture("sched_yield");

    S.cal = calibrate();
    S.shim = !!mode.shim;
    S.shimTcp = !!mode.shimTcp;

    ["aio_multi_poll", "aio_multi_delete", "aio_multi_cancel"].forEach(function (name) {
      var ok = wrap(name, function (real, args) {
        var count = u32(args[1]) || 1, outsAddr = args[2];
        var ret = callReal(real, args);
        if (name === "aio_multi_poll") onPoll(count, outsAddr);
        if (name === "aio_multi_delete") onDelete(count, outsAddr, ret);
        record(name, count, ret, outsAddr);
        return ret;
      });
      if (!ok) log("    race lab: fn." + name + " missing -- not wrapped", "bad");
    });

    /* close(): with SO_LINGER armed, soclose sleeps; that sleep is the window.
     * The *client* close is the one that matters -- lapse closes it, then
     * spawns the worker, then polls. A yield here fires before the worker
     * exists, so it cannot lose the race; it only lets netisr pull the FIN
     * off the loopback queue, which is what moves connected_sock off
     * ESTABLISHED. lapse reads TCP_INFO from connected_sock, never from the
     * socket it just closed. */
    wrap("close", function (real, args) {
      var t0 = now();
      var r = callReal(real, args);
      if (S.closes.length < 2048) S.closes.push(+(now() - t0).toFixed(2));
      var rw = row();
      if (r === 0 && rw && rw.pre !== null && !rw.gate && rw.settle === null) {
        var n = S.settle[tick() % S.settle.length];
        rw.settle = n;
        for (var i = 0; i < n; i++) {
          if (!raw.sched_yield) break;
          callReal(raw.sched_yield, []);
        }
      }
      return r;
    });

    /* diagnostics only: TCP_INFO's first byte is the state lapse compares.
     * With shimTcp on, ESTABLISHED is rewritten to CLOSE_WAIT *before lapse
     * reads it*, so the gate's second term cannot block the attempt. The
     * kernel state is untouched and verify still needs real zeros, so a win
     * under this shim is still a real win -- it just cannot be faked. */
    wrap("getsockopt", function (real, args) {
      var r = callReal(real, args);
      if (S.shimTcp && r === 0 && args[3]) {
        var st = readU8(args[3], 0);
        if (st === TCP_ESTABLISHED) {
          if (writeU8(args[3], 0, TCP_CLOSE_WAIT)) {
            var rr = row();
            if (rr) rr.tcpFaked = true;
          }
        }
      }
      return r;
    });

    /* sched_yield() is the main thread handing the core to the worker, which
     * is pinned to that same core at RTP. One yield is enough to let the
     * worker delete before the poll; zero means the poll runs untouched. */
    wrap("sched_yield", function (real, args) {
      var n = S.yields[tick() % S.yields.length];
      var r = 0;
      for (var i = 0; i < n; i++) r = callReal(real, args);
      var rw = row();
      if (rw) rw.yields = n;
      return r;
    });

    hookThread();

    log("    race lab: mode " + S.mode + " -- " + mode.label, "cand");
    if (S.cal.note) log("    race lab: " + S.cal.note, "cand");
    return true;
  }

  /* thread.js only exists after lapse calls load_script('src/wobkot/thread.js'),
   * so kern.html calls this from that load too. */
  function hookThread() {
    var TP = (typeof Thread !== "undefined" && Thread && Thread.prototype) ? Thread.prototype : null;
    if (!TP || typeof TP.execute !== "function") return false;
    if (TP.__raceHooked) return true;
    var realExec = TP.execute;
    TP.__raceHooked = true;
    TP.execute = function (name, a, b) {
      var args = Array.prototype.slice.call(arguments);
      if (name === "register" && a === "aio_delete" && typeof b === "string") {
        args[2] = workerSource(b);
        S.workerSpin = S.spin.slice();
        log("    race lab: worker aio_delete wrapped (delay " + S.spin.join("/") + " us)", "cand");
      }
      var p = realExec.apply(this, args);
      if (name === "aio_delete" && p && typeof p.then === "function") {
        p = p.then(function (v) {
          var r = row();
          if (r && v && v.length >= 4) {
            r.spin = v[0];
            r.work = +Number(v[2]).toFixed(3);
          }
          return (v && v.length) ? v[3] : v;
        });
      }
      return p;
    };
    log("    race lab: Thread.prototype.execute hooked", "cand");
    return true;
  }

  /* process_aio() always writes through `outs.buffer.data()`, which is outs[0],
   * whatever the op or the id offset. So every main-thread result lands in the
   * same slot and is told apart by the request count:
   *
   *   count 3   `AIO_OP_CANCEL | AIO_OP_POLL` before the close -> pre
   *   count 1   `AIO_OP_POLL` after the close                    -> poll (the gate reads this)
   *   count 1   `AIO_OP_DELETE` behind the gate                  -> del2
   *   count 3   the trailing `AIO_OP_DELETE` cleanup
   *
   * The worker is the only writer of outs[1], because lapse hands it
   * `outs.buffer.data().add(4)`. */
  function onPoll(count, outsAddr) {
    if (S.outsBase === null && outsAddr) S.outsBase = outsAddr;  // process_aio never offsets it
    var v = readU32(outsAddr, 0);
    if (v === null) v = globalOuts(0);
    var r = row();
    if (!r) return;

    if (count !== 1) {
      S.forward = v;
      if (r.pre === null) { r.pre = v; r.wPre = words(outsAddr, 4); }
      return;
    }

    /* record the real value *before* any shim rewrites it -- lapse logs
     * after this point, so poll_err cannot be trusted in shim mode */
    r.poll = v;
    r.wPoll = words(outsAddr, 4);
    if (S.shim && v !== null) {
      var base = (S.outsBase === null) ? outsAddr : S.outsBase;
      if (writeU32(base, 0, 0)) r.shimmed = true;
    }
  }

  /* The only single-id delete on the main thread is lapse's post-gate delete:
   * the worker's runs in its own context and never passes through here. Its
   * return value is what verify reads as race_errs[0]. */
  function onDelete(count, outsAddr, ret) {
    if (count !== 1) return;
    var r = row();
    if (!r) return;
    var d = readU32(outsAddr, 0);
    if (d === null) d = globalOuts(0);
    r.gate = true;
    r.del2 = (d === null || d === undefined) ? u32(ret) : d;
    r.slot = readU32(outsAddr, 1);
    if (r.slot === null) r.slot = globalOuts(1);
    r.wDel = words(outsAddr, 4);
  }

  function record(name, count, ret, outsAddr) {
    if (S.calls.length < 4096) {
      S.calls.push({ sys: name, count: count, ret: u32(ret), out0: readU32(outsAddr, 0) });
    } else S.dropped++;
  }

  /* ------------------------------------------------------------------ */
  function debug(m) {
    if (!S.on) return false;
    if (/^Attempt AIO double free race/.test(m)) {
      /* the previous attempt's tail (cleanup delete, worker result) is
       * complete by now -- snapshot the slot window before starting over */
      var prev = row();
      if (prev && prev.wEnd === null && S.outsBase) prev.wEnd = words(S.outsBase, 4);
      nextRow();
      return true;
    }
    if (/^aio_ids/.test(m)) return true;
    if (/^tcp_state/.test(m)) {
      var b = row();
      if (b) b.tcp = num((m.split(": ")[1] || "").trim());
      return true;
    }
    /* lapse logs outs[0] immediately after the race poll and again after the
     * worker promise resolves. Those two lines are the ground truth; the
     * wrappers only guess at the same values a few instructions earlier. */
    if (/^poll_err/.test(m)) {
      var p = row();
      if (p) p.plog = errval(m);
      return true;
    }
    if (/^race_errs/.test(m)) {
      var f = row();
      if (f) {
        f.fin0 = errval(m, 0);
        f.fin1 = errval(m, 1);
        if (f.fin1 === null) f.fin1 = globalOuts(1);
        f.wEnd = words(S.outsBase, 4);
      }
      return true;
    }
    if (/^(client_sock|connected_sock|server_sock|spawn race|race worker)/.test(m)) return true;
    return false;
  }

  /* `poll_err: 0x80020003` / `race_errs: 0x0,0x80020003` -> u32 */
  function errval(line, idx) {
    var tail = line.split(/:\s*/)[1] || "";
    var parts = tail.split(/\s*,\s*/);
    var pick = (idx === undefined) ? parts[0] : parts[idx];
    if (pick === undefined || pick === "") return null;
    var v = parseInt(pick.replace(/^0x/i, ""), 16);
    return isNaN(v) ? null : u32(v);
  }

  function num(v) {
    if (v === null || v === undefined) return null;
    var n = parseInt(String(v), 10);
    return isNaN(n) ? null : n;
  }

  /* ------------------------------------------------------------------ */
  function stat(list) {
    if (!list.length) return null;
    var s = list.slice().sort(function (a, b) { return a - b; });
    return { n: s.length, min: s[0], med: s[(s.length / 2) | 0], max: s[s.length - 1] };
  }

  function report(printer) {
    var out = printer || log;
    var rows = S.rows, n = rows.length;
    if (!n) { out("    race lab: no attempts recorded", "bad"); return; }

    out("");
    out("--- race lab · " + n + " attempts · mode " + S.mode + " ---", "cand");

    if (S.cal && S.cal.note) {
      out("    errno form: " + S.cal.note, S.cal.form === "sce" ? "ok" : "cand");
      for (var q = 0; q < S.cal.probes.length; q++) {
        var p = S.cal.probes[q];
        if (p.threw) out("      " + p.call + "(bogus id) threw: " + p.threw, "bad");
        else {
          out("      " + p.call + "(bogus id) -> " + hex(p.outs0, 8) + " " + decode(p.outs0));
          if (p.w) out("        words: " + wstr(p.w));
        }
      }
    }
    out("    outs[0] after the pre-close cancel|poll: " +
        (S.forward === null ? "?" : hex(S.forward, 8) + " " + pollName(S.forward)));
    out("    gate: outs[0] !== 0x80020003 && tcp_state !== 4");
    out("    shim: " + (S.shim ? "ON -- outs[0] forced to 0 before lapse reads it"
                              : "off -- lapse sees the raw slot"));
    out("    tcp shim: " + (S.shimTcp ? "ON -- ESTABLISHED rewritten to CLOSE_WAIT before lapse compares"
                                     : "off -- lapse compares the real TCP state"));
    if (S.workerSpin) {
      var baked = S.workerSpin.join("/"), want = S.spin.join("/");
      out("    worker delays baked in: " + baked + " us" +
          (baked === want ? "" : "  <- registered before install; rerun to apply " + want));
    } else {
      out("    worker delays baked in: none recorded -- the worker was never re-registered");
    }

    var bags = {}, order = [];
    var drift = 0;
    var pollOf = function (r) {
      /* with the shim on, lapse logs the forced 0 -- use the wrapper's
       * pre-shim read, which is the kernel's real answer */
      if (r.shimmed && r.poll !== null) return r.poll;
      return (r.plog !== null) ? r.plog : r.poll;
    };
    for (var i = 0; i < n; i++) {
      var r = rows[i];
      var pv = pollOf(r);
      if (!r.shimmed && r.plog !== null && r.poll !== null && r.plog !== r.poll) drift++;
      var key = "poll=" + (pv === null ? "?" : hex(pv, 8) + " " + pollName(pv)) +
                "  tcp=" + (r.tcp === null ? "?" : r.tcp) +
                (r.tcpFaked ? "(faked)" : "") +
                "  gate=" + (r.gate ? "ran" : "blocked") +
                "  del2=" + (r.del2 === null ? "-" : hex(r.del2, 8) + " " + decode(r.del2)) +
                "  worker=" + (r.fin1 === null ? "-" : hex(r.fin1, 8) + " " + decode(r.fin1)) +
                (r.spin === null ? "" : "  delay=" + S.spin[r.spin]) +
                (r.yields === null ? "" : "  yield=" + r.yields) +
                (r.settle === null ? "" : "  settle=" + r.settle);
      if (!bags[key]) { bags[key] = 0; order.push(key); }
      bags[key]++;
    }
    out("    outcomes:");
    for (var k = 0; k < order.length; k++) {
      out("      " + pad(bags[order[k]], 4) + " x  " + order[k]);
    }
    if (drift) {
      out("    wrapped poll read != lapse's own poll_err on " + drift + "/" + n +
          " attempts -- the wrapper is reading a different moment, trust poll_err", "bad");
    }

    var last = rows[rows.length - 1];
    out("    raw result window (outs[0..3]) -- last attempt:");
    out("      after cancel|poll : " + wstr(last.wPre));
    out("      after race poll   : " + wstr(last.wPoll));
    out("      after gate delete : " + (last.gate ? wstr(last.wDel) : "- (gate blocked)"));
    out("      end of attempt    : " + wstr(last.wEnd));
    var opened = rows.filter(function (r) { return r.gate; });
    var tagged = function (v) {
      if (v === null) return false;
      return !(u32(v) & 0x80000000) && ((u32(v) >>> 16) & 0xffff) > 0 && (u32(v) & 0xffff) < 8;
    };
    var alive0 = rows.filter(function (r) { return pollOf(r) === 0; });
    var split  = rows.filter(function (r) { return tagged(pollOf(r)); });
    var lost   = rows.filter(function (r) { return isErr(pollOf(r), 3); });
    var st4    = rows.filter(function (r) { return pollOf(r) === 4; });
    var other  = rows.filter(function (r) {
      var v = pollOf(r);
      return v !== null && v !== 0 && v !== 4 && !isErr(v, 3) && !tagged(v);
    });
    var tcpEst = rows.filter(function (r) { return r.tcp === 4 && !r.tcpFaked; });
    var tcpOther = rows.filter(function (r) { return r.tcp !== null && r.tcp !== 4 && !r.tcpFaked; });
    var tcpFaked = rows.filter(function (r) { return r.tcpFaked; });
    var delOk  = rows.filter(function (r) { return r.gate && r.del2 === 0; });
    var slotOk = rows.filter(function (r) { return r.gate && r.fin1 === 0; });
    var won    = rows.filter(function (r) { return r.gate && r.del2 === 0 && r.fin1 === 0; });

    /* why each blocked attempt never reached the delete: the gate is two terms */
    var blockedByPoll = rows.filter(function (r) { return !r.gate && isErr(pollOf(r), 3); });
    var blockedByTcp  = rows.filter(function (r) { return !r.gate && !isErr(pollOf(r), 3); });

    out("");
    out("    gate reached the second delete : " + opened.length + "/" + n);
    out("    poll == 0   (14.02's alive value): " + alive0.length + "/" + n);
    out("    poll == 0x00010004 (14.04 alive) : " + split.length + "/" + n);
    out("    poll == ESRCH (id is gone)       : " + lost.length + "/" + n);
    if (st4.length)   out("    poll == 4   (bare ABORTED)       : " + st4.length + "/" + n);
    if (other.length) out("    poll == other                    : " + other.length + "/" + n);
    out("    tcp_state == 4 (ESTABLISHED)     : " + tcpEst.length + "/" + n);
    if (tcpOther.length) out("    tcp_state != 4                   : " + tcpOther.length + "/" + n);
    if (tcpFaked.length) out("    tcp faked to 5 by the shim       : " + tcpFaked.length + "/" + n);
    if (blockedByPoll.length) out("    blocked by term 1 (poll==ESRCH)  : " + blockedByPoll.length + "/" + n);
    if (blockedByTcp.length)  out("    blocked by term 2 (tcp==4)       : " + blockedByTcp.length + "/" + n);
    out("    race_errs[0] == 0 (main delete)  : " + delOk.length + "/" + opened.length + " opened, " + n + " attempts");
    out("    race_errs[1] == 0 (worker delete): " + slotOk.length + "/" + opened.length + " opened, " + n + " attempts");
    out("    BOTH -- that is the win        : " + won.length + "/" + n);

    if (S.spin.length > 1) {
      out("");
      out("    per worker delay:");
      for (var s = 0; s < S.spin.length; s++) {
        var b = rows.filter(function (r) { return r.spin === s; });
        if (!b.length) continue;
        var bg = b.filter(function (r) { return r.gate; });
        var ba = b.filter(function (r) { return pollOf(r) === 0 || tagged(pollOf(r)); });
        out("      " + pad(S.spin[s], 6) + " us : gate " + pad(bg.length, 3) + "/" + pad(b.length, 3) +
            "  live poll " + pad(ba.length, 3) + "/" + b.length);
      }
    }
    if (S.yields.length > 1) {
      out("");
      out("    per yield count:");
      for (var y = 0; y < S.yields.length; y++) {
        var yb = rows.filter(function (r) { return r.yields === S.yields[y]; });
        if (!yb.length) continue;
        var yg = yb.filter(function (r) { return r.gate; });
        var ya = yb.filter(function (r) { return pollOf(r) === 0 || tagged(pollOf(r)); });
        out("      yield " + pad(S.yields[y], 2) + " : gate " + pad(yg.length, 3) + "/" + pad(yb.length, 3) +
            "  live poll " + pad(ya.length, 3) + "/" + yb.length);
      }
    }

    if (S.settle.length > 1) {
      out("");
      out("    per close settle -- sched_yield calls inside close(), before the worker exists:");
      for (var z = 0; z < S.settle.length; z++) {
        var zb = rows.filter(function (r) { return r.settle === S.settle[z]; });
        if (!zb.length) continue;
        var zg = zb.filter(function (r) { return r.gate; });
        var zo = zb.filter(function (r) { return r.tcp !== null && r.tcp !== 4; });
        var zl = zb.filter(function (r) { return pollOf(r) === 0 || tagged(pollOf(r)); });
        out("      yield " + pad(S.settle[z], 3) + " : gate " + pad(zg.length, 3) + "/" + pad(zb.length, 3) +
            "  tcp != 4 " + pad(zo.length, 3) + "/" + zb.length +
            "  live poll " + pad(zl.length, 3) + "/" + zb.length);
      }
    }

    var work = stat(rows.map(function (r) { return r.work; }).filter(function (v) { return typeof v === "number"; }));
    if (work) out("    worker aio_delete: n=" + work.n + "  min=" + work.min + "  med=" + work.med + "  max=" + work.max + " ms");
    var cl = stat(S.closes);
    if (cl) out("    close(): n=" + cl.n + "  min=" + cl.min + "  med=" + cl.med + "  max=" + cl.max + " ms");

    out("");
    var v = verdict({
      n: n, opened: opened.length, alive0: alive0.length, split: split.length,
      lost: lost.length, st4: st4.length, tcpEst: tcpEst.length, delOk: delOk.length,
      slotOk: slotOk.length, won: won.length
    });
    v.split("\n").forEach(function (line, idx) {
      out((idx ? "             " : "    verdict: ") + line, won.length ? "ok" : "cand");
    });
    out("");
  }

  function verdict(s) {
    var n = s.n;

    if (s.won > 0) {
      return "RACE WON " + s.won + "/" + n + " -- the poll returned a live slot and both deletes\n" +
             "returned 0. that is the double free. if the run still stopped, the next stop is\n" +
             "find_rthdr_twins / leak_kaddrs, and from there it is a 14.04 offset question,\n" +
             "not timing.";
    }
    if (s.opened === 0 && s.lost === n) {
      return "the worker's delete lands before the poll on all " + n + " attempts (poll == ESRCH),\n" +
             "so lapse correctly refuses to delete again. the yield at line 546 is handing the\n" +
             "core to the worker every time -- it is pinned to the same core at RTP. run mode\n" +
             "'noyield': the poll then runs before the worker ever wakes, the gate opens, and the\n" +
             "double free happens at the delete behind it.";
    }
    if (s.opened === 0 && s.tcpEst === n) {
      return "the gate is blocked by its second term alone: the poll came back alive (" +
             s.alive0 + " x 0, " + s.split + " x 0x00010004, " + s.lost + " ESRCH) but\n" +
             "tcp_state stayed ESTABLISHED on all " + n + ". lapse reads TCP_INFO from\n" +
             "connected_sock -- the accept side -- so the FIN from the closed client has not\n" +
             "been pulled off the loopback queue yet. that is netisr lag, not the linger struct.\n" +
             "run mode 'settle': it yields inside close(), before the worker exists, so the\n" +
             "FIN gets processed without the worker delete getting a turn first.";
    }
    if (s.opened === 0) {
      return "the gate never reached the second delete on any attempt. poll values: " +
             s.alive0 + " alive, " + s.lost + " ESRCH, " + s.st4 + " ABORTED, " +
             s.tcpEst + " with tcp ESTABLISHED.\n" +
             "ESRCH leading means the worker's delete always finishes first -- run 'noyield'.\n" +
             "ABORTED leading should have opened the gate, so if the gate stayed shut the wrapper\n" +
             "is misreading the call order: paste the whole report.";
    }
    if (s.delOk === 0) {
      return "the gate opened " + s.opened + "/" + n + " times, but the second delete never returned\n" +
             "0: the worker freed the object between the poll and the delete. the race is lost\n" +
             "in the gap after the poll, not at it. push the worker later -- mode 'timing' for\n" +
             "microseconds, 'timing2' for milliseconds.";
    }
    if (s.slotOk === 0) {
      return "the second delete succeeded " + s.delOk + "/" + n + " times but the race slot (outs[1],\n" +
             "the worker's delete) never came back 0, so the verify can never be satisfied. that\n" +
             "is the worker's own delete failing, not the ordering.";
    }
    return "mixed -- " + s.opened + "/" + n + " gate openings, " + s.won + " wins. paste the outcome\n" +
           "table: the del2 and slot columns say which half of verify failed per attempt.";
  }

  /* ------------------------------------------------------------------ */
  function now() {
    try { return performance.now(); } catch (e) { return Date.now(); }
  }

  function begin() { S.rows = []; S.calls = []; S.closes = []; S.dropped = 0; }

  function result() {
    return {
      mode: S.mode, shim: S.shim, calibration: S.cal, forward: S.forward,
      attempts: S.rows.length,
      won: S.rows.filter(function (r) {
        var slot = (r.fin1 !== null) ? r.fin1 : r.slot;
        return r.gate && r.del2 === 0 && slot === 0;
      }).length,
      rows: S.rows
    };
  }

  global.Race = {
    install: install,
    hookThread: hookThread,
    report: report,
    debug: debug,
    begin: begin,
    result: result,
    modes: MODES,
    decode: decode,
    state: S
  };
})(typeof window !== "undefined" ? window : this);
