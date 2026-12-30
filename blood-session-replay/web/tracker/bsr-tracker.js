/* blood-session-replay clean-room tracker (bsr/v1, MIT)
 * Privacy-first defaults: consentRequired=true, maskMode=balanced, maskAllInputs=true,
 * zero keystroke capture, zero cookies, first-party same-origin only.
 */
(function (W, D) {
  "use strict";
  if (W.__bsr_loaded) return;
  W.__bsr_loaded = 1;

  var S = D.currentScript || (function () {
    var a = D.getElementsByTagName("script");
    return a[a.length - 1];
  })();
  var attr = function (k, d) {
    var v = S && S.getAttribute ? S.getAttribute("data-" + k) : null;
    return v == null || v === "" ? d : v;
  };

  var parsedRate = parseFloat(attr("sample-rate", "1.0"));
  var cfg = {
    project: attr("project", "demo"),
    endpoint: attr("endpoint", "/v1/ingest"),
    consentRequired: attr("consent-required", "true") !== "false",
    maskMode: attr("mask-mode", "balanced"),
    sampleRate: isNaN(parsedRate) ? 1.0 : Math.max(0, Math.min(1, parsedRate)),
    synthetic: attr("synthetic", "true") !== "false",
    flushMs: 2000,
    maxBatch: 40
  };

  var consent = "pending";
  if (W.navigator && W.navigator.globalPrivacyControl === true) {
    consent = "denied";
  } else if (!cfg.consentRequired) {
    consent = "granted";
  }

  var active = false;
  var sampled = true;
  var sid = "";
  var pid = "p_" + Math.random().toString(36).slice(2, 10);
  var seq = 0;
  var t0 = 0;
  var queue = [];
  var timer = null;
  var observer = null;
  var nodeMap = typeof WeakMap === "function" ? new WeakMap() : null;
  var nextId = 1;
  var lastMoveTs = 0, lastMx = -99, lastMy = -99;
  var lastScrollTs = 0, lastResizeTs = 0;
  var listeners = [];

  var BAD_TAGS = { SCRIPT: 1, NOSCRIPT: 1, IFRAME: 1, OBJECT: 1, EMBED: 1, APPLET: 1, BASE: 1 };
  var SENS_TAGS = { INPUT: 1, TEXTAREA: 1, SELECT: 1, OPTION: 1 };
  var INTER_TAGS = { A: 1, BUTTON: 1, INPUT: 1, SELECT: 1, TEXTAREA: 1, LABEL: 1 };

  function nowMs() {
    return t0 ? Math.max(0, Math.round(performance.now() - t0)) : 0;
  }

  function docSize() {
    var de = D.documentElement || {}, b = D.body || {};
    return {
      w: Math.max(de.scrollWidth || 0, b.scrollWidth || 0, W.innerWidth || 1280),
      h: Math.max(de.scrollHeight || 0, b.scrollHeight || 0, W.innerHeight || 720)
    };
  }

  function getId(n) {
    if (!n || !nodeMap) return 0;
    var id = nodeMap.get(n);
    if (!id) {
      id = nextId++;
      nodeMap.set(n, id);
    }
    return id;
  }

  function cleanPath(p) {
    var s = String(p || "/").split("?")[0].split("#")[0];
    return s.charAt(0) === "/" ? s : "/" + s;
  }

  function maskText(txt, mode, force) {
    if (!txt) return "";
    if (force || mode === "strict") {
      return txt.replace(/\S+/g, "***");
    }
    if (mode === "relaxed") return txt;
    return txt
      .replace(/(?:\d[ -]?){13,19}/g, "****-****-****")
      .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[masked-email]")
      .replace(/\b\d{3}-\d{2}-\d{4}\b/g, "***-**-****")
      .replace(/\d{4,}/g, "****");
  }

  function isSensitiveEl(el) {
    if (!el || el.nodeType !== 1) return false;
    var tag = el.tagName;
    if (SENS_TAGS[tag]) return true;
    if (el.hasAttribute("data-bsr-mask") || el.hasAttribute("data-clarity-mask")) return true;
    if (el.isContentEditable) return true;
    var tp = (el.getAttribute("type") || "").toLowerCase();
    if (tp === "password" || tp === "email" || tp === "tel" || tp === "hidden") return true;
    var ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (ac.indexOf("cc-") === 0 || ac.indexOf("password") >= 0 || ac === "email") return true;
    return false;
  }

  function hasSensitiveAncestor(el) {
    for (var cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
      if (isSensitiveEl(cur)) return true;
    }
    return false;
  }

  function unsafeUrl(v) {
    var s = String(v || "").trim().toLowerCase();
    return s.indexOf("javascript:") === 0 || s.indexOf("vbscript:") === 0 || s.indexOf("data:text/html") === 0;
  }

  function snapNode(n, forceMask, depth, budget) {
    if (!n || depth > 32 || budget.left <= 0) return null;
    if (n.nodeType === 3) {
      var raw = n.nodeValue || "";
      if (!raw.trim()) return null;
      budget.left--;
      return { id: getId(n), tag: "#text", x: maskText(raw, cfg.maskMode, forceMask) };
    }
    if (n.nodeType !== 1) return null;
    var tag = n.tagName;
    if (BAD_TAGS[tag]) return null;
    budget.left--;
    var nextMask = forceMask || isSensitiveEl(n);
    var attrs = [];
    if (n.attributes) {
      for (var i = 0; i < n.attributes.length; i++) {
        var a = n.attributes[i];
        var k = a.name.toLowerCase();
        if (k.indexOf("on") === 0 || k === "srcdoc") continue;
        var v = a.value || "";
        if ((k === "href" || k === "src" || k === "action") && unsafeUrl(v)) continue;
        if (k === "value") v = "***";
        else if (k === "placeholder" || k === "title" || k === "aria-label" || k === "alt") {
          v = maskText(v, cfg.maskMode, nextMask);
        }
        attrs.push({ k: k, v: v });
      }
    }
    var children = [];
    for (var c = n.firstChild; c && budget.left > 0; c = c.nextSibling) {
      var sn = snapNode(c, nextMask, depth + 1, budget);
      if (sn) children.push(sn);
    }
    var out = { id: getId(n), tag: tag.toLowerCase() };
    if (attrs.length) out.a = attrs;
    if (children.length) out.c = children;
    return out;
  }

  function safeSelector(el) {
    if (!el || el.nodeType !== 1) return "";
    var s = el.tagName.toLowerCase();
    if (el.id) s += "#" + String(el.id).replace(/[^A-Za-z0-9_-]/g, "");
    else if (el.className && typeof el.className === "string") {
      var cls = el.className.trim().split(/\s+/).slice(0, 2).join(".");
      if (cls) s += "." + cls.replace(/[^A-Za-z0-9_.-]/g, "");
    }
    return s.slice(0, 80);
  }

  function isInteractive(el) {
    if (!el || el.nodeType !== 1) return false;
    if (INTER_TAGS[el.tagName]) return true;
    var role = (el.getAttribute("role") || "").toLowerCase();
    return role === "button" || role === "link" || el.hasAttribute("onclick");
  }

  function pushEv(ev) {
    if (!active || consent !== "granted") return;
    queue.push(ev);
    if (queue.length >= cfg.maxBatch) flush(false);
  }

  function makePayload(events) {
    seq++;
    var ds = docSize();
    return JSON.stringify({
      v: 1,
      project: cfg.project,
      session_id: sid,
      page_id: pid,
      seq: seq,
      sent_at_ms: Date.now(),
      url_path: cleanPath(W.location && W.location.pathname),
      viewport: { w: W.innerWidth || 1280, h: W.innerHeight || 720, dpr: W.devicePixelRatio || 1 },
      doc: ds,
      consent: "granted",
      mask_mode: cfg.maskMode,
      synthetic: cfg.synthetic,
      events: events
    });
  }

  function flush(useBeacon) {
    if (!active || consent !== "granted" || !queue.length) return;
    var batch = queue.splice(0, queue.length);
    var body = makePayload(batch);
    if (useBeacon && W.navigator && typeof W.navigator.sendBeacon === "function") {
      try {
        W.navigator.sendBeacon(cfg.endpoint, new Blob([body], { type: "application/json" }));
        return;
      } catch (e) {}
    }
    if (typeof W.fetch === "function") {
      try {
        W.fetch(cfg.endpoint, {
          method: "POST",
          keepalive: true,
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: body
        }).catch(function () {});
      } catch (e) {}
    }
  }

  function on(target, type, fn, opts) {
    target.addEventListener(type, fn, opts);
    listeners.push([target, type, fn, opts]);
  }

  function start() {
    if (active || consent !== "granted") return;
    sampled = Math.random() <= cfg.sampleRate;
    if (!sampled) return;
    active = true;
    t0 = performance.now();
    try {
      sid = W.sessionStorage.getItem("bsr_sid") || "";
      if (!sid) {
        sid = "s_" + Date.now().toString(36) + "_" + Math.random().toString(36).slice(2, 10);
        W.sessionStorage.setItem("bsr_sid", sid);
      }
    } catch (e) {
      sid = "s_" + Date.now().toString(36) + "_" + Math.random().toString(36).slice(2, 10);
    }

    var root = snapNode(D.documentElement, false, 0, { left: 5000 });
    if (root) pushEv({ t: 0, k: "snap", root: root });

    if (typeof MutationObserver === "function" && D.documentElement) {
      observer = new MutationObserver(function (records) {
        if (!active) return;
        var add = [], rem = [], attrList = [], txt = [];
        for (var i = 0; i < records.length; i++) {
          var r = records[i];
          if (r.type === "childList") {
            var pId = getId(r.target);
            for (var j = 0; j < r.removedNodes.length; j++) {
              var rid = nodeMap ? nodeMap.get(r.removedNodes[j]) : 0;
              if (rid) rem.push(rid);
            }
            for (var k = 0; k < r.addedNodes.length; k++) {
              var an = snapNode(r.addedNodes[k], hasSensitiveAncestor(r.target), 0, { left: 500 });
              if (an) add.push({ p: pId, prev: getId(r.previousSibling), node: an });
            }
          } else if (r.type === "attributes" && r.target && r.target.nodeType === 1) {
            var ak = (r.attributeName || "").toLowerCase();
            if (ak && ak.indexOf("on") !== 0 && ak !== "srcdoc") {
              var av = r.target.getAttribute(r.attributeName) || "";
              if (!((ak === "href" || ak === "src" || ak === "xlink:href") && unsafeUrl(av))) {
                if (ak === "value") av = "***";
                else av = maskText(av, cfg.maskMode, hasSensitiveAncestor(r.target));
                attrList.push({ id: getId(r.target), k: ak, v: av });
              }
            }
          } else if (r.type === "characterData" && r.target) {
            var masked = maskText(r.target.nodeValue || "", cfg.maskMode, hasSensitiveAncestor(r.target.parentElement));
            txt.push({ id: getId(r.target), v: masked });
          }
        }
        if (add.length || rem.length || attrList.length || txt.length) {
          pushEv({ t: nowMs(), k: "mut", add: add, rem: rem, attr: attrList, txt: txt });
        }
      });
      observer.observe(D.documentElement, { childList: true, subtree: true, attributes: true, characterData: true });
    }

    on(D, "mousemove", function (e) {
      var ts = performance.now();
      if (ts - lastMoveTs < 50) return;
      if (Math.abs(e.clientX - lastMx) + Math.abs(e.clientY - lastMy) < 4) return;
      lastMoveTs = ts; lastMx = e.clientX; lastMy = e.clientY;
      var ds = docSize();
      var px = e.pageX != null ? e.pageX : e.clientX + (W.scrollX || 0);
      var py = e.pageY != null ? e.pageY : e.clientY + (W.scrollY || 0);
      pushEv({
        t: nowMs(), k: "move",
        x: Math.round(e.clientX), y: Math.round(e.clientY),
        nx: Math.min(10000, Math.max(0, Math.round((px * 10000) / Math.max(1, ds.w)))),
        ny: Math.min(10000, Math.max(0, Math.round((py * 10000) / Math.max(1, ds.h))))
      });
    }, { passive: true });

    on(D, "click", function (e) {
      var el = e.target && e.target.nodeType === 1 ? e.target : null;
      var ds = docSize();
      var px = e.pageX != null ? e.pageX : e.clientX + (W.scrollX || 0);
      var py = e.pageY != null ? e.pageY : e.clientY + (W.scrollY || 0);
      pushEv({
        t: nowMs(), k: "click",
        x: Math.round(e.clientX), y: Math.round(e.clientY),
        nx: Math.min(10000, Math.max(0, Math.round((px * 10000) / Math.max(1, ds.w)))),
        ny: Math.min(10000, Math.max(0, Math.round((py * 10000) / Math.max(1, ds.h)))),
        page_y: Math.round(py), doc_h: ds.h,
        target_id: getId(el),
        tag: el ? el.tagName.toLowerCase() : "",
        selector: safeSelector(el),
        interactive: isInteractive(el)
      });
    }, true);

    on(W, "scroll", function () {
      var ts = performance.now();
      if (ts - lastScrollTs < 200) return;
      lastScrollTs = ts;
      var ds = docSize();
      var sy = Math.round(W.scrollY || D.documentElement.scrollTop || 0);
      var vh = W.innerHeight || 720;
      var depth = Math.min(100, Math.round(((sy + vh) * 100) / Math.max(1, ds.h)));
      pushEv({ t: nowMs(), k: "scroll", scroll_y: sy, depth_pct: depth, doc_h: ds.h, vp_h: vh });
    }, { passive: true });

    /* Zero keystroke capture: never reads e.key, e.code, or el.value characters */
    on(D, "input", function (e) {
      var el = e.target;
      var tp = el && el.type ? String(el.type).toLowerCase() : "text";
      var len = el && typeof el.value === "string" ? el.value.length : 0;
      var sensitive = tp === "password" || tp === "email" || tp === "tel" || isSensitiveEl(el);
      var bucket = sensitive ? "masked" : (len === 0 ? "empty" : len <= 4 ? "short" : len <= 16 ? "medium" : "long");
      pushEv({ t: nowMs(), k: "input", target_id: getId(el), input_type: tp, len_bucket: bucket, masked: true });
    }, true);

    on(W, "resize", function () {
      var ts = performance.now();
      if (ts - lastResizeTs < 250) return;
      lastResizeTs = ts;
      var ds = docSize();
      pushEv({ t: nowMs(), k: "resize", w: W.innerWidth || 1280, h: W.innerHeight || 720, doc_h: ds.h });
    }, { passive: true });

    function onNav() {
      pushEv({ t: nowMs(), k: "nav", path: cleanPath(W.location && W.location.pathname), title: maskText(D.title || "", cfg.maskMode, false) });
    }
    on(W, "popstate", onNav, false);
    on(W, "hashchange", onNav, false);

    on(D, "visibilitychange", function () { if (D.visibilityState === "hidden") flush(true); }, false);
    on(W, "pagehide", function () { flush(true); }, false);

    timer = W.setInterval(function () { flush(false); }, cfg.flushMs);
  }

  function stop() {
    active = false;
    queue.length = 0;
    if (timer) { W.clearInterval(timer); timer = null; }
    if (observer) { observer.disconnect(); observer = null; }
    for (var i = 0; i < listeners.length; i++) {
      var l = listeners[i];
      l[0].removeEventListener(l[1], l[2], l[3]);
    }
    listeners.length = 0;
    try { W.sessionStorage.removeItem("bsr_sid"); } catch (e) {}
    sid = "";
  }

  W.bsr = function (cmd, arg) {
    if (cmd === "consent") {
      if (arg === "granted") {
        consent = "granted";
        start();
      } else if (arg === "denied") {
        consent = "denied";
        stop();
      }
      return consent;
    }
    if (cmd === "event" && typeof arg === "string") {
      pushEv({ t: nowMs(), k: "custom", name: arg.replace(/[^A-Za-z0-9_:-]/g, "").slice(0, 64) });
      return true;
    }
    if (cmd === "flush") {
      flush(false);
      return true;
    }
    if (cmd === "state") {
      return { consent: consent, active: active, session_id: sid, queued: queue.length, seq: seq, mask_mode: cfg.maskMode };
    }
    return null;
  };

  if (consent === "granted") {
    if (D.readyState === "loading") D.addEventListener("DOMContentLoaded", start);
    else start();
  }
})(window, document);
