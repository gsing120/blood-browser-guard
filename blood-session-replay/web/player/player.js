/* blood-session-replay player & heatmap dashboard (zero dependencies, MIT) */
(function () {
  "use strict";

  var state = {
    sessions: [],
    current: null,
    events: [],
    frustrations: [],
    nodeMap: new Map(),
    playing: false,
    playTime: 0,
    duration: 0,
    appliedIdx: 0,
    rafId: null,
    lastFrameTs: 0,
    hmMode: "all"
  };

  var $ = function (id) { return document.getElementById(id); };

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function isUnsafeUrl(v) {
    var s = String(v || "").trim().toLowerCase();
    return s.indexOf("javascript:") === 0 || s.indexOf("vbscript:") === 0 || s.indexOf("data:text/html") === 0;
  }

  function api(path, opts) {
    return fetch(path, opts).then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    });
  }

  function loadStats() {
    api("/v1/stats").then(function (st) {
      var ratio = st.compression_ratio ? st.compression_ratio.toFixed(2) + "x" : "1.0x";
      $("stats-pill").textContent =
        "Retention: " + st.retention + " · " + st.codec + " " + ratio +
        " · " + st.sessions + " sessions · " + st.events + " events · Synthetic Only";
    }).catch(function () {});
  }

  function loadSessions() {
    var q = [];
    var s = $("f-search").value.trim();
    if (s) q.push("q=" + encodeURIComponent(s));
    if ($("f-rage").checked) q.push("has_rage=true");
    if ($("f-dead").checked) q.push("has_dead=true");
    api("/v1/sessions" + (q.length ? "?" + q.join("&") : "")).then(function (res) {
      state.sessions = res.sessions || [];
      renderSessionList();
      if (!state.current && state.sessions.length) {
        selectSession(state.sessions[0].session_id);
      }
    }).catch(function () {});
  }

  function renderSessionList() {
    var el = $("session-list");
    el.innerHTML = "";
    if (!state.sessions.length) {
      el.innerHTML = '<div class="mono" style="padding:12px;">No recorded synthetic sessions yet. Open /demo to record one.</div>';
      return;
    }
    state.sessions.forEach(function (s) {
      var item = document.createElement("div");
      item.className = "sess-item" + (state.current && state.current.session_id === s.session_id ? " active" : "");
      item.innerHTML =
        '<div class="sid">' + esc(s.session_id) + '</div>' +
        '<div><strong>' + esc(s.url_path) + '</strong> · ' + s.event_count + ' events · ' + (s.duration_ms / 1000).toFixed(1) + 's</div>' +
        '<div class="sess-badges">' +
          '<span class="pill">scroll ' + s.max_scroll_depth_pct + '%</span>' +
          (s.rage_clicks ? '<span class="pill rage">rage ' + s.rage_clicks + '</span>' : '') +
          (s.dead_clicks ? '<span class="pill dead">dead ' + s.dead_clicks + '</span>' : '') +
        '</div>';
      item.addEventListener("click", function () { selectSession(s.session_id); });
      el.appendChild(item);
    });
  }

  function selectSession(sid) {
    pause();
    api("/v1/sessions/" + encodeURIComponent(sid)).then(function (det) {
      state.current = det.summary;
      state.events = det.events || [];
      state.frustrations = det.frustrations || [];
      state.duration = Math.max(100, det.summary.duration_ms || 0);
      state.playTime = 0;
      state.appliedIdx = 0;
      $("scrubber").max = String(state.duration);
      $("scrubber").value = "0";
      renderSessionList();
      renderTicks();
      renderInspector();
      seekTo(0);
    }).catch(function () {});
  }

  function buildDomNode(doc, vnode) {
    if (!vnode) return null;
    if (vnode.tag === "#text") {
      var tn = doc.createTextNode(vnode.x || "");
      state.nodeMap.set(vnode.id, tn);
      return tn;
    }
    var tag = (vnode.tag || "div").toLowerCase();
    if (tag === "script" || tag === "iframe" || tag === "object" || tag === "embed") return null;
    var el = doc.createElement(tag);
    state.nodeMap.set(vnode.id, el);
    (vnode.a || []).forEach(function (pair) {
      var k = (pair.k || "").toLowerCase();
      if (!k || k.indexOf("on") === 0 || k === "srcdoc") return;
      if ((k === "href" || k === "src" || k === "xlink:href" || k === "action") && isUnsafeUrl(pair.v)) return;
      try { el.setAttribute(k, pair.v || ""); } catch (e) {}
    });
    (vnode.c || []).forEach(function (ch) {
      var cn = buildDomNode(doc, ch);
      if (cn) el.appendChild(cn);
    });
    return el;
  }

  function mountSnapshot(root) {
    var iframe = $("replay-frame");
    var doc = iframe.contentDocument;
    if (!doc) return;
    state.nodeMap.clear();
    doc.open();
    doc.write("<!doctype html><html><head></head><body></body></html>");
    doc.close();
    if (!root) return;
    if (root.tag === "html") {
      state.nodeMap.set(root.id, doc.documentElement);
      (root.c || []).forEach(function (ch) {
        if (ch.tag === "head") {
          state.nodeMap.set(ch.id, doc.head);
          (ch.c || []).forEach(function (hc) {
            var n = buildDomNode(doc, hc);
            if (n) doc.head.appendChild(n);
          });
        } else if (ch.tag === "body") {
          state.nodeMap.set(ch.id, doc.body);
          (ch.c || []).forEach(function (bc) {
            var n = buildDomNode(doc, bc);
            if (n) doc.body.appendChild(n);
          });
        }
      });
    } else {
      var built = buildDomNode(doc, root);
      if (built) doc.body.appendChild(built);
    }
  }

  function showRipple(x, y) {
    var r = document.createElement("div");
    r.className = "click-ripple";
    r.style.left = x + "px";
    r.style.top = y + "px";
    $("frame-wrap").appendChild(r);
    setTimeout(function () { if (r.parentNode) r.parentNode.removeChild(r); }, 500);
  }

  function applyEvent(ev, animate) {
    var iframe = $("replay-frame");
    var doc = iframe.contentDocument;
    if (ev.k === "snap" && ev.root) {
      mountSnapshot(ev.root);
    } else if (ev.k === "mut" && doc) {
      (ev.rem || []).forEach(function (rid) {
        var n = state.nodeMap.get(rid);
        if (n && n.parentNode) n.parentNode.removeChild(n);
        state.nodeMap.delete(rid);
      });
      (ev.add || []).forEach(function (item) {
        var parent = state.nodeMap.get(item.p);
        var built = buildDomNode(doc, item.node);
        if (parent && built) {
          var prevNode = item.prev ? state.nodeMap.get(item.prev) : null;
          if (prevNode && prevNode.parentNode === parent) {
            parent.insertBefore(built, prevNode.nextSibling);
          } else {
            parent.appendChild(built);
          }
        }
      });
      (ev.attr || []).forEach(function (at) {
        var n = state.nodeMap.get(at.id);
        var ak = (at.k || "").toLowerCase();
        if (n && n.setAttribute && ak && ak.indexOf("on") !== 0 && ak !== "srcdoc") {
          if ((ak === "href" || ak === "src" || ak === "xlink:href" || ak === "action") && isUnsafeUrl(at.v)) return;
          try { n.setAttribute(ak, at.v || ""); } catch (e) {}
        }
      });
      (ev.txt || []).forEach(function (tx) {
        var n = state.nodeMap.get(tx.id);
        if (n) n.nodeValue = tx.v || "";
      });
    } else if (ev.k === "move" || ev.k === "click") {
      var cur = $("virtual-cursor");
      cur.style.display = "block";
      cur.style.left = ev.x + "px";
      cur.style.top = ev.y + "px";
      if (ev.k === "click" && animate) showRipple(ev.x, ev.y);
    } else if (ev.k === "scroll" && iframe.contentWindow) {
      try { iframe.contentWindow.scrollTo(0, ev.scroll_y || 0); } catch (e) {}
    } else if (ev.k === "input" && animate) {
      var badge = $("masked-badge");
      badge.style.display = "block";
      badge.textContent = "MASKED INPUT (" + (ev.input_type || "text") + ")";
      clearTimeout(badge._t);
      badge._t = setTimeout(function () { badge.style.display = "none"; }, 700);
    }
  }

  function seekTo(ms) {
    state.playTime = Math.max(0, Math.min(state.duration, ms));
    state.appliedIdx = 0;
    for (var i = 0; i < state.events.length; i++) {
      if (state.events[i].t <= state.playTime) {
        applyEvent(state.events[i], false);
        state.appliedIdx = i + 1;
      } else {
        break;
      }
    }
    updateTimeUi();
  }

  function updateTimeUi() {
    $("scrubber").value = String(Math.round(state.playTime));
    $("time-label").textContent = (state.playTime / 1000).toFixed(1) + "s / " + (state.duration / 1000).toFixed(1) + "s";
  }

  function tick(ts) {
    if (!state.playing) return;
    if (!state.lastFrameTs) state.lastFrameTs = ts;
    var dt = (ts - state.lastFrameTs) * parseFloat($("speed-sel").value || "1");
    state.lastFrameTs = ts;
    state.playTime += dt;

    if ($("chk-skip").checked && state.appliedIdx < state.events.length) {
      var nextT = state.events[state.appliedIdx].t;
      if (nextT - state.playTime > 2000) state.playTime = nextT - 150;
    }

    while (state.appliedIdx < state.events.length && state.events[state.appliedIdx].t <= state.playTime) {
      applyEvent(state.events[state.appliedIdx], true);
      state.appliedIdx++;
    }
    updateTimeUi();
    if (state.playTime >= state.duration) {
      pause();
    } else {
      state.rafId = requestAnimationFrame(tick);
    }
  }

  function play() {
    if (!state.events.length) return;
    if (state.playTime >= state.duration) seekTo(0);
    state.playing = true;
    state.lastFrameTs = 0;
    $("btn-play").textContent = "Pause";
    state.rafId = requestAnimationFrame(tick);
  }

  function pause() {
    state.playing = false;
    $("btn-play").textContent = "Play";
    if (state.rafId) cancelAnimationFrame(state.rafId);
  }

  function renderTicks() {
    var bar = $("timeline-ticks");
    bar.innerHTML = "";
    var dur = Math.max(1, state.duration);
    state.frustrations.forEach(function (f) {
      var d = document.createElement("div");
      d.className = "tick " + (f.kind === "RageClick" ? "rage" : "dead");
      d.style.left = Math.min(99, (f.ts_ms * 100) / dur) + "%";
      d.title = f.kind + " @ " + (f.ts_ms / 1000).toFixed(1) + "s (" + f.selector + ")";
      bar.appendChild(d);
    });
    state.events.forEach(function (ev) {
      if (ev.k === "input" || ev.k === "mut") {
        var d = document.createElement("div");
        d.className = "tick " + ev.k;
        d.style.left = Math.min(99, (ev.t * 100) / dur) + "%";
        bar.appendChild(d);
      }
    });
  }

  function renderInspector() {
    var s = state.current;
    if (!s) return;
    var inputs = state.events.filter(function (e) { return e.k === "input"; });
    var allMasked = inputs.every(function (e) { return e.masked === true; });
    $("privacy-audit").textContent =
      "Privacy Audit: mask=" + s.mask_mode + " · inputs=" + inputs.length +
      " (100% masked=" + allMasked + ") · scripts stripped · sandboxed iframe";
    var log = $("event-log");
    log.innerHTML = "";
    state.events.slice(0, 150).forEach(function (ev) {
      var row = document.createElement("div");
      row.className = "ev-row";
      row.textContent = "[" + (ev.t / 1000).toFixed(2) + "s] " + ev.k +
        (ev.selector ? " " + ev.selector : "") +
        (ev.k === "scroll" ? " depth=" + ev.depth_pct + "%" : "") +
        (ev.k === "input" ? " type=" + ev.input_type + " masked=" + ev.masked : "") +
        (ev.k === "custom" ? " " + ev.name : "");
      log.appendChild(row);
    });
  }

  function loadClickHeatmap() {
    var path = $("hm-path").value.trim() || "/demo";
    api("/v1/heatmaps/click?path=" + encodeURIComponent(path) + "&grid=48").then(function (hm) {
      $("hm-summary").textContent = hm.sessions_counted + " sessions · " + hm.total_clicks + " clicks · " + hm.total_rage + " rage · " + hm.total_dead + " dead";
      var canvas = $("click-canvas");
      var ctx = canvas.getContext("2d");
      ctx.fillStyle = "#0f172a";
      ctx.fillRect(0, 0, canvas.width, canvas.height);

      var maxVal = 1;
      (hm.cells || []).forEach(function (c) {
        var v = state.hmMode === "rage" ? c.rage_count : state.hmMode === "dead" ? c.dead_count : c.count;
        if (v > maxVal) maxVal = v;
      });
      (hm.cells || []).forEach(function (c) {
        var v = state.hmMode === "rage" ? c.rage_count : state.hmMode === "dead" ? c.dead_count : c.count;
        if (!v) return;
        var cx = ((c.gx + 0.5) / hm.grid) * canvas.width;
        var cy = ((c.gy + 0.5) / hm.grid) * canvas.height;
        var intensity = Math.min(1, v / maxVal);
        var rad = 22 + intensity * 26;
        var g = ctx.createRadialGradient(cx, cy, 2, cx, cy, rad);
        g.addColorStop(0, "rgba(244,63,94," + (0.35 + intensity * 0.6) + ")");
        g.addColorStop(0.5, "rgba(245,158,11," + (0.2 + intensity * 0.35) + ")");
        g.addColorStop(1, "rgba(56,189,248,0)");
        ctx.fillStyle = g;
        ctx.beginPath();
        ctx.arc(cx, cy, rad, 0, Math.PI * 2);
        ctx.fill();
      });

      var tbl = $("hotspot-table");
      tbl.innerHTML = "<strong>Top Clicked Elements</strong>";
      (hm.hotspots || []).forEach(function (h) {
        var r = document.createElement("div");
        r.className = "row-card";
        r.innerHTML = '<div class="mono">' + esc(h.selector) + '</div><div>clicks: ' + h.clicks + ' · rage: ' + h.rage_clicks + ' · dead: ' + h.dead_clicks + '</div>';
        tbl.appendChild(r);
      });
    }).catch(function () {});
  }

  function loadScrollHeatmap() {
    var path = $("sm-path").value.trim() || "/demo";
    api("/v1/heatmaps/scroll?path=" + encodeURIComponent(path)).then(function (shm) {
      $("sm-summary").textContent = shm.sessions_counted + " sessions · median depth " + shm.median_depth_pct + "% · p50 reach " + shm.p50_reach_pct.toFixed(1) + "%";
      var canvas = $("scroll-canvas");
      var ctx = canvas.getContext("2d");
      var w = canvas.width, h = canvas.height;
      ctx.clearRect(0, 0, w, h);
      var reach = shm.reach_pct || [];
      for (var y = 0; y < 100; y++) {
        var pct = reach[y] != null ? reach[y] : 0;
        var hue = Math.round((100 - pct) * 2.2); // 0=red (100% reach) -> 220=blue (0% reach)
        ctx.fillStyle = "hsl(" + hue + ", 75%, 42%)";
        ctx.fillRect(0, (y / 100) * h, w, h / 100 + 1);
      }
      ctx.strokeStyle = "rgba(255,255,255,0.75)";
      ctx.fillStyle = "#ffffff";
      ctx.font = "13px monospace";
      [25, 50, 75, 90].forEach(function (fold) {
        var fy = (fold / 100) * h;
        ctx.beginPath(); ctx.moveTo(0, fy); ctx.lineTo(w, fy); ctx.stroke();
        var rp = reach[fold] != null ? reach[fold].toFixed(1) : "0.0";
        ctx.fillText(fold + "% depth — " + rp + "% of sessions reached", 14, fy - 6);
      });
    }).catch(function () {});
  }

  function loadFrustration() {
    api("/v1/frustration?limit=50").then(function (res) {
      var el = $("frust-list");
      el.innerHTML = "";
      (res.incidents || []).forEach(function (f) {
        var d = document.createElement("div");
        d.className = "row-card";
        d.innerHTML =
          '<div><span class="pill ' + (f.kind === "RageClick" ? "rage" : "dead") + '">' + esc(f.kind) + '</span> <strong>' + esc(f.selector) + '</strong></div>' +
          '<div class="mono">' + esc(f.session_id) + ' · ' + esc(f.url_path) + ' @ ' + (f.ts_ms / 1000).toFixed(1) + 's (' + f.click_count + ' clicks)</div>';
        el.appendChild(d);
      });
    }).catch(function () {});
  }

  function runFunnel() {
    var steps = $("funnel-steps").value.split("\n").map(function (s) { return s.trim(); }).filter(Boolean);
    api("/v1/funnels", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ steps: steps })
    }).then(function (rep) {
      var el = $("funnel-result");
      el.innerHTML = '<div class="mono">Scanned ' + rep.total_sessions_scanned + ' sessions</div>';
      (rep.steps || []).forEach(function (st, idx) {
        var d = document.createElement("div");
        d.className = "row-card";
        d.innerHTML =
          '<div><strong>Step ' + (idx + 1) + ':</strong> ' + esc(st.step) + '</div>' +
          '<div class="mono">' + st.sessions + ' sessions (' + st.conversion_from_start_pct.toFixed(1) + '% of start, drop-off ' + st.drop_off_count + ')</div>';
        el.appendChild(d);
      });
    }).catch(function () {});
  }

  // Event bindings
  document.querySelectorAll(".tab").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.querySelectorAll(".tab, .tab-panel").forEach(function (x) { x.classList.remove("active"); });
      btn.classList.add("active");
      $("tab-" + btn.dataset.tab).classList.add("active");
      if (btn.dataset.tab === "clickmap") loadClickHeatmap();
      if (btn.dataset.tab === "scrollmap") loadScrollHeatmap();
      if (btn.dataset.tab === "frustration") { loadFrustration(); runFunnel(); }
    });
  });

  document.querySelectorAll(".filter-hm").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.querySelectorAll(".filter-hm").forEach(function (x) { x.classList.remove("active"); });
      btn.classList.add("active");
      state.hmMode = btn.dataset.mode;
      loadClickHeatmap();
    });
  });

  $("btn-play").addEventListener("click", function () { state.playing ? pause() : play(); });
  $("scrubber").addEventListener("input", function (e) { pause(); seekTo(parseInt(e.target.value, 10) || 0); });
  $("btn-refresh").addEventListener("click", function () { loadStats(); loadSessions(); });
  $("f-search").addEventListener("input", loadSessions);
  $("f-rage").addEventListener("change", loadSessions);
  $("f-dead").addEventListener("change", loadSessions);
  $("btn-load-clickmap").addEventListener("click", loadClickHeatmap);
  $("btn-load-scrollmap").addEventListener("click", loadScrollHeatmap);
  $("btn-run-funnel").addEventListener("click", runFunnel);

  $("btn-next-frust").addEventListener("click", function () {
    for (var i = 0; i < state.frustrations.length; i++) {
      if (state.frustrations[i].ts_ms > state.playTime + 50) {
        pause();
        seekTo(state.frustrations[i].ts_ms);
        return;
      }
    }
    if (state.frustrations.length) { pause(); seekTo(state.frustrations[0].ts_ms); }
  });

  $("btn-delete-session").addEventListener("click", function () {
    if (!state.current) return;
    var sid = state.current.session_id;
    api("/v1/sessions/" + encodeURIComponent(sid), { method: "DELETE" }).then(function () {
      state.current = null;
      loadStats();
      loadSessions();
    }).catch(function () {});
  });

  loadStats();
  loadSessions();
})();
