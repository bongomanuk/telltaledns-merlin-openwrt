// Optional enhancements only (ADR-012): every page works without this file.
(function () {
  var root = document.documentElement;
  try {
    var saved = localStorage.getItem("tt-theme");
    if (saved) root.setAttribute("data-theme", saved);
  } catch (e) {}

  document.addEventListener("DOMContentLoaded", function () {
    // Theme toggle
    var btn = document.querySelector(".theme");
    if (btn) {
      btn.hidden = false;
      btn.addEventListener("click", function () {
        var dark = root.getAttribute("data-theme") === "dark" ||
          (!root.getAttribute("data-theme") && matchMedia("(prefers-color-scheme: dark)").matches);
        var next = dark ? "light" : "dark";
        root.setAttribute("data-theme", next);
        try { localStorage.setItem("tt-theme", next); } catch (e) {}
      });
    }

    // T6.10 — the header menu ships open (desktop shows it inline). On narrow screens it
    // starts closed behind ☰. ADR-122 — one header menu open at a time; a menu closes on
    // Escape or a click elsewhere.
    var menu = document.querySelector(".top .menu");
    if (menu) {
      var narrow = matchMedia("(max-width: 760px)");
      var fit = function () { menu.open = !narrow.matches; };
      fit();
      if (narrow.addEventListener) narrow.addEventListener("change", fit);
    }
    var subs = document.querySelectorAll(".top .sub");
    subs.forEach(function (sub) {
      sub.addEventListener("toggle", function () {
        if (sub.open) subs.forEach(function (o) { if (o !== sub) o.open = false; });
      });
    });
    if (subs.length) {
      document.addEventListener("click", function (e) {
        subs.forEach(function (sub) { if (sub.open && !sub.contains(e.target)) sub.open = false; });
      });
      document.addEventListener("keydown", function (e) {
        if (e.key !== "Escape") return;
        subs.forEach(function (sub) { if (sub.open) { sub.open = false; sub.querySelector("summary").focus(); } });
      });
    }

    // Filter box over table rows (Helm values, Configuration) or cards (Glossary).
    document.querySelectorAll("input[data-filter]").forEach(function (input) {
      var sel = input.getAttribute("data-filter");
      var rows = document.querySelectorAll(sel);
      input.closest(".filter").hidden = false;
      input.addEventListener("input", function () {
        var q = input.value.trim().toLowerCase();
        rows.forEach(function (r) { r.hidden = q !== "" && r.textContent.toLowerCase().indexOf(q) < 0; });
        document.querySelectorAll(".reference .cfg").forEach(function (s) {
          var head = s.querySelector("h3").textContent.toLowerCase();
          var any = s.querySelectorAll("tbody tr:not([hidden])").length > 0;
          s.hidden = q !== "" && !any && head.indexOf(q) < 0;
        });
      });
    });

    // Tabs: without JS every panel is visible, stacked under its own heading.
    // Syncs common configuration-mode tabs ("Web UI", "Config file", "API") across a page.
    var SYNC_TABS = { "Web UI": 1, "Config file": 1, "API": 1 };
    var tabGroups = [];
    var savedTab = "";
    try { savedTab = localStorage.getItem("tt-tab-pref") || ""; } catch (e) {}

    document.querySelectorAll(".tabs").forEach(function (box) {
      box.classList.add("js");
      var tabs = Array.prototype.slice.call(box.querySelectorAll('[role="tab"]'));
      var panels = Array.prototype.slice.call(box.querySelectorAll(".panel"));
      function show(i) {
        tabs.forEach(function (t, j) { t.setAttribute("aria-selected", String(i === j)); t.tabIndex = i === j ? 0 : -1; });
        panels.forEach(function (p, j) { p.hidden = i !== j; });
      }
      function pickLabel(label) {
        var idx = tabs.findIndex(function (t) { return t.textContent.trim() === label; });
        if (idx >= 0) show(idx);
      }
      tabGroups.push({ pickLabel: pickLabel });
      function activate(i) {
        show(i);
        var lbl = tabs[i] ? tabs[i].textContent.trim() : "";
        if (SYNC_TABS[lbl]) {
          try { localStorage.setItem("tt-tab-pref", lbl); } catch (e) {}
          tabGroups.forEach(function (g) { g.pickLabel(lbl); });
        }
      }
      tabs.forEach(function (t, i) {
        t.addEventListener("click", function () { activate(i); });
        t.addEventListener("keydown", function (e) {
          if (e.key === "ArrowRight") { activate((i + 1) % tabs.length); tabs[(i + 1) % tabs.length].focus(); }
          if (e.key === "ArrowLeft") { activate((i - 1 + tabs.length) % tabs.length); tabs[(i - 1 + tabs.length) % tabs.length].focus(); }
        });
      });
      function fromHash() {
        var id = location.hash.slice(1);
        var i = -1;
        panels.forEach(function (p, j) { if (id && (p.id === id || p.querySelector("#" + CSS.escape(id)))) i = j; });
        if (i >= 0) show(i);
        return i >= 0;
      }
      if (!fromHash()) {
        var prefIdx = savedTab ? tabs.findIndex(function (t) { return t.textContent.trim() === savedTab; }) : -1;
        show(prefIdx >= 0 ? prefIdx : 0);
      }
      window.addEventListener("hashchange", fromHash);
    });

    // One-click Copy buttons on <pre> code blocks.
    document.querySelectorAll("main pre").forEach(function (pre) {
      if (pre.closest(".code-wrap")) return;
      var wrap = document.createElement("div");
      wrap.className = "code-wrap";
      pre.parentNode.insertBefore(wrap, pre);
      wrap.appendChild(pre);
      var b = document.createElement("button");
      b.type = "button";
      b.className = "copy-btn";
      b.textContent = "Copy";
      b.setAttribute("aria-label", "Copy code");
      b.addEventListener("click", function () {
        var txt = pre.textContent || "";
        var ok = function () {
          b.textContent = "Copied";
          setTimeout(function () { b.textContent = "Copy"; }, 1800);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(txt).then(ok, function () {});
        } else {
          var ta = document.createElement("textarea");
          ta.value = txt;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          try { document.execCommand("copy"); ok(); } catch (e) {}
          document.body.removeChild(ta);
        }
      });
      wrap.appendChild(b);
    });

    // Sticky "On this page" scroll-spy highlight.
    var railLinks = Array.prototype.slice.call(document.querySelectorAll('.toc-rail a[href^="#"]'))
      .filter(function (a) { return a.getAttribute("href") !== "#main"; });
    if (railLinks.length && "IntersectionObserver" in window) {
      var byId = {};
      var targets = [];
      railLinks.forEach(function (a) {
        var id = a.getAttribute("href").slice(1);
        var el = document.getElementById(id);
        if (el) { byId[id] = a; targets.push(el); }
      });
      var setActive = function (id) {
        railLinks.forEach(function (a) {
          if (byId[id] === a) a.setAttribute("aria-current", "location");
          else a.removeAttribute("aria-current");
        });
      };
      var obs = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) { if (en.isIntersecting) setActive(en.target.id); });
      }, { rootMargin: "-80px 0px -65% 0px", threshold: 0 });
      targets.forEach(function (el) { obs.observe(el); });
    }

    // Screenshot click-to-zoom lightbox.
    var shotImgs = document.querySelectorAll(".shots img");
    if (shotImgs.length && typeof HTMLDialogElement !== "undefined") {
      var lb = document.createElement("dialog");
      lb.className = "lightbox";
      lb.setAttribute("aria-label", "Screenshot preview");
      lb.innerHTML = '<img alt=""><div class="lb-bar"><span class="lb-cap"></span><button type="button" class="search-close">Close (Esc)</button></div>';
      document.body.appendChild(lb);
      var lbImg = lb.querySelector("img");
      var lbCap = lb.querySelector(".lb-cap");
      lb.querySelector(".search-close").addEventListener("click", function () { lb.close(); });
      lb.addEventListener("click", function (e) { if (e.target === lb) lb.close(); });
      shotImgs.forEach(function (img) {
        img.classList.add("zoomable");
        img.title = "Click to enlarge";
        img.addEventListener("click", function () {
          lbImg.src = img.currentSrc || img.src;
          lbImg.alt = img.alt || "";
          var fig = img.closest("figure");
          var cap = fig ? fig.querySelector("figcaption") : null;
          lbCap.textContent = cap ? cap.textContent : (img.alt || "");
          lb.showModal();
        });
      });
    }

    // Site-wide static search dialog (Ctrl+K / Cmd+K / "/").
    var searchBtn = document.querySelector(".search-btn");
    if (searchBtn && typeof HTMLDialogElement !== "undefined") {
      searchBtn.hidden = false;
      var dlg = document.createElement("dialog");
      dlg.className = "search-dlg";
      dlg.setAttribute("aria-label", "Search documentation");
      dlg.innerHTML =
        '<div class="search-bar"><input type="search" placeholder="Search pages, guides, settings…" aria-label="Search documentation"><button type="button" class="search-close">Esc</button></div>' +
        '<ul class="search-results" role="listbox"></ul>';
      document.body.appendChild(dlg);
      var sInput = dlg.querySelector("input");
      var sList = dlg.querySelector(".search-results");
      var indexData = null;
      var loading = null;
      var selIdx = -1;

      function loadIndex() {
        if (indexData) return Promise.resolve(indexData);
        if (!loading) {
          loading = fetch("assets/search-index.json")
            .then(function (r) { return r.json(); })
            .then(function (d) { indexData = d; return d; })
            .catch(function () { return []; });
        }
        return loading;
      }

      function renderResults(q) {
        sList.innerHTML = "";
        selIdx = -1;
        var terms = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
        if (!terms.length) {
          sList.innerHTML = '<li class="search-empty">Type a keyword, e.g. <code>dnssec</code>, <code>gitops</code>, <code>backup</code>, or <code>vlan</code>.</li>';
          return;
        }
        var hits = [];
        (indexData || []).forEach(function (item) {
          var titleL = item.t.toLowerCase();
          var descL = (item.d || "").toLowerCase();
          var pageMatch = terms.every(function (w) { return titleL.indexOf(w) >= 0 || descL.indexOf(w) >= 0; });
          if (pageMatch) {
            var score = terms.reduce(function (s, w) { return s + (titleL.indexOf(w) >= 0 ? 10 : 3); }, 0);
            hits.push({ href: item.p, title: item.t, meta: item.d, score: score });
          }
          (item.h || []).forEach(function (hd) {
            var hL = hd[1].toLowerCase();
            var combined = titleL + " " + hL;
            if (terms.every(function (w) { return combined.indexOf(w) >= 0; })) {
              var hScore = terms.reduce(function (s, w) { return s + (hL.indexOf(w) >= 0 ? 8 : 2); }, 0);
              hits.push({ href: item.p + "#" + hd[0], title: hd[1], meta: item.t, score: hScore });
            }
          });
        });
        hits.sort(function (a, b) { return b.score - a.score; });
        var top = hits.slice(0, 14);
        if (!top.length) {
          sList.innerHTML = '<li class="search-empty">No matching pages or sections.</li>';
          return;
        }
        top.forEach(function (h, idx) {
          var li = document.createElement("li");
          var a = document.createElement("a");
          a.href = h.href;
          a.setAttribute("role", "option");
          var t = document.createElement("span");
          t.className = "sr-title";
          t.textContent = h.title;
          var m = document.createElement("span");
          m.className = "sr-meta";
          m.textContent = h.meta;
          a.appendChild(t);
          if (h.meta) a.appendChild(m);
          if (idx === 0) { a.setAttribute("aria-selected", "true"); selIdx = 0; }
          a.addEventListener("click", function () { dlg.close(); });
          li.appendChild(a);
          sList.appendChild(li);
        });
      }

      function openSearch() {
        dlg.showModal();
        sInput.focus();
        sInput.select();
        loadIndex().then(function () { renderResults(sInput.value); });
      }

      searchBtn.addEventListener("click", openSearch);
      dlg.querySelector(".search-close").addEventListener("click", function () { dlg.close(); });
      dlg.addEventListener("click", function (e) { if (e.target === dlg) dlg.close(); });
      sInput.addEventListener("input", function () { loadIndex().then(function () { renderResults(sInput.value); }); });
      sInput.addEventListener("keydown", function (e) {
        var links = sList.querySelectorAll("a");
        if (!links.length) return;
        if (e.key === "ArrowDown") {
          e.preventDefault();
          selIdx = (selIdx + 1) % links.length;
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          selIdx = (selIdx - 1 + links.length) % links.length;
        } else if (e.key === "Enter" && selIdx >= 0) {
          e.preventDefault();
          links[selIdx].click();
          return;
        } else {
          return;
        }
        links.forEach(function (a, i) { a.setAttribute("aria-selected", String(i === selIdx)); });
        links[selIdx].scrollIntoView({ block: "nearest" });
      });
      document.addEventListener("keydown", function (e) {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
          e.preventDefault();
          if (dlg.open) dlg.close(); else openSearch();
        } else if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey) {
          var tag = (document.activeElement && document.activeElement.tagName || "").toLowerCase();
          if (tag !== "input" && tag !== "textarea" && tag !== "select" && !dlg.open) {
            e.preventDefault();
            openSearch();
          }
        }
      });
    }
  });
})();
