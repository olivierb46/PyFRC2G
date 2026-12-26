/* PyFRC2G web application: table filters, confirmations, firewall form, auto refresh. */
(function () {
  "use strict";

  // Tables: <table data-filter> with a search box (data-search="id") and per-column inputs. Also: sort by clicking a
  // header, choose the columns, export what is shown as CSV, and pages (50 rows by default) for the long ones.
  var storage = {
    get: function (key) { try { return window.localStorage.getItem(key); } catch (e) { return null; } },
    set: function (key, value) { try { window.localStorage.setItem(key, value); } catch (e) { /* blocked */ } }
  };
  function csvCell(text) {
    text = String(text).replace(/\s+/g, " ").trim();
    if (/^[=+\-@]/.test(text)) text = "'" + text;  // A spreadsheet would run it as a formula.
    return '"' + text.replace(/"/g, '""') + '"';
  }
  function compare(a, b) {
    var x = parseFloat(a.replace(/[, ]/g, "")), y = parseFloat(b.replace(/[, ]/g, ""));
    if (!isNaN(x) && !isNaN(y) && /^[-+]?[\d.,\s]+$/.test(a) && /^[-+]?[\d.,\s]+$/.test(b)) return x - y;
    return a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });
  }
  document.querySelectorAll("table[data-filter]").forEach(function (table) {
    var inputs = table.querySelectorAll("tr.filters input");
    var search = table.dataset.search ? document.getElementById(table.dataset.search) : null;
    var counter = table.dataset.count ? document.getElementById(table.dataset.count) : null;
    var tools = search ? search.parentElement : null;
    var body = table.tBodies[0];
    var rows = Array.prototype.slice.call(body.rows);
    var headers = Array.prototype.slice.call(table.tHead.rows[0].cells);
    var name = (table.dataset.search || "table").replace(/-search$/, "");
    var state = { sort: -1, dir: 1, page: 0, size: parseInt(storage.get("pyfrc2g.size") || "50", 10), cols: {} };
    try { state.cols = JSON.parse(storage.get("pyfrc2g.cols." + name) || "{}"); } catch (e) { state.cols = {}; }
    // The sort of a table is remembered, per table, in this browser.
    try {
      var savedSort = JSON.parse(storage.get("pyfrc2g.sort." + name) || "null");
      if (savedSort && savedSort.sort >= 0 && savedSort.sort < table.tHead.rows[0].cells.length) {
        state.sort = savedSort.sort; state.dir = savedSort.dir === -1 ? -1 : 1;
      }
    } catch (e) { /* ignore a damaged value */ }
    var pager = null;

    function render() {
      var global = search ? search.value.toLowerCase() : "";
      var values = Array.prototype.map.call(inputs, function (i) { return i.value.toLowerCase(); });
      if (state.sort >= 0) {
        var key = function (row) { return row.cells[state.sort] ? row.cells[state.sort].textContent.trim() : ""; };
        rows.sort(function (a, b) { return state.dir * compare(key(a), key(b)); });
        rows.forEach(function (row) { body.appendChild(row); });
      }
      var matching = rows.filter(function (row) {
        for (var i = 0; i < values.length; i++) {
          if (values[i] && row.cells[i] && row.cells[i].textContent.toLowerCase().indexOf(values[i]) === -1) return false;
        }
        return !global || row.textContent.toLowerCase().indexOf(global) !== -1;
      });
      var size = state.size > 0 ? state.size : matching.length || 1;
      var pages = Math.max(1, Math.ceil(matching.length / size));
      state.page = Math.min(state.page, pages - 1);
      var first = state.page * size;
      rows.forEach(function (row) { row.hidden = true; });
      matching.forEach(function (row, i) { row.hidden = !(i >= first && i < first + size); });
      if (counter) counter.textContent = matching.length + " / " + rows.length;
      if (pager) {
        pager.hidden = rows.length <= 25;
        pager.querySelector(".pager-info").textContent = "page " + (state.page + 1) + " / " + pages;
        pager.querySelector(".pager-prev").disabled = state.page === 0;
        pager.querySelector(".pager-next").disabled = state.page >= pages - 1;
      }
      headers.forEach(function (th, i) {
        th.setAttribute("aria-sort", i === state.sort ? (state.dir > 0 ? "ascending" : "descending") : "none");
      });
      return matching;
    }
    function applyColumns() {
      var rowsAll = [table.tHead.rows[0], table.querySelector("tr.filters")].concat(rows);
      rowsAll.forEach(function (tr) {
        if (!tr) return;
        Array.prototype.forEach.call(tr.cells, function (cell, i) { cell.hidden = !!state.cols[i]; });
      });
    }
    function reset() { state.page = 0; render(); }

    // Sort: a click on a header (not on the filter row).
    headers.forEach(function (th, i) {
      if (!th.textContent.trim()) return;
      th.classList.add("sortable"); th.tabIndex = 0;
      var go = function () {
        state.dir = state.sort === i ? -state.dir : 1; state.sort = i;
        storage.set("pyfrc2g.sort." + name, JSON.stringify({ sort: state.sort, dir: state.dir }));
        reset();
      };
      th.addEventListener("click", go);
      th.addEventListener("keydown", function (event) { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); go(); } });
    });
    inputs.forEach(function (i) { i.addEventListener("input", reset); });
    if (search) search.addEventListener("input", reset);

    if (tools) {
      // Columns, CSV and the size of the pages.
      var columns = document.createElement("details"); columns.className = "columns-menu";
      var summary = document.createElement("summary"); summary.textContent = "Columns"; columns.appendChild(summary);
      var list = document.createElement("div"); list.className = "columns-list"; columns.appendChild(list);
      headers.forEach(function (th, i) {
        if (!th.textContent.trim()) return;
        var label = document.createElement("label"); label.className = "check";
        var box = document.createElement("input"); box.type = "checkbox"; box.checked = !state.cols[i];
        box.addEventListener("change", function () {
          if (box.checked) delete state.cols[i]; else state.cols[i] = 1;
          storage.set("pyfrc2g.cols." + name, JSON.stringify(state.cols)); applyColumns();
        });
        label.appendChild(box); label.appendChild(document.createTextNode(" " + th.textContent.trim())); list.appendChild(label);
      });
      var csv = document.createElement("button"); csv.type = "button"; csv.className = "btn small secondary"; csv.textContent = "CSV";
      csv.title = "Download what is shown (every page) as a CSV file";
      csv.addEventListener("click", function () {
        var kept = headers.map(function (th, i) { return i; }).filter(function (i) { return !state.cols[i] && headers[i].textContent.trim(); });
        var lines = [kept.map(function (i) { return csvCell(headers[i].textContent); }).join(",")];
        render();
        var values = Array.prototype.map.call(inputs, function (input) { return input.value.toLowerCase(); });
        var global = search ? search.value.toLowerCase() : "";
        rows.forEach(function (row) {
          for (var i = 0; i < values.length; i++) { if (values[i] && row.cells[i] && row.cells[i].textContent.toLowerCase().indexOf(values[i]) === -1) return; }
          if (global && row.textContent.toLowerCase().indexOf(global) === -1) return;
          lines.push(kept.map(function (i) { return csvCell(row.cells[i] ? row.cells[i].textContent : ""); }).join(","));
        });
        var blob = new Blob(["\ufeff" + lines.join("\r\n") + "\r\n"], { type: "text/csv;charset=utf-8" });
        var link = document.createElement("a"); link.href = URL.createObjectURL(blob); link.download = name + ".csv";
        document.body.appendChild(link); link.click(); link.remove(); setTimeout(function () { URL.revokeObjectURL(link.href); }, 1000);
      });
      var sizes = document.createElement("select"); sizes.setAttribute("aria-label", "Rows per page"); sizes.className = "page-size";
      [[25, "25"], [50, "50"], [100, "100"], [250, "250"], [0, "all"]].forEach(function (option) {
        var element = document.createElement("option"); element.value = option[0]; element.textContent = option[1] + " rows";
        if (option[0] === state.size) element.selected = true; sizes.appendChild(element);
      });
      sizes.addEventListener("change", function () { state.size = parseInt(sizes.value, 10); storage.set("pyfrc2g.size", String(state.size)); reset(); });
      pager = document.createElement("span"); pager.className = "pager";
      pager.innerHTML = '<button type="button" class="btn small secondary pager-prev" aria-label="Previous page">‹</button> <span class="pager-info"></span> <button type="button" class="btn small secondary pager-next" aria-label="Next page">›</button>';
      pager.querySelector(".pager-prev").addEventListener("click", function () { state.page--; render(); });
      pager.querySelector(".pager-next").addEventListener("click", function () { state.page++; render(); });
      tools.appendChild(columns); tools.appendChild(csv); tools.appendChild(sizes); tools.appendChild(pager);
    }
    applyColumns();
    render();
  });

  // A row of a table is a link as a whole: a click anywhere in it (not on a control or a link of its own) follows
  // the link of its first cell, so that a rule opens its panel and a finding its page.
  document.querySelectorAll("table[data-filter] tbody tr").forEach(function (row) {
    var link = row.cells[0] && row.cells[0].querySelector("a[href]");
    if (!link) return;
    row.classList.add("row-link");
    row.addEventListener("click", function (event) {
      if (event.target.closest("a, button, input, select, textarea, label, summary")) return;
      if (window.getSelection && String(window.getSelection())) return;  // The user is selecting some text.
      link.click();
    });
  });

  // A button data-insert="@name " data-target="field-id" puts the text in the field (mentions in a comment).
  document.querySelectorAll("button[data-insert]").forEach(function (button) {
    button.addEventListener("click", function () {
      var field = document.getElementById(button.dataset.target);
      if (!field) return;
      var at = field.selectionStart === undefined ? field.value.length : field.selectionStart;
      field.value = field.value.slice(0, at) + button.dataset.insert + field.value.slice(field.selectionEnd || at);
      field.focus();
      var end = at + button.dataset.insert.length;
      if (field.setSelectionRange) field.setSelectionRange(end, end);
    });
  });

  // <input type="checkbox" data-check-all="table-id">: tick or untick the visible row checkboxes of a table.
  document.querySelectorAll("input[data-check-all]").forEach(function (box) {
    box.addEventListener("change", function () {
      var table = document.getElementById(box.dataset.checkAll);
      if (!table) return;
      table.querySelectorAll("tbody tr:not([hidden]) input[type=checkbox]").forEach(function (cb) { cb.checked = box.checked; });
    });
  });

  // Sidebar groups: collapsible, remembered. A group is open while it holds the current page; otherwise it
  // starts collapsed (so that the whole menu fits) until the user opens it.
  document.querySelectorAll(".nav-group").forEach(function (group) {
    var button = group.querySelector(".nav-title");
    var key = "pyfrc2g.nav." + group.dataset.key;
    var active = group.classList.contains("has-active");
    function set(collapsed) {
      group.classList.toggle("collapsed", collapsed);
      button.setAttribute("aria-expanded", collapsed ? "false" : "true");
    }
    var stored = null;
    try { stored = window.localStorage.getItem(key); } catch (e) { /* storage blocked */ }
    // Open when it holds the page; else what the user chose; else its default (some groups start open).
    set(!active && (stored === "closed" || (stored !== "open" && group.dataset.default !== "open")));
    button.addEventListener("click", function () {
      var collapsed = !group.classList.contains("collapsed");
      set(collapsed);
      try { window.localStorage.setItem(key, collapsed ? "closed" : "open"); } catch (e) { /* ignore */ }
    });
  });

  // Rule detail: a link marked data-rule-detail opens the rule in a side panel (the link itself is the full page).
  var drawerLinks = document.querySelectorAll("a[data-rule-detail], a[data-preview]");
  if (drawerLinks.length) {
    var opener = null;
    var closeDrawer = function () {
      var overlay = document.querySelector(".drawer-overlay"), drawer = document.querySelector(".drawer");
      if (overlay) overlay.remove();
      if (drawer) drawer.remove();
      if (opener) opener.focus();
    };
    document.addEventListener("click", function (event) {
      var link = event.target.closest && event.target.closest("a[data-rule-detail], a[data-preview]");
      if (!link || event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
      event.preventDefault();
      opener = link;
      fetch(link.href + (link.href.indexOf("?") < 0 ? "?" : "&") + "partial=1", { credentials: "same-origin" })
        .then(function (response) { if (!response.ok) throw new Error(response.status); return response.text(); })
        .then(function (html) {
          closeDrawer();
          var overlay = document.createElement("div"); overlay.className = "drawer-overlay";
          var drawer = document.createElement("aside"); drawer.className = "drawer";
          drawer.setAttribute("role", "dialog"); drawer.setAttribute("aria-modal", "true"); drawer.setAttribute("aria-label", link.dataset.label || "Rule detail");
          var close = document.createElement("button"); close.type = "button"; close.className = "btn small secondary drawer-close"; close.textContent = "Close";
          close.addEventListener("click", closeDrawer); overlay.addEventListener("click", closeDrawer);
          drawer.appendChild(close); drawer.insertAdjacentHTML("beforeend", html);
          document.body.appendChild(overlay); document.body.appendChild(drawer); close.focus();
        })
        .catch(function () { window.location.href = link.href; });
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") { closeDrawer(); return; }
      // The panel is modal: Tab stays inside it.
      var drawer = document.querySelector(".drawer");
      if (event.key !== "Tab" || !drawer) return;
      var items = drawer.querySelectorAll("a[href], button, input, select, textarea, [tabindex]:not([tabindex='-1'])");
      if (!items.length) return;
      var first = items[0], last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
      else if (!drawer.contains(document.activeElement)) { event.preventDefault(); first.focus(); }
    });
  }

  // Menu of a narrow screen.
  var side = document.querySelector(".sidebar"), toggle = document.querySelector(".menu-toggle");
  if (side && toggle) {
    toggle.addEventListener("click", function () {
      var open = side.classList.toggle("open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  // Theme: automatic (the system), light, dark; kept in this browser.
  var themeButton = document.querySelector("[data-theme-toggle]");
  if (themeButton) {
    var order = ["auto", "light", "dark"];
    var current = function () {
      var value = document.documentElement.getAttribute("data-theme");
      return value === "light" || value === "dark" ? value : "auto";
    };
    var label = function () { themeButton.textContent = "Theme: " + current(); };
    label();
    themeButton.addEventListener("click", function () {
      var next = order[(order.indexOf(current()) + 1) % order.length];
      if (next === "auto") document.documentElement.removeAttribute("data-theme");
      else document.documentElement.setAttribute("data-theme", next);
      try {
        if (next === "auto") window.localStorage.removeItem("pyfrc2g.theme");
        else window.localStorage.setItem("pyfrc2g.theme", next);
      } catch (e) { /* storage blocked */ }
      label();
    });
  }

  // Multi-select with suggestions: <input data-multiselect list="datalist-id"> becomes chips with a search box over the
  // suggestions (free entry allowed); the original field keeps its name and a comma separated value, so the server
  // does not change. data-multiselect="prefixed" is for the firewall scopes ("site: Paris; tag: prod; fw: fw1").
  document.querySelectorAll("input[data-multiselect]").forEach(function (original) {
    var prefixed = original.dataset.multiselect === "prefixed";
    var datalist = original.getAttribute("list") ? document.getElementById(original.getAttribute("list")) : null;
    var options = datalist ? Array.prototype.map.call(datalist.options, function (o) { return o.value; }) : [];
    var values = [], active = -1;
    function unique(list) { var seen = {}; return list.filter(function (v) { var k = v.toLowerCase(); if (!v || seen[k]) return false; seen[k] = 1; return true; }); }
    function parse(text) {
      if (!prefixed) return unique(text.split(",").map(function (v) { return v.trim(); }));
      var out = [];
      text.split(/[;\n]/).forEach(function (part) {
        var at = part.indexOf(":");
        if (at < 0) { if (part.trim()) out.push(part.trim()); return; }
        var label = part.slice(0, at).trim();
        part.slice(at + 1).split(",").forEach(function (item) { if (item.trim()) out.push(label + ": " + item.trim()); });
      });
      return unique(out);
    }
    function normalise(text) {
      text = text.trim();
      if (!prefixed || /^(sites?|tags?|fw|firewalls?)\s*:/i.test(text)) return text;
      var found = options.filter(function (o) { return o.toLowerCase().replace(/^[a-z]+:\s*/, "") === text.toLowerCase(); });
      return found.length === 1 ? found[0] : "";  // A bare name that matches one suggestion; else nothing.
    }
    var wrap = document.createElement("div"); wrap.className = "ms";
    var chips = document.createElement("span"); chips.className = "ms-chips";
    var field = document.createElement("input"); field.type = "text"; field.className = "ms-input"; field.autocomplete = "off";
    field.setAttribute("role", "combobox"); field.setAttribute("aria-expanded", "false"); field.setAttribute("aria-autocomplete", "list");
    var list = document.createElement("ul"); list.className = "ms-list"; list.setAttribute("role", "listbox"); list.hidden = true;
    var hiddenId = original.id;
    if (hiddenId) { original.id = hiddenId + "-value"; field.id = hiddenId; }
    field.placeholder = original.getAttribute("placeholder") || "";
    original.type = "hidden"; original.removeAttribute("list");
    original.parentNode.insertBefore(wrap, original);
    wrap.appendChild(chips); wrap.appendChild(field); wrap.appendChild(list); wrap.appendChild(original);
    values = parse(original.value);

    function sync() {
      original.value = values.join(prefixed ? "; " : ", ");
      chips.textContent = "";
      values.forEach(function (value) {
        var chip = document.createElement("span"); chip.className = "ms-chip"; chip.textContent = value;
        var remove = document.createElement("button"); remove.type = "button"; remove.className = "ms-x"; remove.textContent = "×";
        remove.setAttribute("aria-label", "Remove " + value);
        remove.addEventListener("click", function () { values = values.filter(function (v) { return v !== value; }); sync(); field.focus(); });
        chip.appendChild(remove); chips.appendChild(chip);
      });
      field.placeholder = values.length ? "" : (original.getAttribute("placeholder") || "");
    }
    function add(text) {
      text = normalise(text);
      if (text) { values = unique(values.concat([text])); sync(); }
      field.value = ""; close();
    }
    function close() { list.hidden = true; active = -1; field.setAttribute("aria-expanded", "false"); }
    function open() {
      var query = field.value.trim().toLowerCase();
      var taken = values.map(function (v) { return v.toLowerCase(); });
      var matches = options.filter(function (o) { return taken.indexOf(o.toLowerCase()) < 0 && (!query || o.toLowerCase().indexOf(query) >= 0); }).slice(0, 40);
      list.textContent = ""; active = -1;
      matches.forEach(function (option, i) {
        var item = document.createElement("li"); item.setAttribute("role", "option"); item.textContent = option;
        item.addEventListener("mousedown", function (event) { event.preventDefault(); add(option); field.focus(); open(); });
        list.appendChild(item);
      });
      list.hidden = !matches.length; field.setAttribute("aria-expanded", matches.length ? "true" : "false");
    }
    function highlight(step) {
      var items = list.children; if (!items.length) return;
      active = (active + step + items.length) % items.length;
      Array.prototype.forEach.call(items, function (item, i) { item.classList.toggle("active", i === active); });
    }
    field.addEventListener("input", open);
    field.addEventListener("focus", open);
    field.addEventListener("blur", function () { if (field.value.trim()) add(field.value); else close(); });
    field.addEventListener("keydown", function (event) {
      if (event.key === "ArrowDown") { event.preventDefault(); if (list.hidden) open(); highlight(1); }
      else if (event.key === "ArrowUp") { event.preventDefault(); highlight(-1); }
      else if (event.key === "Enter" || (event.key === "," && !prefixed)) {
        event.preventDefault();
        if (active >= 0 && list.children[active]) add(list.children[active].textContent); else if (field.value.trim()) add(field.value);
        else if (event.key === "Enter") field.form && field.form.requestSubmit();
      }
      else if (event.key === "Escape") { close(); }
      else if (event.key === "Backspace" && !field.value && values.length) { values.pop(); sync(); open(); }
    });
    wrap.addEventListener("click", function (event) { if (event.target === wrap || event.target === chips) field.focus(); });
    sync();
  });

  // <details data-remember="key">: remembers in this browser whether it was left open or folded.
  document.querySelectorAll("details[data-remember]").forEach(function (details) {
    var key = "pyfrc2g.open." + details.dataset.remember;
    var stored = storage.get(key);
    if (stored === "closed") details.open = false;
    details.addEventListener("toggle", function () { storage.set(key, details.open ? "open" : "closed"); });
  });

  // Progress bars (the width comes from a class: no inline style).
  document.querySelectorAll(".gs-fill[data-total]").forEach(function (bar) {
    var total = parseInt(bar.dataset.total, 10) || 1, done = parseInt(bar.dataset.done, 10) || 0;
    bar.className = "gs-fill p" + Math.round(100 * done / total);
  });

  // A field that fails the browser validation inside a closed <details> would block the form without a message:
  // open it so that the field can be seen.
  document.addEventListener("invalid", function (event) {
    var details = event.target.closest && event.target.closest("details");
    while (details) { details.open = true; details = details.parentElement && details.parentElement.closest("details"); }
  }, true);

  // <button data-print>: print the page (the menu and the buttons are hidden by the print style).
  document.querySelectorAll("[data-print]").forEach(function (button) {
    button.addEventListener("click", function () { window.print(); });
  });

  // "/" focuses the global search box (unless the user is typing somewhere).
  document.addEventListener("keydown", function (event) {
    var tag = (event.target && event.target.tagName || "").toLowerCase();
    if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
    if (tag === "input" || tag === "textarea" || tag === "select" || (event.target && event.target.isContentEditable)) return;
    var box = document.getElementById("global-search");
    if (box) { event.preventDefault(); box.focus(); box.select(); }
  });

  // Density: comfortable or compact spacing; kept in this browser.
  var densityButton = document.querySelector("[data-density-toggle]");
  if (densityButton) {
    var showDensity = function () {
      var compact = document.documentElement.getAttribute("data-density") === "compact";
      densityButton.textContent = "Density: " + (compact ? "compact" : "comfortable");
    };
    showDensity();
    densityButton.addEventListener("click", function () {
      var compact = document.documentElement.getAttribute("data-density") === "compact";
      if (compact) document.documentElement.removeAttribute("data-density");
      else document.documentElement.setAttribute("data-density", "compact");
      try {
        if (compact) window.localStorage.removeItem("pyfrc2g.density");
        else window.localStorage.setItem("pyfrc2g.density", "compact");
      } catch (e) { /* storage blocked */ }
      showDensity();
    });
  }

  // Ctrl+K (or Cmd+K): a box to jump to a page, or to search the data when no page matches.
  var palette = document.getElementById("palette");
  var paletteData = document.getElementById("palette-data");
  if (palette && paletteData && typeof palette.showModal === "function") {
    var pages = [];
    try { pages = JSON.parse(paletteData.textContent); } catch (e) { pages = []; }
    var input = document.getElementById("palette-input");
    var list = document.getElementById("palette-list");
    var chosen = 0, shown = [];
    var draw = function () {
      var text = input.value.trim().toLowerCase();
      shown = pages.filter(function (p) {
        return !text || (p.label + " " + p.section).toLowerCase().indexOf(text) >= 0;
      }).slice(0, 8);
      if (chosen >= shown.length) chosen = 0;
      list.textContent = "";
      shown.forEach(function (p, i) {
        var li = document.createElement("li");
        li.setAttribute("role", "option");
        if (i === chosen) li.className = "on";
        var a = document.createElement("a");
        a.href = p.url;
        a.textContent = p.label;
        li.appendChild(a);
        if (p.section) {
          var hint = document.createElement("span");
          hint.className = "muted small";
          hint.textContent = p.section;
          li.appendChild(hint);
        }
        list.appendChild(li);
      });
    };
    document.addEventListener("keydown", function (event) {
      if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === "k") {
        event.preventDefault();
        if (!palette.open) palette.showModal();
        input.value = "";
        chosen = 0;
        draw();
        input.focus();
      }
    });
    input.addEventListener("input", function () { chosen = 0; draw(); });
    input.addEventListener("keydown", function (event) {
      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        event.preventDefault();
        if (shown.length) chosen = (chosen + (event.key === "ArrowDown" ? 1 : shown.length - 1)) % shown.length;
        draw();
      } else if (event.key === "Enter" && shown.length) {
        // A page that matches wins; with no match the form searches the data.
        event.preventDefault();
        window.location.href = shown[chosen].url;
      }
    });
    palette.addEventListener("click", function (event) { if (event.target === palette) palette.close(); });
  }

  // <form data-confirm="message">: ask before destructive actions.
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.dataset.confirm)) event.preventDefault();
    });
  });

  // <button data-confirm="message">: the same for a button among others in a form.
  document.querySelectorAll("button[data-confirm]").forEach(function (button) {
    button.addEventListener("click", function (event) {
      if (!window.confirm(button.dataset.confirm)) event.preventDefault();
    });
  });

  // Keyboard in the lists: j / k move between the rows, x ticks a row, Enter opens it, p previews it, a goes to the
  // bulk bar, ? shows the keys. Nothing happens while somebody types in a field.
  (function () {
    var table = document.querySelector("main table[data-filter], main table#rem-table");
    if (!table) return;
    var current = null;
    var rows = function () {
      return Array.prototype.filter.call(table.querySelectorAll("tbody tr"), function (r) { return !r.hidden && r.offsetParent !== null; });
    };
    var focusRow = function (row) {
      if (current) current.classList.remove("kbd-focus");
      current = row; if (!row) return;
      row.classList.add("kbd-focus"); row.setAttribute("tabindex", "-1"); row.focus({ preventScroll: true });
      row.scrollIntoView({ block: "nearest" });
    };
    var help = document.getElementById("kbd-help");
    document.addEventListener("keydown", function (event) {
      var target = event.target;
      if (event.ctrlKey || event.metaKey || event.altKey) return;
      if (target.closest && target.closest("input, select, textarea, [contenteditable], dialog, .drawer")) return;
      var list = rows(), at = list.indexOf(current);
      if (event.key === "j" || event.key === "k") {
        event.preventDefault();
        focusRow(list[Math.max(0, Math.min(list.length - 1, at < 0 ? 0 : at + (event.key === "j" ? 1 : -1)))]);
      } else if (event.key === "x" && current) {
        var box = current.querySelector("input[type=checkbox]");
        if (box) { box.checked = !box.checked; box.dispatchEvent(new Event("change", { bubbles: true })); }
      } else if (event.key === "Enter" && current && target === current) {
        var link = current.querySelector("a[href]"); if (link) link.click();
      } else if (event.key === "p" && current) {
        var preview = current.querySelector("a[data-preview]"); if (preview) preview.click();
      } else if (event.key === "a") {
        var field = document.querySelector("#bulk-form input[name=assignee]");
        if (field) { event.preventDefault(); field.focus(); }
      } else if (event.key === "?" && help) {
        help.hidden = !help.hidden;
      } else if (event.key === "Escape" && help && !help.hidden) { help.hidden = true; }
    });
  })();

  // Firewall form: show the credential fields of the selected type.
  var type = document.getElementById("fw-type");
  if (type) {
    var toggle = function () {
      document.querySelectorAll("[data-type]").forEach(function (el) {
        el.classList.toggle("hidden", el.dataset.type.split(" ").indexOf(type.value) < 0);
      });
    };
    type.addEventListener("change", toggle);
    toggle();
  }

  // <select data-autosubmit>: apply a filter as soon as it changes.
  document.querySelectorAll("select[data-autosubmit]").forEach(function (select) {
    select.addEventListener("change", function () { select.form.submit(); });
  });

  // Firewall form: show the fields of the selected mode (data-when="select-id:value").
  document.querySelectorAll("[data-when]").forEach(function (el) {
    var parts = el.dataset.when.split(":");
    var select = document.getElementById(parts[0]);
    if (!select) return;
    var update = function () { el.classList.toggle("hidden", select.value !== parts[1]); };
    select.addEventListener("change", update);
    update();
  });

  // Pages showing a running analysis refresh themselves.
  var refresh = document.body.dataset.refresh;
  if (refresh) window.setTimeout(function () { window.location.reload(); }, parseInt(refresh, 10) * 1000);
})();
