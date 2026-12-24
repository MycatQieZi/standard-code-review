(function () {
  "use strict";
  var $ = function (selector, root) { return (root || document).querySelector(selector); };
  var $$ = function (selector, root) { return Array.prototype.slice.call((root || document).querySelectorAll(selector)); };

  /* ---------- Mobile sidebar ---------- */
  var sidebar = $("#sidebar");
  var backdrop = $("#backdrop");
  var openBtn = $("#openMenu");
  var closeBtn = $("#closeMenu");
  var mobileQuery = window.matchMedia("(max-width: 1023px)");

  function setMenu(open) {
    if (!sidebar || !backdrop || !openBtn) return;
    sidebar.classList.toggle("open", open);
    backdrop.classList.toggle("open", open);
    openBtn.setAttribute("aria-expanded", open ? "true" : "false");
  }

  if (openBtn) {
    openBtn.addEventListener("click", function () {
      setMenu(true);
      if (closeBtn) closeBtn.focus();
    });
  }
  if (closeBtn) closeBtn.addEventListener("click", function () { setMenu(false); if (openBtn) openBtn.focus(); });
  if (backdrop) backdrop.addEventListener("click", function () { setMenu(false); });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && sidebar && sidebar.classList.contains("open")) {
      setMenu(false);
      if (openBtn) openBtn.focus();
    }
  });
  if (sidebar) {
    $$("a", sidebar).forEach(function (link) {
      link.addEventListener("click", function () { if (mobileQuery.matches) setMenu(false); });
    });
  }
  if (mobileQuery.addEventListener) {
    mobileQuery.addEventListener("change", function () { if (!mobileQuery.matches) setMenu(false); });
  }

  /* ---------- Scroll spy + breadcrumb ---------- */
  var sections = $$(".content-section");
  var navLinks = $$(".nav-primary[data-section]");
  var breadcrumb = $("#breadcrumb");
  var lastSectionId = "";

  function updateSpy() {
    if (!sections.length) return;
    var y = window.pageYOffset || document.documentElement.scrollTop || 0;
    var threshold = y + 150;
    var current = sections[0];
    for (var i = 0; i < sections.length; i += 1) {
      var top = sections[i].getBoundingClientRect().top + y;
      if (top <= threshold) current = sections[i];
    }
    if (!current || current.id === lastSectionId) return;
    lastSectionId = current.id;
    navLinks.forEach(function (link) {
      var active = link.getAttribute("data-section") === current.id;
      link.classList.toggle("active", active);
      if (active) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    });
    if (breadcrumb) {
      var title = current.getAttribute("data-title") || current.id;
      breadcrumb.textContent = "标准代码审查 Skill / ";
      var strong = document.createElement("strong");
      strong.textContent = title;
      breadcrumb.appendChild(strong);
    }
  }

  var spyTicking = false;
  function requestSpy() {
    if (spyTicking) return;
    spyTicking = true;
    window.requestAnimationFrame(function () {
      spyTicking = false;
      updateSpy();
    });
  }
  window.addEventListener("scroll", requestSpy, { passive: true });
  window.addEventListener("resize", requestSpy);
  window.addEventListener("hashchange", function () { window.setTimeout(updateSpy, 60); });
  updateSpy();

  /* ---------- 41-rule filter ---------- */
  var ruleTable = $("#ruleTable");
  if (ruleTable) {
    var rows = $$("tbody tr", ruleTable);
    var search = $("#ruleSearch");
    var oldVerdict = $("#oldVerdict");
    var newVerdict = $("#newVerdict");
    var level = $("#ruleLevel");
    var change = $("#ruleChange");
    var count = $("#ruleCount");
    var empty = $("#ruleEmpty");
    var reset = $("#resetRules");
    var quickButtons = $$("[data-quick]");

    function normalize(value) {
      return String(value || "").toLowerCase().replace(/\s+/g, "");
    }

    function applyFilters() {
      if (!search || !oldVerdict || !newVerdict || !level || !change) return;
      var query = normalize(search.value);
      var visible = 0;
      var changeValue = change.value;
      rows.forEach(function (row) {
        var data = row.dataset;
        var show = true;
        if (query && normalize(row.textContent).indexOf(query) === -1) show = false;
        if (show && oldVerdict.value !== "all" && data.old !== oldVerdict.value) show = false;
        if (show && newVerdict.value !== "all" && data.new !== newVerdict.value) show = false;
        if (show && level.value !== "all" && data.level !== level.value) show = false;
        if (show) {
          if (changeValue === "flip" && data.change !== "flip") show = false;
          else if (changeValue === "still" && data.new !== "不符合") show = false;
          else if (changeValue === "redline" && data.redline !== "1") show = false;
        }
        row.classList.toggle("filtered-out", !show);
        if (show) visible += 1;
      });
      if (count) count.textContent = "显示 " + visible + " / " + rows.length + " 条规则";
      if (empty) empty.classList.toggle("visible", visible === 0);
      quickButtons.forEach(function (button) {
        button.classList.toggle("active", button.dataset.quick === changeValue);
      });
    }

    if (search) search.addEventListener("input", applyFilters);
    [oldVerdict, newVerdict, level, change].forEach(function (control) {
      if (control) control.addEventListener("change", applyFilters);
    });
    quickButtons.forEach(function (button) {
      button.addEventListener("click", function () {
        if (change) change.value = button.dataset.quick;
        applyFilters();
      });
    });
    if (reset) {
      reset.addEventListener("click", function () {
        if (search) search.value = "";
        if (oldVerdict) oldVerdict.value = "all";
        if (newVerdict) newVerdict.value = "all";
        if (level) level.value = "all";
        if (change) change.value = "all";
        applyFilters();
        if (search) search.focus();
      });
    }
    applyFilters();
  }

  /* ---------- Print: open all details, restore afterwards ---------- */
  var printButton = $("#printButton");
  var printOpened = [];
  if (printButton) printButton.addEventListener("click", function () { window.print(); });
  window.addEventListener("beforeprint", function () {
    printOpened = [];
    $$("details:not([open])").forEach(function (detail) {
      detail.open = true;
      printOpened.push(detail);
    });
  });
  window.addEventListener("afterprint", function () {
    printOpened.forEach(function (detail) { detail.open = false; });
    printOpened = [];
  });
})();
