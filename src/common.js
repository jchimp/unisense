/* unisense shared helpers: escaping, copy buttons, secret toggles (inlined by build.py). */
"use strict";
const UI = (() => {
  const esc = s => (s == null ? "" : String(s))
    .replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const DASH = '<span class="dash">—</span>';
  const isEmpty = v => v == null || String(v).trim() === "";

  /** A copy button for `value`. Empty value gives no button. */
  const cpBtn = value => (isEmpty(value) ? "" :
    `<button type="button" class="cp" data-copy="${esc(value)}" title="Copy" aria-label="Copy ${esc(value)}"></button>`);

  /** Value text with a copy button. `shown` is optional display HTML (default: escaped value). */
  const cv = (value, shown, cls = "") => (isEmpty(value) ? DASH :
    `<span class="cv${cls ? " " + cls : ""}"><span class="t">${shown == null ? esc(value) : shown}</span>${cpBtn(value)}</span>`);
  /** Free text (descriptions): copyable, but in the normal font, not monospace. */
  const ctext = value => cv(value, null, "sans");

  /** A tag chip that carries its own copy button. */
  const tagc = (value, cls = "", title = "") => (isEmpty(value) ? "" :
    `<span class="tag ${cls}"${title ? ` title="${esc(title)}"` : ""}>${esc(value)}${cpBtn(value)}</span>`);

  /** "Copy all" button: values joined one per line, ready to paste into a pfSense/UniFi field. */
  const cpAll = (values, label = "Copy all") => {
    const v = values.filter(x => !isEmpty(x));
    return v.length > 1
      ? `<button type="button" class="cpall" data-copy="${esc(v.join("\n"))}" title="Copy all ${v.length}, one per line"><span class="cp"></span>${esc(label)}</button>`
      : "";
  };

  /** A secret: masked until the page's "Show secrets" toggle is on, then copyable. */
  const secret = value => (isEmpty(value) ? '<span class="badge-off">not set</span>' :
    `<span class="secret"><span class="s-mask">set · hidden</span><span class="s-val">${cv(value)}</span></span>`);
  const secretToggle = () =>
    '<label class="toggle secret-toggle" title="Show keys and passwords on this page, so they can be copied"><input type="checkbox"> Show secrets</label>';

  /** Copy text to the clipboard, falling back to execCommand for file:// pages. */
  function copyText(txt) {
    const fallback = () => {
      const ta = document.createElement("textarea");
      ta.value = txt;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand("copy"); } catch { ok = false; }
      ta.remove();
      return ok;
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(txt).then(() => true, () => fallback());
    }
    return Promise.resolve(fallback());
  }

  /** Copy and flash the result on a text button (e.g. "Copy all" on the raw view). */
  function copyWithLabel(txt, btn) {
    copyText(txt).then(ok => {
      if (!btn.dataset.label) btn.dataset.label = btn.textContent;
      btn.textContent = ok ? "Copied" : "Copy failed";
      clearTimeout(btn._t);
      btn._t = setTimeout(() => { btn.textContent = btn.dataset.label; }, 1200);
    });
  }

  document.addEventListener("click", e => {
    const btn = e.target.closest(".cp[data-copy], .cpall[data-copy]");
    if (!btn) return;
    e.preventDefault();
    e.stopPropagation();
    const icon = btn.classList.contains("cp") ? btn : btn.querySelector(".cp");
    copyText(btn.dataset.copy).then(ok => {
      icon.classList.remove("ok", "fail");
      icon.classList.add(ok ? "ok" : "fail");
      btn.title = ok ? "Copied" : "Copy failed";
      clearTimeout(btn._t);
      btn._t = setTimeout(() => { icon.classList.remove("ok", "fail"); btn.title = "Copy"; }, 1200);
    });
  });
  document.addEventListener("change", e => {
    const t = e.target.closest(".secret-toggle input");
    if (!t) return;
    (t.closest(".vpage") || document.body).classList.toggle("show-secrets", t.checked);
  });

  return { esc, DASH, isEmpty, cpBtn, cv, ctext, tagc, cpAll, secret, secretToggle, copyText, copyWithLabel };
})();
