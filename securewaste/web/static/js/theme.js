/* Theme: follows the system until the user picks one; the choice is kept in this browser only.
   Loaded in <head> so the theme is set before first paint. CSP: external file, no inline script. */
(function () {
  var KEY = "sw-theme", root = document.documentElement;
  function stored() { try { return localStorage.getItem(KEY); } catch (e) { return null; } }
  function system() { return matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"; }
  function label() {
    var next = root.dataset.theme === "light" ? "dark" : "light";
    document.querySelectorAll("[data-theme-toggle]").forEach(function (b) {
      b.setAttribute("aria-label", "Switch to " + next + " theme");
      b.setAttribute("title", "Switch to " + next + " theme");
    });
  }
  root.dataset.theme = stored() || system();
  document.addEventListener("DOMContentLoaded", label);
  document.addEventListener("click", function (e) {
    if (!e.target.closest("[data-theme-toggle]")) return;
    root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
    try { localStorage.setItem(KEY, root.dataset.theme); } catch (err) { /* private mode: theme lasts this page */ }
    label();
  });
  matchMedia("(prefers-color-scheme: light)").addEventListener("change", function () {
    if (!stored()) { root.dataset.theme = system(); label(); }
  });
})();
