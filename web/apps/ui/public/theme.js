// Applies the saved appearance preference before first paint. External because the CSP forbids inline scripts.
try {
  var pref = localStorage.getItem("mast.theme");
  var dark =
    pref === "dark" ||
    pref === "slate" ||
    ((!pref || pref === "system") &&
      window.matchMedia &&
      window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "slate" : "vellum";
} catch (e) {
  /* storage blocked: keep the default */
}
