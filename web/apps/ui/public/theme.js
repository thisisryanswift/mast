// Applies the saved ink palette before first paint. External because the CSP forbids inline scripts.
// An unknown value matches no palette, so the default (vellum) shows.
try {
  var t = localStorage.getItem("mast.theme");
  if (t) document.documentElement.dataset.theme = t;
} catch (e) {
  /* storage blocked: keep the default */
}
