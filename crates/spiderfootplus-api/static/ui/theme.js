// Runs before first paint so the page never flashes the wrong theme.
// "system" follows the OS; dark is the default otherwise.
(function () {
  var pref = "system";
  try {
    pref = localStorage.getItem("sfp_theme") || "system";
  } catch (e) {
    /* storage blocked */
  }
  var light = pref === "light" || (pref === "system" && window.matchMedia && matchMedia("(prefers-color-scheme: light)").matches);
  document.documentElement.setAttribute("data-theme", light ? "light" : "dark");
})();
