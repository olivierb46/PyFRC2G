/* Theme and density: the choices of the user (light or dark, comfortable or compact) are applied before the page is
   drawn; no theme = follow the system. */
(function () {
  "use strict";
  try {
    var theme = window.localStorage.getItem("pyfrc2g.theme");
    if (theme === "light" || theme === "dark") document.documentElement.setAttribute("data-theme", theme);
    if (window.localStorage.getItem("pyfrc2g.density") === "compact") document.documentElement.setAttribute("data-density", "compact");
  } catch (e) { /* storage blocked: the system choice stays */ }
})();
