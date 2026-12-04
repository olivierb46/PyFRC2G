/* Theme: the choice of the user (light or dark) is applied before the page is drawn; none = follow the system. */
(function () {
  "use strict";
  try {
    var theme = window.localStorage.getItem("pyfrc2g.theme");
    if (theme === "light" || theme === "dark") document.documentElement.setAttribute("data-theme", theme);
  } catch (e) { /* storage blocked: the system choice stays */ }
})();
