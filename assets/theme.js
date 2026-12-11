// FA Software light/dark theme. Load in <head> WITHOUT defer: it sets the theme before the
// first paint (no flash), then wires every .theme-toggle button once the page has loaded.
// Follows the system setting until the user picks a theme, then remembers it in localStorage.
(function () {
  var THEME_STORAGE_KEY = "theme";
  var root = document.documentElement;
  var systemDarkQuery = window.matchMedia("(prefers-color-scheme: dark)");

  function getStoredTheme() {
    try {
      var storedTheme = localStorage.getItem(THEME_STORAGE_KEY);
      return storedTheme === "light" || storedTheme === "dark" ? storedTheme : null;
    } catch (error) {
      return null;
    }
  }

  function storeTheme(theme) {
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch (error) {
      // Storage unavailable (e.g. private mode): the theme still applies for this visit.
    }
  }

  function updateToggles(theme) {
    var nextTheme = theme === "dark" ? "light" : "dark";
    var buttons = document.querySelectorAll(".theme-toggle");
    for (var i = 0; i < buttons.length; i++) {
      var label = buttons[i].querySelector(".theme-toggle__label");
      if (label) label.textContent = nextTheme === "dark" ? "Dark" : "Light";
      buttons[i].setAttribute("aria-label", "Switch to " + nextTheme + " mode");
    }
  }

  function applyTheme(theme) {
    root.dataset.theme = theme;
    updateToggles(theme);
  }

  root.classList.remove("no-js");
  applyTheme(getStoredTheme() || (systemDarkQuery.matches ? "dark" : "light"));

  document.addEventListener("DOMContentLoaded", function () {
    updateToggles(root.dataset.theme);
    var buttons = document.querySelectorAll(".theme-toggle");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].addEventListener("click", function () {
        var newTheme = root.dataset.theme === "dark" ? "light" : "dark";
        applyTheme(newTheme);
        storeTheme(newTheme);
      });
    }
  });

  // Keep following the system setting while the user hasn't chosen a theme.
  systemDarkQuery.addEventListener("change", function (event) {
    if (!getStoredTheme()) applyTheme(event.matches ? "dark" : "light");
  });
})();
