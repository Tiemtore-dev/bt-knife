try {
  var t = localStorage.getItem("bt-knife-theme");
  if (t === "light" || t === "dark") {
    document.documentElement.dataset.theme = t;
  }
} catch (e) {}
