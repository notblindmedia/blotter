(function () {
  var root = document.documentElement;
  var reduced = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Light/dark: a slow fade, plus one glint along the silver crack.
  var button = document.getElementById("theme");
  var glint = document.getElementById("glint");
  function label() {
    button.setAttribute("aria-label", root.getAttribute("data-theme") === "dark" ? "Switch to light mode" : "Switch to dark mode");
  }
  label();
  button.addEventListener("click", function () {
    var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.classList.add("fading");
    root.setAttribute("data-theme", next);
    label();
    try { localStorage.setItem("theme", next); } catch (e) {}
    if (!reduced && glint) {
      glint.classList.remove("run");
      void glint.getBoundingClientRect();
      glint.classList.add("run");
    }
    clearTimeout(window.fadeTimer);
    window.fadeTimer = setTimeout(function () { root.classList.remove("fading"); }, 900);
  });

  // The silver fills the crack once, when it scrolls into view.
  var seam = document.getElementById("seam");
  if (seam && "IntersectionObserver" in window && !reduced) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { seam.classList.add("drawn"); io.disconnect(); }
      });
    }, { threshold: 0.4 });
    io.observe(seam);
  } else if (seam) {
    seam.classList.add("drawn");
  }

  // Version, size and date of the newest release, straight from GitHub.
  var meta = document.getElementById("release");
  if (meta && window.fetch) {
    fetch("https://api.github.com/repos/notblindmedia/blotter/releases/latest", { headers: { Accept: "application/vnd.github+json" } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (rel) {
        if (!rel || !rel.tag_name) return;
        var zip = (rel.assets || []).filter(function (a) { return a.name === "Blotter.zip"; })[0];
        if (!zip) return;
        var mb = Math.round(zip.size / 1048576);
        var date = new Date(rel.published_at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
        meta.textContent = "One file · " + mb + " MB · version " + rel.tag_name.replace(/^v/, "") + " · " + date + " · free";
      })
      .catch(function () {});
  }

  // On a phone: send the link to the PC instead of downloading here.
  var share = document.getElementById("share");
  if (share) {
    share.addEventListener("click", function () {
      var url = location.href.split("#")[0];
      if (navigator.share) {
        navigator.share({ title: "Blotter", text: "Blotter, a free file checker for Windows", url: url }).catch(function () {});
      } else if (navigator.clipboard) {
        navigator.clipboard.writeText(url).then(function () { share.textContent = "Link copied"; });
      }
    });
  }
})();
