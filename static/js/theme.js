/* Runs in <head> before paint: applies the saved theme (default: dark) to avoid a flash. */
(function () {
    var t = null;
    try { t = localStorage.getItem("soc-theme"); } catch (e) { /* storage blocked */ }
    if (t !== "light" && t !== "dark") t = "dark"; // dark is the default look
    document.documentElement.setAttribute("data-theme", t);
    document.addEventListener("DOMContentLoaded", function () {
        var b = document.getElementById("themeToggle");
        if (!b) return;
        function sync() { b.setAttribute("aria-pressed", document.documentElement.getAttribute("data-theme") === "light"); }
        sync();
        b.addEventListener("click", function () {
            var root = document.documentElement;
            var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
            root.classList.add("theme-anim");
            root.setAttribute("data-theme", next);
            try { localStorage.setItem("soc-theme", next); } catch (e) { /* ignore */ }
            sync();
            window.dispatchEvent(new CustomEvent("soc-theme", { detail: next }));
            setTimeout(function () { root.classList.remove("theme-anim"); }, 450);
        });
    });
})();
