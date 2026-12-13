// Lesson library: draws the progress bar (inline styles are blocked by the
// site's security policy) and opens the lesson a link points to.
document.addEventListener("DOMContentLoaded", function () {

    document.querySelectorAll("[data-progress]").forEach(function (bar) {
        const value = Math.max(0, Math.min(100, Number(bar.dataset.progress) || 0));
        bar.style.width = value + "%";
    });

    function openTarget() {
        const id = decodeURIComponent(window.location.hash.slice(1));
        if (!id) {
            return;
        }
        const target = document.getElementById(id);
        if (target && target.tagName === "DETAILS") {
            target.open = true;
        }
    }

    openTarget();
    window.addEventListener("hashchange", openTarget);
});
