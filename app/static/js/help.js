// Help pages: opens the section a link points to (for example
// /help/clicked#opened-file from a result page).
document.addEventListener("DOMContentLoaded", function () {

    function openTarget() {
        const id = decodeURIComponent(window.location.hash.slice(1));
        if (!id) {
            return;
        }
        const target = document.getElementById(id);
        if (target && target.tagName === "DETAILS") {
            target.open = true;
            target.scrollIntoView({ block: "start" });
        }
    }

    openTarget();
    window.addEventListener("hashchange", openTarget);
});
