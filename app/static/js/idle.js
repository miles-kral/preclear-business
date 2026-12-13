// Warns before PreClear signs someone out for inactivity, and offers to
// keep them signed in. The server enforces the limit either way; this only
// makes it visible. Typing, clicking or scrolling on the page counts as
// activity too, so someone writing a long note isn't cut off.
(function () {
    "use strict";

    var WARN_SECONDS = 120;
    var ACTIVITY_PING_SECONDS = 300;

    var warnTimer = null;
    var endTimer = null;
    var countdownTimer = null;
    var banner = null;
    var lastPing = Date.now();

    function clearTimers() {
        clearTimeout(warnTimer);
        clearTimeout(endTimer);
        clearInterval(countdownTimer);
    }

    function signedOut() {
        window.location.href = "/login";
    }

    function schedule(remaining) {
        clearTimers();
        if (remaining <= 0) {
            check();
            return;
        }
        warnTimer = setTimeout(check, Math.max(remaining - WARN_SECONDS, 0) * 1000);
        endTimer = setTimeout(check, (remaining + 2) * 1000);
    }

    function check() {
        fetch("/session/status", { credentials: "same-origin", headers: { "Accept": "application/json" } })
            .then(function (response) { return response.json(); })
            .then(function (status) {
                if (!status.signed_in) {
                    signedOut();
                } else if (status.remaining <= WARN_SECONDS) {
                    showWarning(status.remaining);
                    schedule(status.remaining);
                } else {
                    hideWarning();
                    schedule(status.remaining);
                }
            })
            .catch(function () { /* offline: try again on the next timer */ });
    }

    function keepAlive() {
        lastPing = Date.now();
        return fetch("/session/keepalive", { method: "POST", credentials: "same-origin" })
            .then(function (response) { return response.json(); })
            .then(function (result) {
                if (!result.signed_in) {
                    signedOut();
                    return;
                }
                hideWarning();
                check();
            })
            .catch(function () {});
    }

    function showWarning(remaining) {
        if (!banner) {
            banner = document.createElement("div");
            banner.className = "idle-warning";
            banner.setAttribute("role", "alertdialog");
            banner.setAttribute("aria-live", "assertive");
            banner.setAttribute("aria-labelledby", "idle-warning-text");

            var text = document.createElement("p");
            text.id = "idle-warning-text";
            banner.appendChild(text);

            var button = document.createElement("button");
            button.type = "button";
            button.className = "button button--primary";
            button.textContent = "Stay Signed In";
            button.addEventListener("click", keepAlive);
            banner.appendChild(button);

            document.body.appendChild(banner);
            button.focus();
        }
        var end = Date.now() + remaining * 1000;
        var update = function () {
            var seconds = Math.max(Math.round((end - Date.now()) / 1000), 0);
            var minutes = Math.floor(seconds / 60);
            var rest = seconds % 60;
            var when = minutes > 0 ? minutes + " min " + (rest < 10 ? "0" : "") + rest + " sec" : rest + " seconds";
            banner.querySelector("p").textContent =
                "For your security, you'll be signed out in " + when + " because there's been no activity.";
        };
        update();
        clearInterval(countdownTimer);
        countdownTimer = setInterval(update, 1000);
    }

    function hideWarning() {
        clearInterval(countdownTimer);
        if (banner) {
            banner.remove();
            banner = null;
        }
    }

    function onActivity() {
        if (banner) {
            return; // the warning needs a deliberate click
        }
        if (Date.now() - lastPing > ACTIVITY_PING_SECONDS * 1000) {
            keepAlive();
        }
    }

    ["keydown", "click", "scroll", "touchstart"].forEach(function (name) {
        window.addEventListener(name, onActivity, { passive: true });
    });

    check();
})();
