// Owner guides: "Copy" buttons that copy the text of another element.
(function () {
    "use strict";

    document.querySelectorAll("[data-copy-from]").forEach(function (button) {
        var label = button.textContent.trim();
        button.addEventListener("click", function () {
            var source = document.getElementById(button.getAttribute("data-copy-from"));
            if (!source || !navigator.clipboard || !navigator.clipboard.writeText) {
                return;
            }
            navigator.clipboard.writeText(source.textContent).then(function () {
                button.textContent = "Copied";
                setTimeout(function () { button.textContent = label; }, 2000);
            }).catch(function () {});
        });
    });
}());
