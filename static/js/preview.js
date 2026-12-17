// Preview-only form handling.
// These forms are not connected to the backend yet, so submitting them must
// not save data or sign anyone in. Instead, show a short notice.
document.addEventListener("DOMContentLoaded", function () {
  var MESSAGE = "Preview only\u2014this feature is not connected yet.";

  document.querySelectorAll("form[data-preview-form]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      event.preventDefault();

      var notice = form.nextElementSibling;
      if (!notice || !notice.hasAttribute("data-preview-message")) {
        notice = document.createElement("div");
        notice.className = "note";
        notice.setAttribute("role", "status");
        notice.setAttribute("data-preview-message", "");
        notice.style.marginTop = "16px";
        notice.textContent = MESSAGE;
        form.insertAdjacentElement("afterend", notice);
      }
      notice.scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
  });
});
