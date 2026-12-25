/**
 * Mirpur Citizen Portal - Accessible Citizen Drawer Controller
 * Handles mobile sidebar toggle, backdrop click, Escape key, and focus return.
 */
document.addEventListener("DOMContentLoaded", function () {
  // Graceful browser fallback when an authenticated citizen's avatar image is missing (HTTP 404)
  document.querySelectorAll("img[data-avatar-img]").forEach(function (imgEl) {
    const key = imgEl.getAttribute("data-avatar-img");
    const fallbackEl = document.querySelector('[data-avatar-fallback="' + key + '"]');
    if (!fallbackEl) return;

    function showFallback() {
      imgEl.hidden = true;
      fallbackEl.hidden = false;
    }

    imgEl.addEventListener("error", showFallback);
    if (imgEl.complete && imgEl.naturalWidth === 0 && imgEl.getAttribute("src")) {
      showFallback();
    }
  });

  const menuBtn = document.getElementById("citizenMenuBtn");
  const sidebar = document.getElementById("citizenSidebar");
  const backdrop = document.getElementById("citizenBackdrop");
  const closeBtn = document.getElementById("citizenSidebarClose");

  if (!menuBtn || !sidebar) return;

  function openDrawer() {
    sidebar.classList.add("active");
    if (backdrop) backdrop.classList.add("active");
    menuBtn.setAttribute("aria-expanded", "true");
    document.body.style.overflow = "hidden";

    // Set focus inside the drawer
    setTimeout(function () {
      if (closeBtn && typeof closeBtn.focus === "function") {
        closeBtn.focus();
      } else {
        const firstLink = sidebar.querySelector("a");
        if (firstLink && typeof firstLink.focus === "function") {
          firstLink.focus();
        }
      }
    }, 60);
  }

  function closeDrawer() {
    sidebar.classList.remove("active");
    if (backdrop) backdrop.classList.remove("active");
    menuBtn.setAttribute("aria-expanded", "false");
    document.body.style.overflow = "";

    // Return focus to menu button
    if (menuBtn && typeof menuBtn.focus === "function") {
      menuBtn.focus();
    }
  }

  menuBtn.addEventListener("click", function (e) {
    e.preventDefault();
    if (sidebar.classList.contains("active")) {
      closeDrawer();
    } else {
      openDrawer();
    }
  });

  if (closeBtn) {
    closeBtn.addEventListener("click", function (e) {
      e.preventDefault();
      closeDrawer();
    });
  }

  if (backdrop) {
    backdrop.addEventListener("click", function (e) {
      e.preventDefault();
      closeDrawer();
    });
  }

  // Keyboard accessibility: Escape to close drawer
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && sidebar.classList.contains("active")) {
      e.preventDefault();
      closeDrawer();
    }
  });
});
