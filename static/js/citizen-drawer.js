/**
 * Mirpur Citizen Portal - Accessible Citizen Drawer Controller
 * Handles mobile sidebar toggle, backdrop click, Escape key, and focus return.
 */
document.addEventListener("DOMContentLoaded", function () {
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
