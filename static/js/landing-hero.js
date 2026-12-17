/**
 * Mirpur Citizen Portal - Premium Landing Screen Controller
 * Features:
 *  1. Animated Count-Up Numbers on Crystal Data Cards
 *  2. Continuously Moving Infinite Crystal Cards Carousel with Hover Pause & Touch Support
 *  3. Sticky Glass Navbar & Slide-In Drawer Navigation
 */

document.addEventListener("DOMContentLoaded", function () {
  // =========================================================================
  // 1. SLIDE-IN NAVIGATION DRAWER & STICKY NAVBAR
  // =========================================================================
  const menuBtn = document.getElementById("portalMenuBtn");
  const drawer = document.getElementById("portalDrawer");
  const backdrop = document.getElementById("portalDrawerBackdrop");
  const closeBtn = document.getElementById("portalDrawerClose");
  const navbar = document.getElementById("portalNavbar");

  function openDrawer() {
    if (drawer && backdrop) {
      drawer.classList.add("active");
      backdrop.classList.add("active");
      document.body.style.overflow = "hidden";
    }
  }

  function closeDrawer() {
    if (drawer && backdrop) {
      drawer.classList.remove("active");
      backdrop.classList.remove("active");
      document.body.style.overflow = "";
    }
  }

  if (menuBtn) menuBtn.addEventListener("click", openDrawer);
  if (closeBtn) closeBtn.addEventListener("click", closeDrawer);
  if (backdrop) backdrop.addEventListener("click", closeDrawer);

  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") closeDrawer();
  });

  // Sticky navbar scrolled state
  window.addEventListener("scroll", function () {
    if (!navbar) return;
    if (window.scrollY > 40) {
      navbar.classList.add("scrolled");
    } else {
      navbar.classList.remove("scrolled");
    }
  }, { passive: true });


  // =========================================================================
  // 2. CONTINUOUSLY MOVING INFINITE CRYSTAL CARDS SLIDER
  // =========================================================================
  const carouselContainer = document.getElementById("portalCarouselSection");
  const carouselViewport = document.getElementById("portalCarouselViewport");
  const carouselTrack = document.getElementById("portalCarouselTrack");
  const carouselPrevBtn = document.getElementById("portalCarouselPrev");
  const carouselNextBtn = document.getElementById("portalCarouselNext");
  const carouselDots = document.querySelectorAll(".portal-carousel-dot");

  if (carouselTrack && carouselViewport) {
    const originalSlides = Array.from(carouselTrack.children);
    const originalCount = originalSlides.length;

    // Clone slides once to create a seamless infinite loop (e.g. 5 + 5 = 10 slides)
    originalSlides.forEach(function (slide) {
      const clone = slide.cloneNode(true);
      clone.setAttribute("aria-hidden", "true");
      carouselTrack.appendChild(clone);
    });

    let currentOffset = 0;
    let isHoverPaused = false;
    let isFocusPaused = false;
    let isModalOpen = false;
    const speed = 0.85; // smooth gliding pixels per frame (~50px/sec)

    function shouldSliderPause() {
      return isHoverPaused || isFocusPaused || isModalOpen;
    }

    function getHalfWidth() {
      if (!originalSlides[0]) return 1;
      const firstSlide = originalSlides[0];
      const lastOriginal = originalSlides[originalCount - 1];
      const gap = 20;
      return (lastOriginal.offsetLeft + lastOriginal.offsetWidth + gap) - firstSlide.offsetLeft;
    }

    function getSingleSlideStep() {
      if (!originalSlides[0]) return 320;
      return originalSlides[0].offsetWidth + 20;
    }

    function updateActiveDot() {
      if (!carouselDots.length) return;
      const step = getSingleSlideStep();
      const halfWidth = getHalfWidth();
      let normalizedOffset = currentOffset % halfWidth;
      if (normalizedOffset < 0) normalizedOffset += halfWidth;
      const activeIndex = Math.floor(normalizedOffset / step) % originalCount;
      carouselDots.forEach(function (dot, idx) {
        const isActive = idx === activeIndex;
        dot.classList.toggle("active", isActive);
        dot.setAttribute("aria-selected", isActive ? "true" : "false");
      });
    }

    function tick() {
      if (!shouldSliderPause()) {
        currentOffset += speed;
        const halfWidth = getHalfWidth();
        if (currentOffset >= halfWidth) {
          currentOffset -= halfWidth;
        } else if (currentOffset < 0) {
          currentOffset += halfWidth;
        }
        carouselTrack.style.transform = `translate3d(-${currentOffset}px, 0, 0)`;
        updateActiveDot();
      }
      requestAnimationFrame(tick);
    }

    // Start continuous animation immediately
    requestAnimationFrame(tick);

    // Pause on hover so citizens can comfortably read and click cards
    if (carouselContainer) {
      carouselContainer.addEventListener("mouseenter", function () { isHoverPaused = true; });
      carouselContainer.addEventListener("mouseleave", function () { isHoverPaused = false; });
      carouselContainer.addEventListener("focusin", function () { isFocusPaused = true; });
      carouselContainer.addEventListener("focusout", function () { isFocusPaused = false; });
    }

    // Prev / Next glass arrow buttons smoothly advance / rewind by 1 card step
    if (carouselNextBtn) {
      carouselNextBtn.addEventListener("click", function (e) {
        e.preventDefault();
        const step = getSingleSlideStep();
        const halfWidth = getHalfWidth();
        currentOffset += step;
        if (currentOffset >= halfWidth) currentOffset -= halfWidth;
        carouselTrack.style.transform = `translate3d(-${currentOffset}px, 0, 0)`;
        updateActiveDot();
      });
    }

    if (carouselPrevBtn) {
      carouselPrevBtn.addEventListener("click", function (e) {
        e.preventDefault();
        const step = getSingleSlideStep();
        const halfWidth = getHalfWidth();
        currentOffset -= step;
        if (currentOffset < 0) currentOffset += halfWidth;
        carouselTrack.style.transform = `translate3d(-${currentOffset}px, 0, 0)`;
        updateActiveDot();
      });
    }

    // Dot navigation
    carouselDots.forEach(function (dot) {
      dot.addEventListener("click", function () {
        const targetIdx = parseInt(this.getAttribute("data-index"), 10);
        if (!isNaN(targetIdx)) {
          const step = getSingleSlideStep();
          currentOffset = targetIdx * step;
          carouselTrack.style.transform = `translate3d(-${currentOffset}px, 0, 0)`;
          updateActiveDot();
        }
      });
    });

    // Touch & Swipe navigation
    let touchStartX = 0;
    let touchOffsetStart = 0;

    carouselViewport.addEventListener("touchstart", function (e) {
      isHoverPaused = true;
      touchStartX = e.touches[0].clientX;
      touchOffsetStart = currentOffset;
    }, { passive: true });

    carouselViewport.addEventListener("touchmove", function (e) {
      const diff = touchStartX - e.touches[0].clientX;
      const halfWidth = getHalfWidth();
      let newOffset = touchOffsetStart + diff;
      while (newOffset < 0) newOffset += halfWidth;
      while (newOffset >= halfWidth) newOffset -= halfWidth;
      currentOffset = newOffset;
      carouselTrack.style.transform = `translate3d(-${currentOffset}px, 0, 0)`;
      updateActiveDot();
    }, { passive: true });

    carouselViewport.addEventListener("touchend", function () {
      isHoverPaused = false;
    }, { passive: true });

    // Expose pause state toggle for modals
    window._setSliderModalPause = function (state) {
      isModalOpen = !!state;
    };
  }

  // =========================================================================
  // 3. ACCESSIBLE HERO MODALS (HOW TO SUBMIT & HOW PORTAL WORKS)
  // =========================================================================
  let activeModal = null;
  let activeTriggerBtn = null;

  function getFocusableElements(container) {
    if (!container) return [];
    return Array.from(
      container.querySelectorAll(
        'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'
      )
    ).filter(function (el) {
      return el.offsetWidth > 0 || el.offsetHeight > 0 || el === document.activeElement;
    });
  }

  function openHeroModal(modalId, triggerBtn) {
    const modal = document.getElementById(modalId);
    if (!modal) return;

    if (activeModal && activeModal !== modal) {
      closeHeroModal(activeModal, false);
    }

    activeModal = modal;
    activeTriggerBtn = triggerBtn || null;

    if (typeof window._setSliderModalPause === "function") {
      window._setSliderModalPause(true);
    }

    modal.removeAttribute("hidden");
    // Trigger browser reflow so transition plays smoothly
    void modal.offsetWidth;
    modal.classList.add("active");
    document.body.style.overflow = "hidden";

    // Set focus to close button or first focusable element inside modal
    setTimeout(function () {
      const focusables = getFocusableElements(modal);
      const closeBtn = modal.querySelector("[data-modal-close]") || focusables[0];
      if (closeBtn && typeof closeBtn.focus === "function") {
        closeBtn.focus();
      }
    }, 60);
  }

  function closeHeroModal(modal, returnFocus) {
    const targetModal = modal || activeModal;
    if (!targetModal) return;

    targetModal.classList.remove("active");
    targetModal.setAttribute("hidden", "");
    document.body.style.overflow = "";

    if (typeof window._setSliderModalPause === "function") {
      window._setSliderModalPause(false);
    }

    if (returnFocus !== false && activeTriggerBtn && typeof activeTriggerBtn.focus === "function") {
      activeTriggerBtn.focus();
    }

    activeModal = null;
    activeTriggerBtn = null;
  }

  // Bind trigger buttons with data-modal-target attribute
  document.querySelectorAll("[data-modal-target]").forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      e.preventDefault();
      const targetId = this.getAttribute("data-modal-target");
      openHeroModal(targetId, this);
    });
  });

  // Bind close buttons inside modals
  document.querySelectorAll(".portal-modal-backdrop [data-modal-close]").forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      e.preventDefault();
      const parentModal = this.closest(".portal-modal-backdrop");
      closeHeroModal(parentModal, true);
    });
  });

  // Close on backdrop click (click outside modal card)
  document.querySelectorAll(".portal-modal-backdrop").forEach(function (modal) {
    modal.addEventListener("click", function (e) {
      if (e.target === modal) {
        closeHeroModal(modal, true);
      }
    });

    // Keyboard focus trap inside modal
    modal.addEventListener("keydown", function (e) {
      if (e.key === "Tab") {
        const focusables = getFocusableElements(modal);
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];

        if (e.shiftKey) {
          if (document.activeElement === first) {
            e.preventDefault();
            last.focus();
          }
        } else {
          if (document.activeElement === last) {
            e.preventDefault();
            first.focus();
          }
        }
      }
    });
  });

  // Close active modal on Escape key
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && activeModal) {
      e.stopPropagation();
      closeHeroModal(activeModal, true);
    }
  });
});
