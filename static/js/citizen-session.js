/**
 * Mirpur Citizen Portal - Automatic Session Lifecycle Controller
 * 
 * Enforces configurable citizen session policies:
 * - 30 minutes inactivity timeout.
 * - Warning dialog at 28 minutes (2 minutes remaining).
 * - "Stay signed in" (throttled CSRF-protected POST to /api/session-refresh/).
 * - "Log out" (POST to /logout/).
 * - Polling does NOT keep an unattended session alive (/api/session-status/ is read-only).
 * - Cross-tab synchronization via BroadcastChannel & localStorage events.
 * - Sleep/resume validation on visibilitychange & pageshow.
 * - Never stores passwords or complaint contents in localStorage.
 */
(function () {
  "use strict";

  // Configuration (in seconds)
  var INACTIVITY_TIMEOUT = 1800; // 30 mins
  var WARNING_BEFORE = 120;      // 2 mins warning threshold
  var POLL_INTERVAL = 60;        // Polling sync check every 60s
  var INTERACTION_THROTTLE = 60; // Throttle form typing refresh to at most once per 60s

  var remainingSeconds = INACTIVITY_TIMEOUT;
  var timerInterval = null;
  var lastUserInteractionTime = 0;
  var broadcastChannel = null;

  var modal = null;
  var staySignedInBtn = null;
  var logoutBtn = null;

  function getCsrfToken() {
    var metaToken = document.querySelector('input[name="csrfmiddlewaretoken"]');
    if (metaToken && metaToken.value) {
      return metaToken.value;
    }
    // Read from cookie
    var cookies = document.cookie ? document.cookie.split("; ") : [];
    for (var i = 0; i < cookies.length; i++) {
      var parts = cookies[i].split("=");
      if (parts[0] === "csrftoken") {
        return decodeURIComponent(parts[1]);
      }
    }
    return "";
  }

  function initElements() {
    modal = document.getElementById("sessionWarningModal");
    staySignedInBtn = document.getElementById("btnStaySignedIn");
    logoutBtn = document.getElementById("btnLogoutSession");

    if (staySignedInBtn) {
      staySignedInBtn.addEventListener("click", function () {
        refreshSession(true);
      });
    }

    if (logoutBtn) {
      logoutBtn.addEventListener("click", function () {
        performLogout();
      });
    }
  }

  function showWarningModal() {
    if (modal) {
      modal.style.display = "flex";
      modal.setAttribute("aria-hidden", "false");
      if (staySignedInBtn) {
        staySignedInBtn.focus();
      }
    }
  }

  function hideWarningModal() {
    if (modal) {
      modal.style.display = "none";
      modal.setAttribute("aria-hidden", "true");
    }
  }

  function performLogout() {
    notifyOtherTabs("LOGOUT");
    // Submit POST logout form
    var form = document.createElement("form");
    form.method = "POST";
    form.action = "/logout/";
    var csrfInput = document.createElement("input");
    csrfInput.type = "hidden";
    csrfInput.name = "csrfmiddlewaretoken";
    csrfInput.value = getCsrfToken();
    form.appendChild(csrfInput);
    document.body.appendChild(form);
    form.submit();
  }

  function redirectToLoginExpired() {
    notifyOtherTabs("EXPIRED");
    window.location.href = "/login/?error=expired&next=" + encodeURIComponent(window.location.pathname + window.location.search);
  }

  /**
   * Safe server-side status check that DOES NOT update last_activity.
   */
  function checkSessionStatus(onComplete) {
    var xhr = new XMLHttpRequest();
    xhr.open("GET", "/api/session-status/", true);
    xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest");
    xhr.onload = function () {
      if (xhr.status === 200) {
        try {
          var data = JSON.parse(xhr.responseText);
          if (data.authenticated && data.is_citizen !== false) {
            remainingSeconds = data.remaining_seconds;
            if (data.warning) {
              showWarningModal();
            } else {
              hideWarningModal();
            }
          } else if (data.switched_role || (data.authenticated && data.is_citizen === false)) {
            // An officer account is active in another tab of this browser.
            // Do NOT force logout or redirect; hide citizen timer and notify user.
            if (timerInterval) clearInterval(timerInterval);
            hideWarningModal();
          } else if (data.expired) {
            redirectToLoginExpired();
          }
        } catch (e) {}
      } else if (xhr.status === 401) {
        redirectToLoginExpired();
      }
      if (typeof onComplete === "function") {
        onComplete();
      }
    };
    xhr.onerror = function () {
      if (typeof onComplete === "function") {
        onComplete();
      }
    };
    xhr.send();
  }

  /**
   * Explicit CSRF-protected POST request to refresh activity.
   * Never revives an expired session (server will reject with 401).
   */
  function refreshSession(isManual) {
    var xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/session-refresh/", true);
    xhr.setRequestHeader("Content-Type", "application/x-www-form-urlencoded");
    xhr.setRequestHeader("X-CSRFToken", getCsrfToken());
    xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest");

    xhr.onload = function () {
      if (xhr.status === 200) {
        try {
          var data = JSON.parse(xhr.responseText);
          if (data.success) {
            remainingSeconds = data.remaining_seconds || INACTIVITY_TIMEOUT;
            hideWarningModal();
            notifyOtherTabs("REFRESH");
          } else if (data.switched_role) {
            // Officer session active in another tab
            if (timerInterval) clearInterval(timerInterval);
            hideWarningModal();
          }
        } catch (e) {}
      } else if (xhr.status === 401) {
        // Only trigger expiry redirect if this was a manual request or status confirms unauthenticated
        if (isManual) {
          redirectToLoginExpired();
        } else {
          checkSessionStatus();
        }
      }
    };
    xhr.onerror = function () {
      if (isManual) {
        checkSessionStatus();
      }
    };
    xhr.send("csrfmiddlewaretoken=" + encodeURIComponent(getCsrfToken()));
  }

  /**
   * Listen to user interactions (typing, editing) and refresh activity with throttling.
   */
  function handleUserInteraction() {
    var now = Math.floor(Date.now() / 1000);
    if (now - lastUserInteractionTime >= INTERACTION_THROTTLE) {
      lastUserInteractionTime = now;
      refreshSession(false);
    }
  }

  function setupInteractionListeners() {
    var events = ["input", "change", "keydown"];
    events.forEach(function (evt) {
      document.addEventListener(evt, function (e) {
        // Check if interacting inside an input, textarea, or select
        var tag = e.target && e.target.tagName ? e.target.tagName.toLowerCase() : "";
        if (tag === "input" || tag === "textarea" || tag === "select") {
          handleUserInteraction();
        }
      }, { passive: true });
    });
  }

  /**
   * Cross-tab synchronization via BroadcastChannel & localStorage
   */
  function setupCrossTabSync() {
    if (typeof BroadcastChannel !== "undefined") {
      try {
        broadcastChannel = new BroadcastChannel("mirpur_citizen_session");
        broadcastChannel.onmessage = function (event) {
          handleSyncMessage(event.data);
        };
      } catch (e) {}
    }

    // Fallback to storage event
    window.addEventListener("storage", function (e) {
      if (e.key === "mirpur_session_sync" && e.newValue) {
        try {
          var data = JSON.parse(e.newValue);
          handleSyncMessage(data);
        } catch (err) {}
      }
    });
  }

  function notifyOtherTabs(action) {
    var payload = { action: action, timestamp: Date.now() };
    if (broadcastChannel) {
      try {
        broadcastChannel.postMessage(payload);
      } catch (e) {}
    }
    try {
      localStorage.setItem("mirpur_session_sync", JSON.stringify(payload));
    } catch (e) {}
  }

  function handleSyncMessage(data) {
    if (!data || !data.action) return;

    if (data.action === "REFRESH") {
      remainingSeconds = INACTIVITY_TIMEOUT;
      hideWarningModal();
    } else if (data.action === "LOGOUT" || data.action === "EXPIRED") {
      window.location.href = "/login/?error=expired";
    }
  }

  /**
   * Resume after sleep / tab switch detection.
   */
  function setupSleepResumeDetection() {
    document.addEventListener("visibilitychange", function () {
      if (document.visibilityState === "visible") {
        // Tab became active again after being hidden/backgrounded
        checkSessionStatus();
      }
    });

    window.addEventListener("pageshow", function (event) {
      // If page was restored from bfcache or resumed
      checkSessionStatus();
    });
  }

  function startCountdownTimer() {
    if (timerInterval) {
      clearInterval(timerInterval);
    }

    var pollCounter = 0;

    timerInterval = setInterval(function () {
      remainingSeconds--;
      pollCounter++;

      // When warning threshold is reached (e.g. <= 120 seconds)
      if (remainingSeconds <= WARNING_BEFORE && remainingSeconds > 0) {
        showWarningModal();
      }

      // Expired locally
      if (remainingSeconds <= 0) {
        clearInterval(timerInterval);
        redirectToLoginExpired();
        return;
      }

      // Every 60s, poll server to sync remaining time without extending inactivity
      if (pollCounter >= POLL_INTERVAL) {
        pollCounter = 0;
        checkSessionStatus();
      }
    }, 1000);
  }

  // Initialize on DOM load
  document.addEventListener("DOMContentLoaded", function () {
    initElements();
    setupInteractionListeners();
    setupCrossTabSync();
    setupSleepResumeDetection();

    // Initial server-side status check to synchronize accurate remaining time
    checkSessionStatus(function () {
      startCountdownTimer();
    });
  });
})();
