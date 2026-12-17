/**
 * Mirpur Citizen Portal - Universal CSRF & Session Synchronizer
 * 
 * Ensures:
 * 1. Form CSRF tokens stay synchronized with the active session cookie (preventing 403 on multi-tab or back navigation).
 * 2. Same-origin fetch/AJAX requests automatically attach X-CSRFToken and same-origin credentials.
 * 3. Page restorations from bfcache (browser back button) refresh security tokens.
 * 4. Stale forms detect account switches made in other browser tabs.
 */
(function() {
  "use strict";

  function getCookie(name) {
    if (!document.cookie || document.cookie === "") return null;
    var cookies = document.cookie.split(";");
    for (var i = 0; i < cookies.length; i++) {
      var cookie = cookies[i].trim();
      if (cookie.substring(0, name.length + 1) === (name + "=")) {
        return decodeURIComponent(cookie.substring(name.length + 1));
      }
    }
    return null;
  }

  function syncFormCsrfTokens() {
    var csrf = getCookie("csrftoken");
    if (!csrf) return;

    var inputs = document.querySelectorAll('input[name="csrfmiddlewaretoken"]');
    for (var i = 0; i < inputs.length; i++) {
      inputs[i].value = csrf;
    }
  }

  // Synchronize immediately on DOM ready
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", syncFormCsrfTokens);
  } else {
    syncFormCsrfTokens();
  }

  // Synchronize on browser bfcache restoration (back/forward navigation)
  window.addEventListener("pageshow", function(event) {
    syncFormCsrfTokens();
  });

  // Synchronize right before any form is submitted
  document.addEventListener("submit", function(event) {
    var form = event.target;
    if (!form || !form.elements) return;

    var csrf = getCookie("csrftoken");
    if (!csrf) return;

    var tokenInput = form.elements["csrfmiddlewaretoken"];
    if (tokenInput) {
      tokenInput.value = csrf;
    }
  }, true);

  // Auto-attach X-CSRFToken to same-origin fetch calls
  if (typeof window.fetch === "function") {
    var originalFetch = window.fetch;
    window.fetch = function(input, init) {
      init = init || {};
      var method = (init.method || "GET").toUpperCase();
      if (["POST", "PUT", "PATCH", "DELETE"].indexOf(method) !== -1) {
        var csrf = getCookie("csrftoken");
        if (csrf) {
          init.headers = init.headers || {};
          if (typeof Headers !== "undefined" && init.headers instanceof Headers) {
            if (!init.headers.has("X-CSRFToken")) {
              init.headers.set("X-CSRFToken", csrf);
            }
          } else if (Array.isArray(init.headers)) {
            var hasHeader = false;
            for (var i = 0; i < init.headers.length; i++) {
              if (init.headers[i][0].toLowerCase() === "x-csrftoken") {
                hasHeader = true;
                break;
              }
            }
            if (!hasHeader) init.headers.push(["X-CSRFToken", csrf]);
          } else {
            if (!init.headers["X-CSRFToken"] && !init.headers["x-csrftoken"]) {
              init.headers["X-CSRFToken"] = csrf;
            }
          }
        }
        if (!init.credentials) {
          init.credentials = "same-origin";
        }
      }
      return originalFetch.call(this, input, init);
    };
  }

  // Cross-tab account switch notification banner
  if (typeof BroadcastChannel !== "undefined") {
    try {
      var authChannel = new BroadcastChannel("mirpur_auth_sync");
      authChannel.onmessage = function(e) {
        if (e.data && e.data.event === "AUTH_CHANGED") {
          displayAccountMismatchNotice(e.data.role);
        }
      };
    } catch (err) {}
  }

  function displayAccountMismatchNotice(newRole) {
    if (document.getElementById("authMismatchBanner")) return;
    var banner = document.createElement("div");
    banner.id = "authMismatchBanner";
    banner.style.cssText = "position:fixed;top:0;left:0;right:0;background:#FEF3C7;color:#92400E;padding:12px 18px;text-align:center;font-size:13.5px;font-weight:600;z-index:99999;box-shadow:0 4px 12px rgba(0,0,0,0.15);border-bottom:2px solid #F59E0B;";
    banner.innerHTML = "Notice: An account change occurred in another browser tab. To ensure your submissions are saved correctly, please <a href='javascript:location.reload()' style='color:#B45309;text-decoration:underline;margin-left:6px;font-weight:700;'>reload this page</a>.";
    document.body.prepend(banner);
  }
})();
