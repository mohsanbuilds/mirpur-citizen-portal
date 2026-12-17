/**
 * AC - Tehsil Dependent Dropdown Controller
 * Mirpur Citizen Services Portal
 *
 * Enforces the user-approved administrative hierarchy:
 *   - AC Mirpur    -> Tehsil Mirpur, Tehsil Khari
 *   - AC Dadyal    -> Tehsil Dadyal
 *   - AC Islamgarh -> Tehsil Islamgarh, Tehsil Chakswari
 */

(function (window, document) {
  "use strict";

  window.MirpurAdminHierarchy = window.MirpurAdminHierarchy || {
    data: null,
    fetchPromise: null,

    /**
     * Retrieve administrative hierarchy from embedded DOM JSON or API.
     * Returns a Promise resolving to the list of AC objects with nested tehsils.
     */
    getHierarchy: function () {
      if (this.data) {
        return Promise.resolve(this.data);
      }

      // Check embedded <script id="hierarchyData" type="application/json">
      const embedded = document.getElementById("hierarchyData");
      if (embedded && embedded.textContent) {
        try {
          const parsed = JSON.parse(embedded.textContent);
          if (Array.isArray(parsed) && parsed.length > 0) {
            this.data = parsed;
            return Promise.resolve(this.data);
          }
        } catch (e) {
          console.warn("Could not parse embedded hierarchy JSON:", e);
        }
      }

      // Fetch from official API
      if (!this.fetchPromise) {
        this.fetchPromise = fetch("/api/administrative-hierarchy/", {
          headers: { "X-Requested-With": "XMLHttpRequest" }
        })
          .then(function (response) {
            if (!response.ok) {
              throw new Error("HTTP error " + response.status);
            }
            return response.json();
          })
          .then(function (result) {
            const list = result.acs || result;
            window.MirpurAdminHierarchy.data = list;
            return list;
          })
          .catch(function (err) {
            window.MirpurAdminHierarchy.fetchPromise = null; // allow retry
            throw err;
          });
      }

      return this.fetchPromise;
    },

    /**
     * Attach dependent behavior between an AC select and a Tehsil select.
     *
     * @param {HTMLElement|string} acInput - The AC select element or selector
     * @param {HTMLElement|string} tehsilInput - The Tehsil select element or selector
     * @param {Object} options - Configuration overrides
     */
    initPair: function (acInput, tehsilInput, options) {
      const acEl = typeof acInput === "string" ? document.querySelector(acInput) : acInput;
      const tehsilEl = typeof tehsilInput === "string" ? document.querySelector(tehsilInput) : tehsilInput;

      if (!acEl || !tehsilEl) return;

      const opts = Object.assign(
        {
          placeholderText: "Select Tehsil",
          emptyNoticeText: "No active Tehsils available for this AC",
          loadingText: "Loading Tehsils...",
          errorText: "Failed to load Tehsils. Please retry.",
          emptyNoticeEl: null,
          initialTehsilId: tehsilEl.getAttribute("data-initial") || tehsilEl.value || ""
        },
        options || {}
      );

      let requestId = 0;

      function renderOptions(acId, targetTehsilId) {
        const thisReq = ++requestId;

        // If no AC selected, show "Select Tehsil" placeholder
        if (!acId) {
          tehsilEl.innerHTML = "";
          const placeholder = document.createElement("option");
          placeholder.value = "";
          placeholder.textContent = opts.placeholderText;
          tehsilEl.appendChild(placeholder);
          tehsilEl.value = "";
          if (opts.emptyNoticeEl) opts.emptyNoticeEl.style.display = "none";
          return;
        }

        // Show loading state if data not yet cached
        if (!window.MirpurAdminHierarchy.data) {
          tehsilEl.innerHTML = "";
          const loadingOpt = document.createElement("option");
          loadingOpt.value = "";
          loadingOpt.disabled = true;
          loadingOpt.textContent = opts.loadingText;
          tehsilEl.appendChild(loadingOpt);
        }

        window.MirpurAdminHierarchy.getHierarchy()
          .then(function (hierarchy) {
            if (thisReq !== requestId) {
              // Obsolete response due to rapid switching
              return;
            }

            // Find matching AC by ID or name
            const acObj = hierarchy.find(function (item) {
              return (
                String(item.id) === String(acId) ||
                String(item.name).trim().toLowerCase() === String(acId).trim().toLowerCase()
              );
            });

            const tehsils = acObj && Array.isArray(acObj.tehsils) ? acObj.tehsils : [];

            tehsilEl.innerHTML = "";
            const placeholder = document.createElement("option");
            placeholder.value = "";
            placeholder.textContent = opts.placeholderText;
            tehsilEl.appendChild(placeholder);

            if (tehsils.length === 0) {
              const emptyOpt = document.createElement("option");
              emptyOpt.value = "";
              emptyOpt.disabled = true;
              emptyOpt.textContent = opts.emptyNoticeText;
              tehsilEl.appendChild(emptyOpt);
              if (opts.emptyNoticeEl) opts.emptyNoticeEl.style.display = "block";
              tehsilEl.value = "";
              return;
            }

            if (opts.emptyNoticeEl) opts.emptyNoticeEl.style.display = "none";

            let matched = false;
            tehsils.forEach(function (t) {
              const opt = document.createElement("option");
              opt.value = t.id;
              opt.textContent = t.name;

              // Check if matches target Tehsil (by ID or name)
              if (
                targetTehsilId &&
                (String(t.id) === String(targetTehsilId) ||
                  String(t.name).trim().toLowerCase() === String(targetTehsilId).trim().toLowerCase())
              ) {
                opt.selected = true;
                matched = true;
              }
              tehsilEl.appendChild(opt);
            });

            // If previously selected tehsil does not belong to new AC, clear selection
            if (!matched) {
              tehsilEl.value = "";
            }
          })
          .catch(function (err) {
            if (thisReq !== requestId) return;
            console.error("Error populating dependent tehsils:", err);
            tehsilEl.innerHTML = "";
            const errOpt = document.createElement("option");
            errOpt.value = "";
            errOpt.disabled = true;
            errOpt.textContent = opts.errorText;
            tehsilEl.appendChild(errOpt);
          });
      }

      // Initial populate on page load
      const initialAc = acEl.value;
      const initialTehsil = opts.initialTehsilId || tehsilEl.value;
      renderOptions(initialAc, initialTehsil);

      // On AC change: always clear the selected Tehsil before populating options for the new AC
      acEl.addEventListener("change", function () {
        const newAc = acEl.value;
        tehsilEl.value = "";
        tehsilEl.selectedIndex = 0;
        renderOptions(newAc, "");
      });
    }
  };

  // Auto-bind standard portal forms when DOM is ready
  document.addEventListener("DOMContentLoaded", function () {
    // 1. Citizen Complaint Submission form
    const citAc = document.getElementById("id_ac");
    const citTehsil = document.getElementById("id_tehsil");
    if (citAc && citTehsil) {
      window.MirpurAdminHierarchy.initPair(citAc, citTehsil, {
        placeholderText: "Select Tehsil",
        emptyNoticeEl: document.getElementById("tehsilEmptyNotice")
      });
    }

    // 2. DC Dashboard Route Modal
    const routeAc = document.getElementById("routeAc");
    const routeTehsil = document.getElementById("routeTehsil");
    if (routeAc && routeTehsil) {
      window.MirpurAdminHierarchy.initPair(routeAc, routeTehsil, {
        placeholderText: "Select Tehsil"
      });
    }

    // 3. DC Dashboard Filter Bar
    const filterAc = document.getElementById("filterAc");
    const filterTehsil = document.getElementById("filterTehsil");
    if (filterAc && filterTehsil) {
      window.MirpurAdminHierarchy.initPair(filterAc, filterTehsil, {
        placeholderText: "All Tehsils"
      });
    }

    // 4. Officer Creation (Super Admin / Staff)
    const officerAc = document.getElementById("id_ac_jurisdiction") || document.querySelector("select[name='ac_jurisdiction']");
    const officerTehsil = document.getElementById("id_tehsil_jurisdiction") || document.querySelector("select[name='tehsil_jurisdiction']");
    if (officerAc && officerTehsil) {
      window.MirpurAdminHierarchy.initPair(officerAc, officerTehsil, {
        placeholderText: "Select Tehsil"
      });
    }
  });
})(window, document);
