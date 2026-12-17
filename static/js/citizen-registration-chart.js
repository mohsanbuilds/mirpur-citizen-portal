document.addEventListener("DOMContentLoaded", function () {
  const container = document.getElementById("registrationChartContainer");
  const canvasWrap = document.getElementById("registrationCanvasWrap");
  const canvas = document.getElementById("citizenRegistrationChart");
  const totalElement = document.getElementById("registeredCitizenTotal");
  const chartTitleElement = document.getElementById("registrationChartTitle");
  const periodSummaryElement = document.getElementById("registrationPeriodSummary");
  const loadingState = document.getElementById("registrationLoadingState");
  const emptyState = document.getElementById("registrationEmptyState");
  const emptyText = document.getElementById("registrationEmptyText");
  const errorState = document.getElementById("registrationErrorState");
  const errorText = document.getElementById("registrationErrorText");
  const retryBtn = document.getElementById("registrationRetryBtn");
  const viewMonthlyBtn = document.getElementById("registrationViewMonthly");
  const viewYearlyBtn = document.getElementById("registrationViewYearly");
  const yearSelect = document.getElementById("registrationYearSelect");
  const monthControl = document.getElementById("registrationMonthControl");
  const monthSelect = document.getElementById("registrationMonthSelect");
  const initialStatsElement = document.getElementById("registrationInitialStats");

  if (!container || !canvas || !totalElement || !initialStatsElement) return;

  const endpoint = container.dataset.endpoint;
  let initialStats;
  try {
    initialStats = JSON.parse(initialStatsElement.textContent);
  } catch (err) {
    console.error("Failed to parse initial registration statistics.", err);
    return;
  }

  let activeView = initialStats.view === "yearly" ? "yearly" : "monthly";
  let activeYear = Number(initialStats.year) || new Date().getFullYear();
  let activeMonth = Number(initialStats.month || initialStats.current_month) || (new Date().getMonth() + 1);
  let currentPayload = null;
  let chart = null;
  let latestRequestId = 0;
  let activeAbortController = null;

  function isValidPayload(payload) {
    if (!payload || typeof payload !== "object") return false;
    if (!Number.isInteger(payload.total) || payload.total < 0) return false;
    if (payload.view !== "monthly" && payload.view !== "yearly") return false;
    if (!Number.isInteger(payload.year)) return false;
    if (!Array.isArray(payload.labels) || !Array.isArray(payload.cumulative)) return false;
    if (payload.labels.length !== payload.cumulative.length) return false;
    return payload.cumulative.every(function (value, index, values) {
      return Number.isInteger(value) && value >= 0 && (index === 0 || value >= values[index - 1]);
    });
  }

  function syncControlsUI(payload) {
    const isMonthly = activeView === "monthly";
    if (viewMonthlyBtn && viewYearlyBtn) {
      viewMonthlyBtn.classList.toggle("is-active", isMonthly);
      viewMonthlyBtn.setAttribute("aria-pressed", isMonthly ? "true" : "false");
      viewYearlyBtn.classList.toggle("is-active", !isMonthly);
      viewYearlyBtn.setAttribute("aria-pressed", !isMonthly ? "true" : "false");
    }

    if (monthControl) {
      monthControl.hidden = !isMonthly;
    }

    if (yearSelect && payload && Array.isArray(payload.available_years) && payload.available_years.length > 0) {
      const existingValues = Array.from(yearSelect.options).map(function (opt) {
        return Number(opt.value);
      });
      const desiredYears = payload.available_years.slice();
      if (!desiredYears.includes(activeYear)) {
        desiredYears.push(activeYear);
        desiredYears.sort(function (a, b) { return b - a; });
      }
      if (JSON.stringify(existingValues) !== JSON.stringify(desiredYears)) {
        yearSelect.innerHTML = "";
        desiredYears.forEach(function (yr) {
          const opt = document.createElement("option");
          opt.value = String(yr);
          opt.textContent = String(yr);
          yearSelect.appendChild(opt);
        });
      }
      yearSelect.value = String(activeYear);
    }

    if (monthSelect) {
      monthSelect.value = String(activeMonth);
    }
  }

  function buildAreaGradient(ctx, chartArea) {
    if (!chartArea) {
      return "rgba(20, 112, 58, 0.10)";
    }
    const gradient = ctx.createLinearGradient(0, chartArea.top, 0, chartArea.bottom);
    gradient.addColorStop(0, "rgba(20, 112, 58, 0.16)");
    gradient.addColorStop(1, "rgba(20, 112, 58, 0.02)");
    return gradient;
  }

  function formatPeriodSummary(payload) {
    if (payload.is_future || payload.cumulative.length === 0) {
      return "No recorded data yet";
    }
    const opening = Number(payload.opening_total || 0).toLocaleString();
    const added = Number(payload.period_new || 0).toLocaleString();
    const closing = Number(payload.cumulative[payload.cumulative.length - 1] || 0).toLocaleString();
    return `Opening: ${opening} · New: +${added} · Period total: ${closing}`;
  }

  function applyPayload(payload) {
    currentPayload = payload;
    totalElement.textContent = Number(payload.total).toLocaleString();
    container.dataset.total = String(payload.total);

    if (chartTitleElement && payload.chart_title) {
      chartTitleElement.textContent = payload.chart_title;
    }
    if (periodSummaryElement) {
      periodSummaryElement.textContent = formatPeriodSummary(payload);
    }
    if (errorState) {
      errorState.hidden = true;
    }

    syncControlsUI(payload);

    const hasPlottablePoints = !payload.is_future && payload.cumulative.length > 0;
    if (!hasPlottablePoints) {
      if (canvasWrap) canvasWrap.hidden = true;
      if (emptyState) {
        emptyState.hidden = false;
        if (emptyText) {
          emptyText.textContent = payload.is_future
            ? `No recorded registration data yet for ${payload.period_label}. Future dates are not plotted.`
            : `No citizen registration records available for ${payload.period_label}.`;
        }
      }
      return;
    }

    if (canvasWrap) canvasWrap.hidden = false;

    const allZeroPeriod = Number(payload.opening_total || 0) === 0 && Number(payload.period_new || 0) === 0;
    if (emptyState) {
      emptyState.hidden = !allZeroPeriod;
      if (allZeroPeriod && emptyText) {
        emptyText.textContent = payload.total === 0
          ? "No citizen registrations yet. Registration growth will appear here as citizens create accounts."
          : `No citizen registrations had been recorded through ${payload.period_label}.`;
      }
    }

    const maxVal = Math.max(4, ...payload.cumulative);
    const pointRadiusValue = payload.cumulative.length === 1 ? 3.5 : 0;
    const maxXTicks = payload.view === "yearly" ? 12 : 10;

    canvas.setAttribute(
      "aria-label",
      `${payload.chart_title || "Cumulative citizen registrations"}. Period closing total: ${payload.cumulative[payload.cumulative.length - 1]}.`
    );

    if (chart) {
      chart.data.labels = payload.labels;
      chart.data.datasets[0].data = payload.cumulative;
      chart.data.datasets[0].pointRadius = pointRadiusValue;
      chart.options.scales.x.ticks.maxTicksLimit = maxXTicks;
      chart.options.scales.y.suggestedMax = maxVal;
      chart.update();
      return;
    }

    chart = new Chart(canvas.getContext("2d"), {
      type: "line",
      data: {
        labels: payload.labels,
        datasets: [{
          label: "Cumulative registered citizens",
          data: payload.cumulative,
          borderColor: "#14703A",
          backgroundColor: function (context) {
            return buildAreaGradient(context.chart.ctx, context.chart.chartArea);
          },
          borderWidth: 2.5,
          fill: "origin",
          tension: 0,
          stepped: false,
          pointRadius: pointRadiusValue,
          pointHoverRadius: 5,
          pointHitRadius: 14,
          pointBackgroundColor: "#14703A",
          pointHoverBackgroundColor: "#14703A",
          pointHoverBorderColor: "#FFFFFF",
          pointHoverBorderWidth: 2
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        events: ["mousemove", "mouseout", "click", "touchstart", "touchmove"],
        interaction: { intersect: false, mode: "index" },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: "rgba(11, 61, 31, 0.94)",
            titleColor: "#FFFFFF",
            bodyColor: "#E8F5EC",
            borderColor: "#1B8A48",
            borderWidth: 1,
            padding: 10,
            displayColors: false,
            callbacks: {
              title: function (items) {
                if (!items.length || !currentPayload) return "";
                const idx = items[0].dataIndex;
                if (Array.isArray(currentPayload.tooltip_titles) && currentPayload.tooltip_titles[idx]) {
                  return currentPayload.tooltip_titles[idx];
                }
                return items[0].label;
              },
              label: function (item) {
                const lines = [`Cumulative citizens: ${Number(item.raw).toLocaleString()}`];
                if (currentPayload && Array.isArray(currentPayload.new_counts)) {
                  const newInStep = currentPayload.new_counts[item.dataIndex];
                  if (Number.isInteger(newInStep)) {
                    const unit = currentPayload.view === "yearly" ? "New in month" : "New on day";
                    lines.push(`${unit}: +${newInStep.toLocaleString()}`);
                  }
                }
                return lines;
              }
            }
          }
        },
        scales: {
          x: {
            grid: {
              color: "rgba(15, 90, 44, 0.05)",
              drawTicks: false
            },
            border: { color: "#D5E6DA" },
            ticks: {
              color: "#334E3E",
              font: { size: 12, weight: "500" },
              autoSkip: true,
              maxTicksLimit: maxXTicks,
              maxRotation: 0
            }
          },
          y: {
            beginAtZero: true,
            suggestedMax: maxVal,
            grid: {
              color: "rgba(15, 90, 44, 0.08)"
            },
            border: { color: "#D5E6DA" },
            ticks: {
              precision: 0,
              color: "#334E3E",
              font: { size: 12, weight: "500" },
              callback: function (value) {
                return Number.isInteger(value) ? Number(value).toLocaleString() : null;
              }
            },
            title: {
              display: true,
              text: "Registered Citizens",
              color: "#52665A",
              font: { size: 12, weight: "600" }
            }
          }
        }
      }
    });
  }

  function buildEndpointUrl() {
    const params = new URLSearchParams();
    params.set("view", activeView);
    params.set("year", String(activeYear));
    if (activeView === "monthly") {
      params.set("month", String(activeMonth));
    }
    return `${endpoint}?${params.toString()}`;
  }

  async function fetchStatistics(options) {
    const silent = Boolean(options && options.silent);
    const requestId = ++latestRequestId;

    if (activeAbortController) {
      activeAbortController.abort();
    }
    activeAbortController = typeof AbortController !== "undefined" ? new AbortController() : null;

    if (!silent) {
      container.classList.add("is-loading");
      if (loadingState) loadingState.hidden = false;
      if (errorState) errorState.hidden = true;
    }

    try {
      const response = await fetch(buildEndpointUrl(), {
        headers: { Accept: "application/json" },
        cache: "no-store",
        credentials: "same-origin",
        signal: activeAbortController ? activeAbortController.signal : undefined
      });
      if (!response.ok) {
        throw new Error(`Statistics request failed with status ${response.status}`);
      }
      const payload = await response.json();
      if (requestId !== latestRequestId) return;
      if (!isValidPayload(payload)) {
        throw new Error("Invalid citizen registration statistics response.");
      }
      applyPayload(payload);
    } catch (error) {
      if (error && error.name === "AbortError") return;
      if (requestId !== latestRequestId) return;
      console.warn("Citizen registration statistics request failed.", error);
      if (!silent && errorState) {
        errorState.hidden = false;
        if (errorText) {
          errorText.textContent = "Unable to load statistics for the selected period. Please try again.";
        }
      }
    } finally {
      if (requestId === latestRequestId) {
        container.classList.remove("is-loading");
        if (loadingState) loadingState.hidden = true;
      }
    }
  }

  if (viewMonthlyBtn) {
    viewMonthlyBtn.addEventListener("click", function () {
      if (activeView === "monthly") return;
      activeView = "monthly";
      syncControlsUI(currentPayload);
      fetchStatistics({ silent: false });
    });
  }

  if (viewYearlyBtn) {
    viewYearlyBtn.addEventListener("click", function () {
      if (activeView === "yearly") return;
      activeView = "yearly";
      syncControlsUI(currentPayload);
      fetchStatistics({ silent: false });
    });
  }

  if (yearSelect) {
    yearSelect.addEventListener("change", function () {
      const parsedYear = Number(yearSelect.value);
      if (!Number.isInteger(parsedYear)) return;
      activeYear = parsedYear;
      fetchStatistics({ silent: false });
    });
  }

  if (monthSelect) {
    monthSelect.addEventListener("change", function () {
      const parsedMonth = Number(monthSelect.value);
      if (!Number.isInteger(parsedMonth) || parsedMonth < 1 || parsedMonth > 12) return;
      activeMonth = parsedMonth;
      fetchStatistics({ silent: false });
    });
  }

  if (retryBtn) {
    retryBtn.addEventListener("click", function () {
      fetchStatistics({ silent: false });
    });
  }

  if (isValidPayload(initialStats)) {
    applyPayload(initialStats);
  } else {
    syncControlsUI(null);
    fetchStatistics({ silent: false });
  }

  window.setInterval(function () {
    fetchStatistics({ silent: true });
  }, 60000);
});
