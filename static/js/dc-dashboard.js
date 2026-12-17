document.addEventListener("DOMContentLoaded", function () {
  const container = document.getElementById("dcComplaintOverview");
  const canvas = document.getElementById("dcComplaintChart");
  const payloadElement = document.getElementById("dcComplaintStatistics");
  if (!container || !canvas || !payloadElement) return;

  const endpoint = container.dataset.endpoint;
  const emptyNote = document.getElementById("dcComplaintEmptyNote");
  let chart = null;
  let refreshing = false;
  let currentCategories = [];

  const CATEGORY_COLORS = {
    unassigned: "#22A055",
    pending_action: "#157A3C",
    in_progress: "#0F5A2C",
    officially_resolved: "#0B3D1F",
    returned: "#B45309",
    rejected: "#64748B",
    other: "#475569"
  };

  const MOBILE_LABEL_SPLITS = {
    "Pending Action": ["Pending", "Action"],
    "In Progress": ["In", "Progress"],
    "Officially Resolved": ["Officially", "Resolved"],
    "Returned for Action": ["Returned", "for Action"]
  };

  const barTopCountLabelsPlugin = {
    id: "barTopCountLabels",
    afterDatasetsDraw: function (chartInstance) {
      const ctx = chartInstance.ctx;
      const meta = chartInstance.getDatasetMeta(0);
      const dataset = chartInstance.data.datasets[0];
      if (!meta || !dataset || !Array.isArray(meta.data)) return;

      ctx.save();
      ctx.font = "700 13px system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "bottom";

      meta.data.forEach(function (barElement, index) {
        const rawValue = Number.isInteger(dataset.data[index]) ? dataset.data[index] : 0;
        const labelText = rawValue.toLocaleString();
        const yPos = Math.min(barElement.y, barElement.base) - 6;
        ctx.fillStyle = rawValue === 0 ? "#476253" : "#0B3D1F";
        ctx.fillText(labelText, barElement.x, yPos);
      });

      ctx.restore();
    }
  };

  function isValidPayload(payload) {
    if (!payload) return false;
    const requiredKeys = [
      "total",
      "unassigned",
      "pending_action",
      "in_progress",
      "officially_resolved"
    ];
    const hasInts = requiredKeys.every(function (key) {
      return Number.isInteger(payload[key]) && payload[key] >= 0;
    });
    if (!hasInts || !Array.isArray(payload.chart_categories) || payload.chart_categories.length < 4) {
      return false;
    }
    let categorySum = 0;
    for (let i = 0; i < payload.chart_categories.length; i += 1) {
      const item = payload.chart_categories[i];
      if (!item || typeof item.label !== "string" || !Number.isInteger(item.count) || item.count < 0) {
        return false;
      }
      categorySum += item.count;
    }
    return categorySum === payload.total;
  }

  function isCompactContainer() {
    const width = container.getBoundingClientRect().width || window.innerWidth;
    return width <= 560;
  }

  function formatAxisLabels(categories) {
    const compact = isCompactContainer();
    return categories.map(function (cat) {
      if (compact && MOBILE_LABEL_SPLITS[cat.label]) {
        return MOBILE_LABEL_SPLITS[cat.label];
      }
      return cat.label;
    });
  }

  function getResponsiveXFontSize() {
    return isCompactContainer() ? 11.5 : 13;
  }

  function syncResponsiveLayout() {
    if (!chart || !currentCategories.length) return;
    const compact = isCompactContainer();
    chart.data.labels = formatAxisLabels(currentCategories);
    chart.options.scales.x.ticks.font.size = getResponsiveXFontSize();
    chart.options.scales.y.title.font.size = compact ? 11.5 : 12.5;
    chart.update("none");
  }

  function render(payload) {
    currentCategories = payload.chart_categories;

    if (emptyNote) {
      emptyNote.hidden = payload.total > 0;
    }

    const compact = isCompactContainer();
    const labels = formatAxisLabels(currentCategories);
    const values = currentCategories.map(function (cat) {
      return cat.count;
    });
    const colors = currentCategories.map(function (cat) {
      return CATEGORY_COLORS[cat.key] || "#157A3C";
    });
    const maxDataVal = Math.max(0, ...values);
    const maxAxisValue = Math.max(4, maxDataVal);
    const stepSize = maxAxisValue <= 10 ? 1 : undefined;

    if (chart) {
      chart.data.labels = labels;
      chart.data.datasets[0].data = values;
      chart.data.datasets[0].backgroundColor = colors;
      chart.options.scales.y.suggestedMax = maxAxisValue;
      chart.options.scales.y.ticks.stepSize = stepSize;
      chart.options.scales.x.ticks.font.size = getResponsiveXFontSize();
      chart.options.scales.y.title.font.size = compact ? 11.5 : 12.5;
      chart.update();
      return;
    }

    chart = new Chart(canvas.getContext("2d"), {
      type: "bar",
      data: {
        labels: labels,
        datasets: [{
          label: "Complaints",
          data: values,
          backgroundColor: colors,
          borderRadius: {
            topLeft: 6,
            topRight: 6,
            bottomLeft: 0,
            bottomRight: 0
          },
          borderSkipped: "bottom",
          maxBarThickness: 56
        }]
      },
      plugins: [barTopCountLabelsPlugin],
      options: {
        indexAxis: "x",
        responsive: true,
        maintainAspectRatio: false,
        layout: {
          padding: {
            left: 10,
            right: 12,
            top: 28,
            bottom: 6
          }
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              title: function (items) {
                if (!items.length) return "";
                const cat = currentCategories[items[0].dataIndex];
                return cat ? cat.label : "";
              },
              label: function (item) {
                const count = Number(item.raw);
                const noun = count === 1 ? "complaint" : "complaints";
                return " " + count.toLocaleString() + " " + noun;
              }
            }
          }
        },
        scales: {
          x: {
            grid: { display: false },
            ticks: {
              autoSkip: false,
              maxRotation: 0,
              minRotation: 0,
              padding: 8,
              color: "#0B3D1F",
              font: { size: getResponsiveXFontSize(), weight: "600" }
            },
            title: {
              display: true,
              text: "Complaint Workflow Categories",
              color: "#52665A",
              font: { size: 12, weight: "600" },
              padding: { top: 6 }
            }
          },
          y: {
            beginAtZero: true,
            min: 0,
            suggestedMax: maxAxisValue,
            grid: {
              color: "rgba(15, 90, 44, 0.08)"
            },
            ticks: {
              precision: 0,
              stepSize: stepSize,
              color: "#334E3E",
              font: { size: 12, weight: "600" },
              callback: function (value) {
                return Number.isInteger(value) ? Number(value).toLocaleString() : null;
              }
            },
            title: {
              display: true,
              text: "Number of Complaints",
              color: "#52665A",
              font: { size: compact ? 11.5 : 12.5, weight: "600" },
              padding: { bottom: 6 }
            }
          }
        }
      }
    });
  }

  if (typeof ResizeObserver !== "undefined") {
    const observer = new ResizeObserver(function () {
      syncResponsiveLayout();
    });
    observer.observe(container);
  } else {
    window.addEventListener("resize", syncResponsiveLayout);
  }

  const initialPayload = JSON.parse(payloadElement.textContent);
  if (isValidPayload(initialPayload)) {
    render(initialPayload);
  } else {
    console.error("Invalid initial DC complaint statistics.");
  }

  async function refreshStatistics() {
    if (refreshing) return;
    refreshing = true;
    try {
      const response = await fetch(endpoint, {
        headers: { Accept: "application/json" },
        cache: "no-store",
        credentials: "same-origin"
      });
      if (!response.ok) throw new Error("Statistics request failed: " + response.status);
      const payload = await response.json();
      if (!isValidPayload(payload)) throw new Error("Invalid DC complaint statistics response.");
      render(payload);
    } catch (error) {
      console.warn("DC complaint statistics refresh failed; retaining the last valid data.", error);
    } finally {
      refreshing = false;
    }
  }

  window.setInterval(refreshStatistics, 60000);
});
