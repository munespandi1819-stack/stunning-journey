/* Chart.js rendering helpers for QSRC.
 * Exposed under the global ``QSRCCharts`` namespace. Each function is defensive
 * about a missing canvas so pages can call them unconditionally. */
(function () {
  "use strict";

  // Shared palette aligned with the CSS risk badges.
  var RISK_COLORS = {
    Low: "#1a9850",
    Medium: "#f9a825",
    High: "#e53935",
    Critical: "#6a1b9a"
  };

  var BASE_FONT_COLOR = "#8b97b8";

  // Apply dark-theme defaults once.
  if (window.Chart) {
    window.Chart.defaults.color = BASE_FONT_COLOR;
    window.Chart.defaults.borderColor = "rgba(255,255,255,0.06)";
  }

  /** Doughnut chart of Low/Medium/High/Critical counts. */
  function renderRiskChart(canvasId, riskCounts) {
    var canvas = document.getElementById(canvasId);
    if (!canvas || !window.Chart) return;
    var labels = ["Low", "Medium", "High", "Critical"];
    var data = labels.map(function (l) { return riskCounts[l] || 0; });
    return new window.Chart(canvas, {
      type: "doughnut",
      data: {
        labels: labels,
        datasets: [{
          data: data,
          backgroundColor: labels.map(function (l) { return RISK_COLORS[l]; }),
          borderColor: "#131a2e",
          borderWidth: 2
        }]
      },
      options: {
        responsive: true,
        plugins: { legend: { position: "bottom" } },
        cutout: "62%"
      }
    });
  }

  /** Bar chart comparing quantum-ready vs quantum-vulnerable counts. */
  function renderQuantumChart(canvasId, ready, vulnerable) {
    var canvas = document.getElementById(canvasId);
    if (!canvas || !window.Chart) return;
    return new window.Chart(canvas, {
      type: "bar",
      data: {
        labels: ["Quantum Ready", "Quantum Vulnerable"],
        datasets: [{
          label: "Sites",
          data: [ready || 0, vulnerable || 0],
          backgroundColor: ["#1a9850", "#e53935"],
          borderRadius: 6
        }]
      },
      options: {
        responsive: true,
        plugins: { legend: { display: false } },
        scales: {
          y: { beginAtZero: true, ticks: { precision: 0 } }
        }
      }
    });
  }

  window.QSRCCharts = {
    renderRiskChart: renderRiskChart,
    renderQuantumChart: renderQuantumChart
  };
})();
