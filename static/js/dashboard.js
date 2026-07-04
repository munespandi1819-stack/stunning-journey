/* Dashboard interactions: sidebar toggle and animated counters.
 * Exposed under the global ``QSRCDashboard`` namespace so page-specific
 * inline scripts can trigger the counter animation after their data loads. */
(function () {
  "use strict";

  // Mobile sidebar toggle.
  document.addEventListener("DOMContentLoaded", function () {
    var toggle = document.getElementById("sidebarToggle");
    var sidebar = document.getElementById("qsrcSidebar");
    if (toggle && sidebar) {
      toggle.addEventListener("click", function () {
        sidebar.classList.toggle("open");
      });
    }
  });

  /**
   * Animate every element with the ``.counter`` class from 0 to its
   * ``data-target`` value using requestAnimationFrame for smoothness.
   */
  function animateCounters() {
    var counters = document.querySelectorAll(".counter");
    counters.forEach(function (el) {
      var target = parseInt(el.getAttribute("data-target"), 10) || 0;
      var duration = 900;
      var startTime = null;

      function step(timestamp) {
        if (!startTime) startTime = timestamp;
        var progress = Math.min((timestamp - startTime) / duration, 1);
        // Ease-out for a snappier finish.
        var eased = 1 - Math.pow(1 - progress, 3);
        el.textContent = Math.floor(eased * target).toString();
        if (progress < 1) {
          window.requestAnimationFrame(step);
        } else {
          el.textContent = target.toString();
        }
      }
      window.requestAnimationFrame(step);
    });
  }

  window.QSRCDashboard = { animateCounters: animateCounters };
})();
