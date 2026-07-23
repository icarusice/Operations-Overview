const dashboardData = window.dashboardData || {};
const trendCanvas = document.getElementById("attackTrendChart");
const countryCanvas = document.getElementById("countryPieChart");

if (trendCanvas) {
  new Chart(trendCanvas, {
    type: "line",
    data: {
      labels: dashboardData.timeline_labels || [],
      datasets: [
        {
          label: "Attack attempts",
          data: dashboardData.timeline_failed || [],
          borderColor: "#dc2626",
          backgroundColor: "rgba(220, 38, 38, 0.1)",
          fill: true,
          tension: 0.35,
          pointRadius: 0,
          pointHoverRadius: 4
        },
        {
          label: "Successful logins",
          data: dashboardData.timeline_accepted || [],
          borderColor: "#059669",
          backgroundColor: "rgba(5, 150, 105, 0.08)",
          fill: true,
          tension: 0.35,
          pointRadius: 0,
          pointHoverRadius: 4
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: {
        intersect: false,
        mode: "index"
      },
      plugins: {
        legend: {
          labels: {
            boxWidth: 10,
            usePointStyle: true
          }
        }
      },
      scales: {
        x: {
          ticks: {
            maxRotation: 0,
            autoSkip: true,
            maxTicksLimit: 8
          },
          grid: {
            display: false
          }
        },
        y: {
          beginAtZero: true,
          grid: {
            color: "rgba(148, 163, 184, 0.18)"
          }
        }
      }
    }
  });
}

if (countryCanvas) {
  const labels = dashboardData.country_labels && dashboardData.country_labels.length
    ? dashboardData.country_labels
    : ["Unknown"];
  const values = dashboardData.country_values && dashboardData.country_values.length
    ? dashboardData.country_values
    : [1];

  new Chart(countryCanvas, {
    type: "pie",
    data: {
      labels,
      datasets: [
        {
          data: values,
          backgroundColor: ["#2563eb", "#dc2626", "#059669", "#d97706", "#7c3aed"],
          borderColor: "#fff",
          borderWidth: 2
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: "bottom",
          labels: {
            boxWidth: 10,
            usePointStyle: true
          }
        }
      }
    }
  });
}