package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
)

const dashboardScript = `
(function () {
  var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  var openBtn = document.querySelector('[data-testid="dashboard-open"]');
  var refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
  var errorEl = document.querySelector('[data-testid="dashboard-error"]');
  var fleetPanel = document.getElementById('fleet-panel');
  var ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
  var exposuresEl = document.querySelector('[data-testid="exposures"]');
  var emptyNote = document.getElementById('empty-note');

  var summaryDay = document.querySelector('[data-testid="summary-day"]');
  var summaryOpen = document.querySelector('[data-testid="summary-open-exposures"]');
  var summaryOverdue = document.querySelector('[data-testid="summary-overdue"]');
  var summaryExploited = document.querySelector('[data-testid="summary-exploited-open"]');
  var summaryRisk = document.querySelector('[data-testid="summary-risk"]');

  var reqSeq = 0;

  function showError(msg) {
    fleetPanel.hidden = true;
    fleetPanel.style.display = 'none';
    while (exposuresEl.firstChild) {
      exposuresEl.removeChild(exposuresEl.firstChild);
    }
    summaryDay.textContent = '';
    summaryOpen.textContent = '';
    summaryOverdue.textContent = '';
    summaryExploited.textContent = '';
    summaryRisk.textContent = '';
    emptyNote.hidden = true;
    emptyNote.style.display = 'none';

    errorEl.textContent = msg;
    errorEl.hidden = false;
    errorEl.style.display = 'block';
  }

  function hideError() {
    errorEl.textContent = '';
    errorEl.hidden = true;
    errorEl.style.display = 'none';
  }

  function renderExposures(list) {
    while (exposuresEl.firstChild) {
      exposuresEl.removeChild(exposuresEl.firstChild);
    }
    var count = list.length < 50 ? list.length : 50;
    if (count === 0) {
      emptyNote.hidden = false;
      emptyNote.style.display = 'block';
      return;
    }
    emptyNote.hidden = true;
    emptyNote.style.display = 'none';

    for (var i = 0; i < count; i++) {
      var exp = list[i];
      var prefix = 'exposure-' + exp.deployment_id + '/' + exp.advisory_id;

      var tr = document.createElement('tr');
      tr.setAttribute('data-testid', prefix);

      var tdDep = document.createElement('td');
      tdDep.textContent = exp.deployment_id;
      tr.appendChild(tdDep);

      var tdAdv = document.createElement('td');
      tdAdv.textContent = exp.advisory_id;
      tr.appendChild(tdAdv);

      var tdPkg = document.createElement('td');
      tdPkg.setAttribute('data-testid', prefix + '-package');
      tdPkg.textContent = exp.ecosystem + ' ' + exp.package;
      tr.appendChild(tdPkg);

      var tdVer = document.createElement('td');
      tdVer.setAttribute('data-testid', prefix + '-version');
      tdVer.textContent = exp.version;
      tr.appendChild(tdVer);

      var tdDue = document.createElement('td');
      tdDue.setAttribute('data-testid', prefix + '-due');
      tdDue.textContent = String(exp.fix_by);
      tr.appendChild(tdDue);

      var stateText = 'open';
      if (exp.exploited) {
        stateText = 'exploited';
      } else if (exp.overdue) {
        stateText = 'overdue';
      }
      var tdState = document.createElement('td');
      tdState.setAttribute('data-testid', prefix + '-state');
      tdState.className = 'state-' + stateText;
      tdState.textContent = stateText;
      tr.appendChild(tdState);

      exposuresEl.appendChild(tr);
    }
  }

  async function loadFleet() {
    var seq = ++reqSeq;
    var token = tokenInput.value;
    if (!token || /[\r\n]/.test(token)) {
      showError('Please enter a valid operations token.');
      return;
    }

    var eco = ecoSelect.value;
    var expUrl = '/exposures?limit=50';
    if (eco) {
      expUrl += '&ecosystem=' + encodeURIComponent(eco);
    }

    var headers = { 'Authorization': 'Bearer ' + token };

    try {
      var results = await Promise.all([
        fetch('/summary', { method: 'GET', headers: headers, cache: 'no-store' }),
        fetch(expUrl, { method: 'GET', headers: headers, cache: 'no-store' })
      ]);
      if (seq !== reqSeq) {
        return;
      }

      var sumRes = results[0];
      var expRes = results[1];

      if (!sumRes.ok || !expRes.ok) {
        var errMsg = 'Access denied: valid operations token required.';
        if (sumRes.status === 401 || expRes.status === 401) {
          errMsg = 'Authentication failed: invalid operations token.';
        } else if (sumRes.status === 403 || expRes.status === 403) {
          errMsg = 'Forbidden: token is not the operations token.';
        }
        showError(errMsg);
        return;
      }

      var sumData = await sumRes.json();
      var expData = await expRes.json();
      if (seq !== reqSeq) {
        return;
      }

      hideError();
      summaryDay.textContent = String(sumData.day);
      summaryOpen.textContent = String(sumData.open_exposures);
      summaryOverdue.textContent = String(sumData.overdue);
      summaryExploited.textContent = String(sumData.exploited_open);
      summaryRisk.textContent = String(sumData.risk);

      renderExposures(Array.isArray(expData.exposures) ? expData.exposures : []);

      fleetPanel.hidden = false;
      fleetPanel.style.display = 'block';
    } catch (err) {
      if (seq !== reqSeq) {
        return;
      }
      showError('Failed to load fleet status.');
    }
  }

  openBtn.addEventListener('click', loadFleet);
  refreshBtn.addEventListener('click', loadFleet);
  ecoSelect.addEventListener('change', function () {
    if (!fleetPanel.hidden) {
      loadFleet();
    }
  });
})();
`

var (
	dashboardHTML []byte
	dashboardCSP  string
)

func init() {
	sum := sha256.Sum256([]byte(dashboardScript))
	hash := base64.StdEncoding.EncodeToString(sum[:])
	dashboardCSP = fmt.Sprintf(
		"default-src 'none'; script-src 'sha256-%s'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
		hash,
	)

	htmlStr := `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:,">
<title>Exposure Operations Dashboard</title>
<style>
  :root {
    --bg: #0f172a;
    --panel: #1e293b;
    --border: #334155;
    --text: #f8fafc;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --danger: #f87171;
    --warn: #fbbf24;
    --ok: #34d399;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .container {
    max-width: 1120px;
    margin: 0 auto;
    padding: 24px 20px;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    margin-bottom: 20px;
  }
  h1 {
    margin: 0;
    font-size: 1.35rem;
    font-weight: 600;
  }
  .auth-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  input[type="text"], select {
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 12px;
    font-size: 0.9rem;
  }
  input[type="text"] {
    min-width: 240px;
  }
  button {
    background: var(--accent);
    color: #0f172a;
    border: none;
    border-radius: 6px;
    padding: 8px 14px;
    font-size: 0.9rem;
    font-weight: 600;
    cursor: pointer;
  }
  button.secondary {
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--border);
  }
  .error-banner {
    background: rgba(248, 113, 113, 0.14);
    border: 1px solid var(--danger);
    color: #fecaca;
    padding: 12px 14px;
    border-radius: 8px;
    margin-bottom: 18px;
  }
  .summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }
  .card-label {
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--muted);
    margin-bottom: 4px;
  }
  .card-value {
    font-size: 1.5rem;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }
  .toolbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 12px;
    gap: 12px;
  }
  .table-wrap {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.9rem;
  }
  th, td {
    text-align: left;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
  }
  th {
    color: var(--muted);
    font-weight: 600;
    font-size: 0.8rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }
  tr:last-child td { border-bottom: none; }
  .state-exploited { color: var(--danger); font-weight: 600; }
  .state-overdue { color: var(--warn); font-weight: 600; }
  .state-open { color: var(--ok); }
  .empty-note {
    padding: 16px;
    color: var(--muted);
    text-align: center;
  }
</style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Exposure Operations Dashboard</h1>
      <div class="auth-bar">
        <input type="text" data-testid="dashboard-token" placeholder="Operations token" autocomplete="off" spellcheck="false">
        <button type="button" data-testid="dashboard-open">Open</button>
        <button type="button" class="secondary" data-testid="dashboard-refresh">Refresh</button>
      </div>
    </header>

    <div class="error-banner" data-testid="dashboard-error" role="alert" hidden style="display:none"></div>

    <div id="fleet-panel" hidden style="display:none">
      <section class="summary-grid">
        <div class="card">
          <div class="card-label">Day</div>
          <div class="card-value" data-testid="summary-day"></div>
        </div>
        <div class="card">
          <div class="card-label">Open Exposures</div>
          <div class="card-value" data-testid="summary-open-exposures"></div>
        </div>
        <div class="card">
          <div class="card-label">Overdue</div>
          <div class="card-value" data-testid="summary-overdue"></div>
        </div>
        <div class="card">
          <div class="card-label">Exploited Open</div>
          <div class="card-value" data-testid="summary-exploited-open"></div>
        </div>
        <div class="card">
          <div class="card-label">Fleet Risk</div>
          <div class="card-value" data-testid="summary-risk"></div>
        </div>
      </section>

      <div class="toolbar">
        <label>
          Ecosystem:
          <select data-testid="exposures-ecosystem">
            <option value="">All ecosystems</option>
            <option value="plain">plain</option>
            <option value="wren">wren</option>
            <option value="heron">heron</option>
            <option value="crane">crane</option>
          </select>
        </label>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Deployment</th>
              <th>Advisory</th>
              <th>Package</th>
              <th>Version</th>
              <th>Fix By</th>
              <th>State</th>
            </tr>
          </thead>
          <tbody data-testid="exposures"></tbody>
        </table>
        <div id="empty-note" class="empty-note" hidden style="display:none">No open exposures in this filter.</div>
      </div>
    </div>
  </div>
  <script>` + dashboardScript + `</script>
</body>
</html>`
	dashboardHTML = []byte(htmlStr)
}

func writeDashboard(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", dashboardCSP)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(dashboardHTML)
}
