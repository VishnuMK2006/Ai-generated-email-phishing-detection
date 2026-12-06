const STATUS = {
  fetching: {
    text: '⏳ Fetching Email...',
    className: 'status-warning',
  },
  analyzing: {
    text: '⏳ Analyzing...',
    className: 'status-warning',
  },
  legitimate: {
    text: '✅ Legitimate Email',
    className: 'status-success',
  },
  suspicious: {
    text: '⚠️ Suspicious Email',
    className: 'status-warning',
  },
  phishing: {
    text: '🚨 Phishing Detected',
    className: 'status-danger',
  },
  inconclusive: {
    text: '⚠️ Analysis Inconclusive',
    className: 'status-warning',
  },
};

const DECISION_PATH_LABELS = {
  header_fast_path: 'Header Fast-Path',
  header_semantic_agreement: 'Header + Semantic Agree',
  multimodal_fusion: 'Multi-Modal Fusion',
};

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function setStatus(key, details = {}) {
  const statusEl = document.getElementById('status');
  const predictionEl = document.getElementById('prediction');
  const confidenceEl = document.getElementById('confidence');
  const headerPredictionEl = document.getElementById('headerPrediction');
  const bodyPredictionEl = document.getElementById('bodyPrediction');
  const authUrlRiskEl = document.getElementById('authUrlRisk');
  const decisionPathEl = document.getElementById('decisionPath');
  const attackIntentRow = document.getElementById('attackIntentRow');
  const attackIntentEl = document.getElementById('attackIntent');

  const explanationsContainer = document.getElementById('explanationsContainer');
  const summaryEl = document.getElementById('explanationSummary');
  const criticalEl = document.getElementById('criticalIndicators');
  const headerExpEl = document.getElementById('headerExplanations');
  const bodyExpEl = document.getElementById('bodyExplanations');

  if (STATUS[key]) {
    statusEl.textContent = STATUS[key].text;
    statusEl.className = `value ${STATUS[key].className}`;
  }

  if (details.predictedLabel) {
    predictionEl.textContent = details.predictedLabel;
    if (key === 'phishing') {
      predictionEl.className = 'value status-danger';
    } else if (key === 'suspicious') {
      predictionEl.className = 'value status-warning';
    } else if (key === 'legitimate') {
      predictionEl.className = 'value status-success';
    } else {
      predictionEl.className = 'value';
    }
  }

  if (details.confidence != null) {
    confidenceEl.textContent = `${Number(details.confidence).toFixed(4)}`;
  }

  if (details.headerProb != null) {
    const prob = (details.headerProb * 100).toFixed(1);
    headerPredictionEl.textContent = `Risk: ${prob}%`;
    headerPredictionEl.className = details.headerProb >= 0.5 ? 'value status-danger' : 'value status-success';
  } else if (key === 'analyzing' || key === 'fetching') {
    if (headerPredictionEl) {
      headerPredictionEl.textContent = '...';
      headerPredictionEl.className = 'value muted';
    }
  }

  if (details.bodyPrediction !== undefined) {
    const bp = details.bodyPrediction;
    if (!bp || bp === 'Skipped') {
      bodyPredictionEl.textContent = 'Skipped (Fast-Path)';
      bodyPredictionEl.className = 'value muted';
    } else {
      const normalizedBp = bp.toLowerCase().trim();
      const isLegitimate = normalizedBp === 'legitimate' || normalizedBp === 'legitimatef';

      if (isLegitimate) {
        bodyPredictionEl.textContent = 'Legitimate';
        bodyPredictionEl.className = 'value status-success';
      } else {
        const formattedThreat = bp
          .replace(/[_-]+/g, ' ')
          .replace(/\b\w/g, (c) => c.toUpperCase());
        bodyPredictionEl.textContent = `Phishing (${formattedThreat})`;
        bodyPredictionEl.className = 'value status-danger';
      }
    }
  } else if (key === 'analyzing' || key === 'fetching') {
    if (bodyPredictionEl) {
      bodyPredictionEl.textContent = '...';
      bodyPredictionEl.className = 'value muted';
    }
  }

  if (details.riskBreakdown && authUrlRiskEl) {
    const authPct = ((details.riskBreakdown.auth_risk || 0) * 100).toFixed(0);
    const urlPct = ((details.riskBreakdown.url_risk || 0) * 100).toFixed(0);
    authUrlRiskEl.textContent = `Auth ${authPct}% | URL ${urlPct}%`;
    const maxAux = Math.max(details.riskBreakdown.auth_risk || 0, details.riskBreakdown.url_risk || 0);
    authUrlRiskEl.className = maxAux >= 0.5 ? 'value status-danger' : (maxAux >= 0.3 ? 'value status-warning' : 'value status-success');
  } else if (key === 'analyzing' || key === 'fetching') {
    if (authUrlRiskEl) {
      authUrlRiskEl.textContent = '...';
      authUrlRiskEl.className = 'value muted';
    }
  }

  if (decisionPathEl) {
    if (details.decisionPath) {
      decisionPathEl.textContent = DECISION_PATH_LABELS[details.decisionPath] || details.decisionPath;
      decisionPathEl.className = 'value';
    } else if (key === 'analyzing' || key === 'fetching') {
      decisionPathEl.textContent = '...';
      decisionPathEl.className = 'value muted';
    }
  }

  if (attackIntentRow && attackIntentEl) {
    if (key !== 'legitimate' && details.attackIntent && details.severity && details.severity !== 'None') {
      attackIntentRow.style.display = 'flex';
      attackIntentEl.textContent = `${details.attackIntent} (${details.severity})`;
    } else {
      attackIntentRow.style.display = 'none';
    }
  }

  // Render XAI
  if (key === 'analyzing' || key === 'fetching') {
    if (explanationsContainer) explanationsContainer.style.display = 'none';
  } else if (explanationsContainer) {
    let showXai = false;

    if (summaryEl) {
      if (details.explanationSummary) {
        showXai = true;
        summaryEl.textContent = details.explanationSummary;
      } else {
        summaryEl.textContent = '';
      }
    }

    if (criticalEl) {
      const authCrit = (details.criticalIndicators?.auth || []).map((x) => `Auth: ${x}`);
      const urlCrit = (details.criticalIndicators?.url || []).map((x) => `URL: ${x}`);
      const allCrit = [...authCrit, ...urlCrit];
      if (allCrit.length > 0) {
        showXai = true;
        let html = `<strong style="color:var(--warning)">Critical Indicators:</strong><br>`;
        allCrit.slice(0, 4).forEach((item) => {
          html += `<div class="xai-item"><span class="xai-feature" title="${escapeHtml(item)}">${escapeHtml(item)}</span></div>`;
        });
        criticalEl.innerHTML = html;
      } else {
        criticalEl.innerHTML = '';
      }
    }

    if (details.headerExplanations && details.headerExplanations.length > 0) {
      showXai = true;
      let html = `<strong style="color:var(--muted)">Header Flags:</strong><br>`;
      details.headerExplanations.forEach((exp) => {
        const sign = exp.impact > 0 ? '+' : '';
        const colorClass = exp.impact > 0 ? 'impact-pos' : 'impact-neg';
        html += `<div class="xai-item"><span class="xai-feature" title="${escapeHtml(exp.feature)}">${escapeHtml(exp.feature)}</span><span class="xai-impact ${colorClass}">${sign}${(exp.impact * 100).toFixed(1)}%</span></div>`;
      });
      headerExpEl.innerHTML = html;
    } else {
      headerExpEl.innerHTML = '';
    }

    if (details.bodyExplanations && details.bodyExplanations.length > 0) {
      showXai = true;
      let html = `<strong style="color:var(--muted)">Suspicious Text Found:</strong><br>`;
      details.bodyExplanations.forEach((exp) => {
        const sign = exp.impact > 0 ? '+' : '';
        const colorClass = exp.impact > 0 ? 'impact-pos' : 'impact-neg';
        html += `<div class="xai-item"><span class="xai-feature" title="${escapeHtml(exp.text)}">"${escapeHtml(exp.text)}"</span><span class="xai-impact ${colorClass}">${sign}${(exp.impact * 100).toFixed(1)}%</span></div>`;
      });
      bodyExpEl.innerHTML = html;
    } else {
      bodyExpEl.innerHTML = '';
    }

    explanationsContainer.style.display = showXai ? 'block' : 'none';
  }
}

async function analyzeCurrentTab(forceBodyCheck = false) {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.id) {
    setStatus('inconclusive');
    return;
  }

  document.getElementById('pageTitle').textContent = tab.title || 'Unknown page';
  document.getElementById('pageUrl').textContent = tab.url || 'Unknown URL';
  document.getElementById('verifyBodyButton').style.display = 'none';

  setStatus('fetching');

  try {
    let payload = { text: '', url: tab.url || '', extracted_urls: [] };

    try {
      payload = await chrome.tabs.sendMessage(tab.id, { type: 'GET_VISIBLE_TEXT' });
    } catch (error) {
      const [{ result }] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: async () => {
          let text = '';
          let container = document.body;
          const emailBodies = document.querySelectorAll('.a3s.aiL');
          if (emailBodies.length > 0) {
            container = emailBodies[0];
            text = Array.from(emailBodies).map((el) => el.innerText).join('\n ');
          } else {
            text = document.body ? (document.body.innerText || '') : '';
          }
          text = text.replace(/\s+/g, ' ').trim();

          const links = [];
          const seen = new Set();
          if (container) {
            container.querySelectorAll('a[href]').forEach((a) => {
              if (links.length >= 50) return;
              const href = (a.getAttribute('href') || '').trim();
              if (!/^https?:\/\//i.test(href) || seen.has(href)) return;
              seen.add(href);
              links.push({ href, text: (a.innerText || '').replace(/\s+/g, ' ').trim() });
            });
          }

          const headerTable = document.querySelector('table.datatable');
          if (headerTable) {
            const rawMessageContainer = document.querySelector('pre') || document.querySelector('.message');
            const headers = rawMessageContainer ? rawMessageContainer.innerText.trim() : document.body.innerText;
            return {
              text: text.length > 3000 ? text.slice(0, 3000) : text,
              extracted_urls: links,
              url: window.location.href,
              headers,
            };
          }

          const messageNode = document.querySelector('[data-legacy-message-id]');
          const legacyMsgId = messageNode ? messageNode.getAttribute('data-legacy-message-id') : null;
          let headers = '';

          if (legacyMsgId) {
            try {
              const url = `https://mail.google.com/mail/u/0/?view=att&th=${legacyMsgId}&attid=0&disp=comp&safe=1&zw`;
              const response = await fetch(url);
              headers = (await response.text()).trim();
            } catch (err) {
              console.error('Error fetching raw email:', err);
            }
          }

          return {
            text: text.length > 3000 ? text.slice(0, 3000) : text,
            extracted_urls: links,
            url: window.location.href,
            headers,
          };
        },
      });
      payload = result || { text: '', url: tab.url || '', headers: '', extracted_urls: [] };
    }

    if (payload.headers && payload.headers.trim() !== '') {
      document.getElementById('headerField').style.display = 'flex';
      document.getElementById('emailHeaders').value = payload.headers;
    } else {
      document.getElementById('headerField').style.display = 'none';
    }

    if (!payload.text || payload.text.length < 20) {
      setStatus('inconclusive');
      return;
    }

    setStatus('analyzing');

    const response = await new Promise((resolve) => {
      chrome.runtime.sendMessage(
        {
          type: 'ANALYZE_PAGE',
          text: payload.text,
          url: payload.url,
          headers: payload.headers || '',
          extractedUrls: payload.extracted_urls || [],
          forceBodyCheck,
        },
        (resp) => {
          resolve(resp || { ok: false, error: 'No response from background' });
        }
      );
    });

    if (!response.ok || !response.result) {
      setStatus('inconclusive');
      return;
    }

    const res = response.result;
    const normalized = (res.predicted_label || '').toLowerCase().trim();
    const confidenceValue = typeof res.confidence === 'number' ? res.confidence : 0;

    let statusKey = 'inconclusive';
    if (normalized === 'phishing') {
      statusKey = 'phishing';
    } else if (normalized === 'suspicious') {
      statusKey = 'suspicious';
    } else if (normalized === 'legitimate' || normalized === 'legitimatef') {
      statusKey = 'legitimate';
    }

    setStatus(statusKey, {
      predictedLabel: res.predicted_label || 'Unknown',
      confidence: confidenceValue,
      decisionPath: res.decision_path,
      headerProb: res.header_spam_probability,
      bodyPrediction: res.body_prediction || 'Skipped',
      riskBreakdown: res.risk_breakdown,
      criticalIndicators: res.critical_indicators,
      attackIntent: res.attack_intent,
      severity: res.severity,
      explanationSummary: res.explanation_summary,
      headerExplanations: res.header_explanations,
      bodyExplanations: res.body_explanations,
    });

    if (res.decision_path === 'header_fast_path' && !res.body_prediction) {
      document.getElementById('verifyBodyButton').style.display = 'block';
    }
  } catch (error) {
    setStatus('inconclusive');
  }
}

document.getElementById('analyzeButton').addEventListener('click', () => analyzeCurrentTab(false));
document.getElementById('verifyBodyButton').addEventListener('click', () => analyzeCurrentTab(true));
analyzeCurrentTab(false);
