// popup.js - interacts with background to scan active tab or user-entered URL

document.addEventListener('DOMContentLoaded', () => {
  const statusEl = document.getElementById('status');
  const scoreEl = document.getElementById('score');
  const detailsEl = document.getElementById('details');
  const scanBtn = document.getElementById('scanBtn');
  const checkUrlBtn = document.getElementById('checkUrlBtn');
  const urlInput = document.getElementById('urlInput');

  // Reset to default state
  function resetToDefault() {
    statusEl.textContent = 'No scan yet';
    statusEl.className = 'safe';
    scoreEl.textContent = '—';
    detailsEl.textContent = '';
    urlInput.value = '';
  }

  function renderResult(result, url = '') {
    if (!result) return;
    const status = result.status || 'safe';
    const score = typeof result.score === 'number' ? result.score : 0;
    scoreEl.textContent = `Risk Score: ${score}/100`;
    
    // Show detailed info
    let detailText = `URL: ${url}\n`;
    detailText += `Status: ${status.toUpperCase()}\n`;
    detailText += `Risk Score: ${score}/100\n\n`;
    
    if (status === 'dangerous') {
      detailText += '🚫 DANGEROUS: This appears to be a phishing link!\n';
      detailText += 'Score 60+ - Do NOT open this link or enter any personal information.';
    } else {
      detailText += '✓ SAFE: This link appears legitimate.\n';
      detailText += 'Score below 60 - Safe to proceed based on our analysis.';
    }
    
    detailsEl.textContent = detailText;
    
    statusEl.className = '';
    if (status === 'dangerous') {
      statusEl.classList.add('dangerous');
    } else {
      statusEl.classList.add('safe');
    }
    statusEl.textContent = status.toUpperCase();
  }

  // Check user-entered URL
  checkUrlBtn.addEventListener('click', async () => {
    const url = urlInput.value.trim();
    if (!url) {
      alert('Please enter a URL to check');
      return;
    }
    
    // Add protocol if missing
    let fullUrl = url;
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      fullUrl = 'https://' + url;
    }
    
    statusEl.textContent = 'Analyzing...';
    statusEl.className = 'safe';
    
    chrome.runtime.sendMessage({ type: 'scan-url', url: fullUrl }, (resp) => {
      if (resp) {
        renderResult(resp, fullUrl);
      } else {
        statusEl.textContent = 'Error: Backend not responding';
        statusEl.className = 'dangerous';
        detailsEl.textContent = 'Make sure the backend server is running on http://localhost:8000';
      }
    });
  });

  // Allow Enter key to submit
  urlInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') {
      checkUrlBtn.click();
    }
  });

  // Scan current tab
  scanBtn.addEventListener('click', async () => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (!tabs || !tabs[0]) return;
      const url = tabs[0].url;
      statusEl.textContent = 'Scanning...';
      statusEl.className = 'safe';
      chrome.runtime.sendMessage({ type: 'scan-url', url }, (resp) => {
        if (resp) {
          renderResult(resp, url);
        } else {
          statusEl.textContent = 'Error: Backend not responding';
          statusEl.className = 'dangerous';
          detailsEl.textContent = 'Make sure the backend server is running on http://localhost:8000';
        }
      });
    });
  });

  // Start with default state (don't show last scan)
  resetToDefault();
});
