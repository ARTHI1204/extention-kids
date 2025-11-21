// background.js - service worker for MV3
// Listens for tab updates/activation and sends URL to backend for scanning

const BACKEND_URL = 'http://localhost:8000/scan-url';

async function scanUrl(url) {
  try {
    const resp = await fetch(BACKEND_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    const data = await resp.json();
    // store last result per tab in storage
    chrome.storage.local.set({ lastScan: { url, result: data, ts: Date.now() } });
    // Optionally show action badge color indicator
    if (data.status === 'dangerous') {
      chrome.action.setBadgeText({ text: '!!' });
      chrome.action.setBadgeBackgroundColor({ color: '#ff3333' });
    } else {
      chrome.action.setBadgeText({ text: '' });
    }
    return data;
  } catch (err) {
    console.error('Error scanning URL', err);
    return { status: 'safe', score: 0 };
  }
}

// helper to get active tab URL
async function getActiveTabUrl() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tabs && tabs[0]) return tabs[0].url;
  return null;
}

// On tab updated
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' && tab.active) {
    const url = tab.url;
    if (url) {
      scanUrl(url);
    }
  }
});

// On tab activated
chrome.tabs.onActivated.addListener(async (activeInfo) => {
  try {
    const tabs = await chrome.tabs.query({ active: true, windowId: chrome.windows.WINDOW_ID_CURRENT });
    if (tabs && tabs[0]) {
      const url = tabs[0].url;
      if (url) scanUrl(url);
    }
  } catch (err) {
    console.error('onActivated error', err);
  }
});

// Receive messages from popup or content script
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === 'scan-url') {
    scanUrl(msg.url).then((r) => sendResponse(r)).catch(() => sendResponse({ status: 'suspicious', score: 0 }));
    return true; // will respond asynchronously
  }
  if (msg && msg.type === 'scan-html') {
    // forward to backend HTML endpoint
    fetch('http://localhost:8000/scan-html', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ html: msg.html })
    }).then((res) => res.json()).then((data) => sendResponse(data)).catch((err) => {
      console.error('scan-html error', err);
      sendResponse({ status: 'suspicious', score: 0 });
    });
    return true;
  }
});
