// content.js - extracts full HTML and can send it to backend

// Send the page HTML to the background for scanning
function sendHtmlToBackend() {
  try {
    const html = document.documentElement.outerHTML;
    chrome.runtime.sendMessage({ type: 'scan-html', html }, (resp) => {
      // we could annotate the page or log
      console.log('scan-html response', resp);
    });
  } catch (err) {
    console.error('content script error', err);
  }
}

// Run once after load
window.addEventListener('load', () => {
  // heuristics: only send for top-level documents
  if (window.top === window) {
    sendHtmlToBackend();
  }
});

// Also listen for explicit messages
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === 'request-html') {
    sendResponse({ html: document.documentElement.outerHTML });
  }
});
