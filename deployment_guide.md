# Deployment Guide

Backend (Docker):

1. Build the Docker image from repository root:

   docker build -t ai-phishing-backend -f backend/Dockerfile .

2. Run the container:

   docker run -p 8000:8000 ai-phishing-backend

3. Verify: Open http://localhost:8000/docs to see the FastAPI Swagger UI.

Browser extension (Chrome/Chromium):

1. Open chrome://extensions/ and enable "Developer mode".
2. Click "Load unpacked" and choose the `extension/` directory in this repo.
3. The extension will appear in the toolbar. It will scan active tabs and show results in the popup.

Notes:
- Ensure the backend is accessible at http://localhost:8000 from the browser. If running Docker on a remote host, update URLs in the extension files.
- For production, secure the API (TLS, auth) and host the model behind authenticated endpoints.
