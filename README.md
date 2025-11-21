<<<<<<< HEAD
# AI-phishing--detector-crome-extention
=======
# AI Phishing Detector

This repository contains a simple end-to-end example of an AI-based phishing detection system composed of:

- A browser extension (MV3) that monitors active tabs and sends URLs and page HTML to a backend for scanning.
- A FastAPI backend that exposes two endpoints (/scan-url and /scan-html) and returns a phishing score and status.
- A model training folder with example notebooks and small CSV datasets to demonstrate feature extraction and training.
- Documentation and a Dockerfile for deploying the backend.

This codebase is intended as a demonstration scaffold and includes a lightweight heuristic/dummy model. The datasets and trained model files are placeholders and should be replaced with real data and models for production use.

See `backend/README.md` for instructions on running the backend, and `docs/deployment_guide.md` for Docker and extension installation steps.

Tech stack:

- Frontend/Extension: Chrome/Chromium extension (Manifest V3), vanilla JS
- Backend: FastAPI, Uvicorn
- Model training: scikit-learn, pandas

#Instructions
# Download the Zip file and unzip it
# go to crome://extensions/
# Turn ON Developer Mode
# Top-right corner → Enable "Developer Mode"
# Click “Load unpacked”
# You’ll see a button:
# ➡ Load unpacked and click it
# select the folder ai-phishing-detector/extension

>>>>>>> 24e8728 (Final commit)
