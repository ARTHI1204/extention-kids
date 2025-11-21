# API Reference

This document describes the backend API endpoints exposed by the FastAPI server.

1) POST /scan-url

- Request JSON: { "url": "https://example.com/login" }
- Response JSON: { "status": "safe" | "dangerous", "score": 1-100 }

2) POST /scan-html

- Request JSON: { "html": "<html>...</html>" }
- Response JSON: { "status": "safe" | "dangerous", "score": 1-100 }

Status meaning:
- safe: low risk (score < 60) - Safe to proceed
- dangerous: high risk (score >= 60) - DO NOT OPEN, likely phishing

Notes:
- This API is synchronous and lightweight; for higher throughput use batching or async pipelines.
- The current model is heuristics-based. Replace with a trained model for production-grade detection.
