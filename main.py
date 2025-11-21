from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from .model import PhishingModel

app = FastAPI(title='AI Phishing Detector')

# Enable CORS for browser extension
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow all origins (including chrome-extension://)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class UrlPayload(BaseModel):
    url: str

class HtmlPayload(BaseModel):
    html: str

# load model
model = PhishingModel()


def _normalize_result(score: float):
    # Convert score from 0-1 to 1-100 scale
    # score: 0..1 where higher => more likely phishing
    score_100 = max(1, min(100, int(score * 100)))
    
    # Simple binary classification: >= 60 is dangerous
    if score_100 >= 60:
        return 'dangerous', score_100
    else:
        return 'safe', score_100


@app.post('/scan-url')
def scan_url(payload: UrlPayload):
    try:
        score = model.predict_url(payload.url)
        status, score_100 = _normalize_result(score)
        return { 'status': status, 'score': score_100 }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post('/scan-html')
def scan_html(payload: HtmlPayload):
    try:
        score = model.predict_html(payload.html)
        status, score_100 = _normalize_result(score)
        return { 'status': status, 'score': score_100 }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
