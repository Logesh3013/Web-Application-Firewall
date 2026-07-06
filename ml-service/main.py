"""
ML Inference Service — classifies raw HTTP request text using DistilBERT.
Falls back to rule-based classification if model is not yet trained.
"""
import os
import re
import logging
from contextlib import asynccontextmanager
from typing import Optional

import torch
import numpy as np
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from transformers import DistilBertTokenizerFast, DistilBertForSequenceClassification

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

MODEL_DIR = os.getenv("MODEL_DIR", "./model")
MAX_LEN = 128

LABEL_MAP = {0: "normal", 1: "sqli", 2: "xss", 3: "command_injection"}

# Rule-based fallback patterns
RULES = {
    "sqli": re.compile(
        r"(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b|\bdrop\b.*\btable\b"
        r"|\binsert\b.*\binto\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d"
        r"|\bsleep\s*\(|\bbenchmark\s*\(|--\s*$|;\s*--)",
        re.IGNORECASE,
    ),
    "xss": re.compile(
        r"(<script[\s>]|javascript\s*:|on\w+\s*=|<iframe|<svg[\s>]"
        r"|<img[^>]+onerror|alert\s*\(|document\.cookie)",
        re.IGNORECASE,
    ),
    "command_injection": re.compile(
        r"(\|\s*\w+|;\s*(rm|cat|wget|curl|bash|sh|nc|python|perl)\b"
        r"|\$\(.*\)|`[^`]+`|/etc/passwd|/etc/shadow"
        r"|\b(whoami|id|uname|ifconfig|netstat)\b)",
        re.IGNORECASE,
    ),
}

model: Optional[DistilBertForSequenceClassification] = None
tokenizer: Optional[DistilBertTokenizerFast] = None
device = torch.device("cuda" if torch.cuda.is_available() else "cpu")


@asynccontextmanager
async def lifespan(app: FastAPI):
    global model, tokenizer
    if os.path.isdir(MODEL_DIR) and os.listdir(MODEL_DIR):
        logger.info("Loading DistilBERT model from %s", MODEL_DIR)
        tokenizer = DistilBertTokenizerFast.from_pretrained(MODEL_DIR)
        model = DistilBertForSequenceClassification.from_pretrained(MODEL_DIR).to(device)
        model.eval()
        logger.info("Model loaded successfully")
    else:
        logger.warning("No trained model found — using rule-based fallback")
    yield


app = FastAPI(title="WAF ML Inference Service", lifespan=lifespan)


class InferenceRequest(BaseModel):
    request_text: str


class InferenceResponse(BaseModel):
    label: str
    label_id: int
    confidence: float
    is_malicious: bool
    method: str  # "model" or "rules"


def rule_based_classify(text: str) -> InferenceResponse:
    for attack_type, pattern in RULES.items():
        if pattern.search(text):
            label_id = {"sqli": 1, "xss": 2, "command_injection": 3}[attack_type]
            return InferenceResponse(
                label=attack_type,
                label_id=label_id,
                confidence=0.92,
                is_malicious=True,
                method="rules",
            )
    return InferenceResponse(
        label="normal", label_id=0, confidence=0.95, is_malicious=False, method="rules"
    )


@app.post("/classify", response_model=InferenceResponse)
async def classify(req: InferenceRequest):
    if not req.request_text.strip():
        raise HTTPException(status_code=400, detail="request_text cannot be empty")

    if model is None or tokenizer is None:
        return rule_based_classify(req.request_text)

    try:
        inputs = tokenizer(
            req.request_text,
            return_tensors="pt",
            truncation=True,
            padding=True,
            max_length=MAX_LEN,
        )
        inputs = {k: v.to(device) for k, v in inputs.items()}

        with torch.no_grad():
            logits = model(**inputs).logits

        probs = torch.softmax(logits, dim=1).cpu().numpy()[0]
        label_id = int(np.argmax(probs))
        confidence = float(probs[label_id])
        label = LABEL_MAP[label_id]

        return InferenceResponse(
            label=label,
            label_id=label_id,
            confidence=round(confidence, 4),
            is_malicious=label_id != 0,
            method="model",
        )
    except Exception as e:
        logger.error("Model inference failed: %s — falling back to rules", e)
        return rule_based_classify(req.request_text)


@app.get("/health")
async def health():
    return {"status": "ok", "model_loaded": model is not None}
