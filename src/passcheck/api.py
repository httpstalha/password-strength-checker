"""FastAPI service. Passwords are analysed in memory only — never logged,
stored or forwarded. Run locally; do not expose password endpoints to
untrusted networks.
"""
from __future__ import annotations

from fastapi import FastAPI

from .analyzer import PRIVACY_NOTE, analyze_password, policy_check
from .batch import analyze_batch
from .config import SETTINGS
from .schemas import (
    AnalyzeRequest,
    BatchRequest,
    PassphraseRequest,
    PasswordRequest,
    PolicyRequest,
)
from .suggestions import generate_passphrase, generate_password

app = FastAPI(title=SETTINGS.project_name, version="0.1.0")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": SETTINGS.project_name, "privacy_note": PRIVACY_NOTE}


@app.post("/analyze")
def analyze(req: AnalyzeRequest) -> dict:
    return analyze_password(req.password, req.user_inputs or None)


@app.post("/analyze/batch")
def analyze_batch_endpoint(req: BatchRequest) -> dict:
    return analyze_batch(req.passwords)


@app.post("/generate/passphrase")
def passphrase(req: PassphraseRequest) -> dict:
    phrase = generate_passphrase(words=req.words, separator=req.separator,
                                 capitalize=req.capitalize, add_digit=req.add_digit)
    return {"passphrase": phrase, "analysis": analyze_password(phrase)}


@app.post("/generate/password")
def password(req: PasswordRequest) -> dict:
    generated = generate_password(length=req.length, symbols=req.symbols)
    return {"password": generated, "analysis": analyze_password(generated)}


@app.get("/policy-check")
def policy_description() -> dict:
    """Describe the default policy (no password in a URL, ever)."""
    return {
        "min_length": SETTINGS.min_length,
        "min_score": SETTINGS.min_score,
        "note": "POST /policy-check with a JSON body to test a password.",
    }


@app.post("/policy-check")
def policy(req: PolicyRequest) -> dict:
    return policy_check(req.password, min_length=req.min_length,
                        min_score=req.min_score, user_inputs=req.user_inputs or None)
