import email
from email import policy
import os
import pickle
import sys
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import torch
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from transformers import AutoModelForSequenceClassification, AutoTokenizer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from feature_Extraction import extract_features_from_raw_email
from risk_analyzers import analyze_auth_risk, analyze_url_risk, get_attack_intent_info

app = FastAPI(title="PhishGuard Multi-Modal Email Analysis API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

MODEL_PATH = os.getenv("MODEL_PATH") or os.path.join(BASE_DIR, "xlmr_robert_base_model")
API_KEY = os.getenv("API_KEY", "my-secret-key")

HIGH_HEADER_CONF_THRESHOLD = 0.60  # Corresponds to header prob <= 0.20 or >= 0.80
LEGITIMATE_FUSION_THRESHOLD = 0.35
PHISHING_FUSION_THRESHOLD = 0.65
FUSION_WEIGHTS = {
    "header": 0.20,
    "semantic": 0.45,
    "auth": 0.20,
    "url": 0.15,
}

tokenizer = AutoTokenizer.from_pretrained(MODEL_PATH, use_fast=False)
model = AutoModelForSequenceClassification.from_pretrained(MODEL_PATH)
model.eval()

id2label = model.config.id2label
label2id = model.config.label2id
LEGITIMATE_LABELS = {"legitimate", "legitimatef"}
LEGIT_CLASS_IDS = [
    int(idx)
    for idx, name in id2label.items()
    if str(name).lower().strip() in LEGITIMATE_LABELS
]

header_model_path = os.getenv("HEADER_MODEL_PATH") or os.path.join(
    BASE_DIR, "Header_model", "email_spam_classifier_model.pkl"
)
with open(header_model_path, "rb") as f:
    header_model_payload = pickle.load(f)
header_model = header_model_payload["model"]
header_feature_names = header_model_payload["feature_names"]


class PredictionRequest(BaseModel):
    text: str


class ExtractedUrlItem(BaseModel):
    href: str
    text: str = ""


class FullEmailRequest(BaseModel):
    raw_header: str
    body_text: str
    predict_body_if_phishing: bool = False
    extracted_urls: List[ExtractedUrlItem] = []


def _semantic_phishing_prob(logits: torch.Tensor) -> Tuple[float, torch.Tensor]:
    """Compute total phishing probability (1 - sum of legitimate class probs)."""
    probabilities = torch.softmax(logits, dim=1)[0]
    legit_prob = sum(probabilities[idx].item() for idx in LEGIT_CLASS_IDS)
    phishing_prob = min(1.0, max(0.0, 1.0 - legit_prob))
    return phishing_prob, probabilities


def _predict_body(text: str) -> Tuple[int, str, float, float]:
    """Run XLM-RoBERTa on text and return (class_id, label, top_conf, phishing_prob)."""
    inputs = tokenizer(
        text,
        return_tensors="pt",
        truncation=True,
        padding=True,
        max_length=512,
    )
    with torch.no_grad():
        outputs = model(**inputs)

    phishing_prob, probabilities = _semantic_phishing_prob(outputs.logits)
    predicted_class = int(torch.argmax(probabilities).item())
    top_confidence = float(probabilities[predicted_class].item())
    predicted_label = id2label.get(predicted_class, f"Class {predicted_class}")
    return predicted_class, predicted_label, top_confidence, phishing_prob


def _explain_body_occlusion(text: str) -> List[Dict[str, Any]]:
    """Estimate chunk importance via occlusion impact on semantic phishing probability."""
    words = text.split()
    if len(words) < 5:
        return []

    inputs = tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
    with torch.no_grad():
        base_outputs = model(**inputs)
    base_prob, _ = _semantic_phishing_prob(base_outputs.logits)

    chunk_size = max(1, len(words) // 10)
    chunks = [
        words[i : i + chunk_size]
        for i in range(0, min(len(words), 10 * chunk_size), chunk_size)
    ]

    importances = []
    for i, chunk in enumerate(chunks):
        occluded_words = words[: i * chunk_size] + words[(i + 1) * chunk_size :]
        occluded_text = " ".join(occluded_words)
        inp = tokenizer(occluded_text, return_tensors="pt", truncation=True, max_length=512)
        with torch.no_grad():
            outputs = model(**inp)
        new_prob, _ = _semantic_phishing_prob(outputs.logits)
        importance = base_prob - new_prob
        importances.append((" ".join(chunk), importance))

    importances.sort(key=lambda x: abs(x[1]), reverse=True)
    return [
        {"text": c[0], "impact": round(c[1], 4)}
        for c in importances[:3]
        if abs(c[1]) > 0.01
    ]


def _extract_header_explanations(X_test: pd.DataFrame) -> List[Dict[str, Any]]:
    """Compute normalized per-feature log-odds contributions for the header LR pipeline."""
    try:
        lr = header_model.named_steps["logisticregression"]
        coefs = lr.coef_[0]
        scaler = header_model.named_steps.get("standardscaler")
        values = scaler.transform(X_test)[0] if scaler is not None else X_test.iloc[0].values
    except (AttributeError, KeyError):
        coefs = getattr(header_model, "coef_", [[0] * len(header_feature_names)])[0]
        values = X_test.iloc[0].values

    contributions = []
    total_abs = 0.0
    for i, col in enumerate(header_feature_names):
        contrib = float(values[i]) * float(coefs[i])
        if contrib != 0.0:
            contributions.append((col, contrib))
            total_abs += abs(contrib)

    if total_abs > 0:
        contributions = [(col, c / total_abs) for col, c in contributions]

    contributions.sort(key=lambda x: abs(x[1]), reverse=True)
    return [{"feature": col, "impact": round(val, 4)} for col, val in contributions[:3]]


def _extract_subject(raw_header: str) -> str:
    """Safely extract Subject header from raw email header text."""
    if not raw_header:
        return ""
    try:
        msg = email.message_from_string(raw_header, policy=policy.default)
        return str(msg.get("Subject", "") or "").strip()
    except Exception:
        return ""


def _compute_multimodal_fusion(
    header_risk: float,
    semantic_risk: float,
    auth_risk: float,
    url_risk: float,
) -> Tuple[float, str]:
    """
    Step 9 & 10: Combine Header, Semantic, Authentication, and URL risks
    into a final risk score and Legitimate / Suspicious / Phishing label.
    """
    fused_risk = (
        FUSION_WEIGHTS["header"] * header_risk
        + FUSION_WEIGHTS["semantic"] * semantic_risk
        + FUSION_WEIGHTS["auth"] * auth_risk
        + FUSION_WEIGHTS["url"] * url_risk
    )

    # Critical signal safeguards prevent dilution of strong malicious evidence
    if semantic_risk >= 0.85:
        fused_risk = max(fused_risk, 0.70)
    if auth_risk >= 0.70 and url_risk >= 0.55:
        fused_risk = max(fused_risk, 0.70)
    elif auth_risk >= 0.65 or url_risk >= 0.55:
        fused_risk = max(fused_risk, LEGITIMATE_FUSION_THRESHOLD + 0.05)

    fused_risk = min(1.0, max(0.0, fused_risk))

    if fused_risk >= PHISHING_FUSION_THRESHOLD:
        label = "Phishing"
    elif fused_risk >= LEGITIMATE_FUSION_THRESHOLD:
        label = "Suspicious"
    else:
        label = "Legitimate"

    return round(fused_risk, 4), label


def _build_explanation_summary(
    final_label: str,
    decision_path: str,
    header_risk: float,
    semantic_risk: Optional[float],
    auth_analysis: Dict[str, Any],
    url_analysis: Dict[str, Any],
    intent_info: Optional[Dict[str, str]],
) -> str:
    """Build a concise human-readable explanation of the final decision."""
    parts = []
    if decision_path == "header_fast_path":
        parts.append(
            f"Header analysis reached high confidence ({header_risk:.1%} phishing risk) with no critical authentication or URL indicators."
        )
    elif decision_path == "header_semantic_agreement":
        parts.append(
            f"Header ({header_risk:.1%}) and XLM-RoBERTa semantic ({semantic_risk:.1%}) predictions agree with consistent supporting evidence."
        )
    else:
        sem_str = f"{semantic_risk:.1%}" if semantic_risk is not None else "N/A"
        parts.append(
            f"Multi-modal fusion combined Header ({header_risk:.1%}), Semantic ({sem_str}), Auth ({auth_analysis['auth_risk']:.1%}), and URL ({url_analysis['url_risk']:.1%}) risks."
        )

    critical_all = auth_analysis["critical_indicators"] + url_analysis["critical_indicators"]
    if critical_all:
        parts.append("Critical indicators: " + "; ".join(critical_all[:3]) + ".")

    if final_label != "Legitimate" and intent_info and intent_info.get("severity") != "None":
        parts.append(
            f"Likely intent: {intent_info['attack_intent']} ({intent_info['severity']} severity — {intent_info['enterprise_impact']})."
        )

    return " ".join(parts)


@app.get("/")
def home():
    return {"message": "PhishGuard Multi-Modal API is running"}


@app.post("/predict")
def predict(request: PredictionRequest, x_api_key: str = Header(None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")

    predicted_class, predicted_label, confidence, semantic_risk = _predict_body(request.text)
    is_phishing = (
        predicted_label is not None
        and predicted_label.lower().strip() not in LEGITIMATE_LABELS
    )

    return {
        "text": request.text,
        "predicted_class": predicted_class,
        "predicted_label": predicted_label,
        "verdict": "Phishing" if is_phishing else "Legitimate",
        "confidence": round(confidence, 4),
        "semantic_risk": round(semantic_risk, 4),
    }


@app.post("/analyze-email")
def analyze_email(request: FullEmailRequest, x_api_key: str = Header(None)):
    if x_api_key and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")

    has_raw_header = bool(request.raw_header and request.raw_header.strip())

    # Step 1 & 2: Extract header features and apply Logistic Regression
    raw_features = extract_features_from_raw_email(request.raw_header)
    df_input = pd.DataFrame([raw_features])
    for col in header_feature_names:
        if col not in df_input.columns:
            df_input[col] = 0
    X_test = df_input[header_feature_names]

    header_risk = float(header_model.predict_proba(X_test)[0][1]) if has_raw_header else 0.50
    header_explanations = _extract_header_explanations(X_test) if has_raw_header else []

    # Step 3: Header probability & confidence
    header_confidence = abs(header_risk - 0.5) * 2.0
    header_pred = "Phishing" if header_risk >= 0.5 else "Legitimate"

    # Step 4: Inspect critical Authentication & URL indicators
    auth_analysis = analyze_auth_risk(request.raw_header)
    url_payload = [u.model_dump() if hasattr(u, "model_dump") else u.dict() for u in request.extracted_urls]
    url_analysis = analyze_url_risk(request.body_text, request.raw_header, url_payload)

    for ind in auth_analysis["critical_indicators"][:2]:
        header_explanations.insert(0, {"feature": ind, "impact": auth_analysis["auth_risk"]})

    has_critical_indicator = bool(
        auth_analysis["critical_indicators"] or url_analysis["critical_indicators"]
    )
    high_header_confidence = has_raw_header and header_confidence >= HIGH_HEADER_CONF_THRESHOLD

    body_predicted_label: Optional[str] = None
    body_explanations: List[Dict[str, Any]] = []
    semantic_risk: Optional[float] = None
    is_body_phishing: Optional[bool] = None
    intent_info: Optional[Dict[str, str]] = None

    if high_header_confidence and not has_critical_indicator and not request.predict_body_if_phishing:
        # Step 4 fast-path: accept high-confidence header verdict
        decision_path = "header_fast_path"
        final_label = header_pred
        fused_risk = header_risk
        final_confidence = header_risk if final_label == "Phishing" else (1.0 - header_risk)
    else:
        # Steps 5 & 6: Invoke XLM-RoBERTa for multilingual semantic analysis
        subject = _extract_subject(request.raw_header)
        full_body_content = f"{subject}\n{request.body_text}".strip()

        _, body_predicted_label, _, semantic_risk = _predict_body(full_body_content)
        body_explanations = _explain_body_occlusion(full_body_content)

        is_body_phishing = (
            body_predicted_label is not None
            and body_predicted_label.lower().strip() not in LEGITIMATE_LABELS
        )
        semantic_pred = "Phishing" if semantic_risk >= 0.5 else "Legitimate"
        intent_info = get_attack_intent_info(body_predicted_label)

        # Step 7 & 8: Compare header and semantic predictions & evidence consistency
        predictions_agree = has_raw_header and (header_pred == semantic_pred)
        evidence_consistent = (
            (header_pred == "Phishing")
            or (not has_critical_indicator and auth_analysis["auth_risk"] < 0.35 and url_analysis["url_risk"] < 0.35)
        )

        if predictions_agree and evidence_consistent:
            decision_path = "header_semantic_agreement"
            final_label = semantic_pred
            fused_risk = 0.35 * header_risk + 0.65 * semantic_risk
            final_confidence = fused_risk if final_label == "Phishing" else (1.0 - fused_risk)
        else:
            # Steps 9 & 10: Multi-modal fusion
            decision_path = "multimodal_fusion"
            fused_risk, final_label = _compute_multimodal_fusion(
                header_risk=header_risk,
                semantic_risk=semantic_risk,
                auth_risk=auth_analysis["auth_risk"],
                url_risk=url_analysis["url_risk"],
            )
            if final_label == "Phishing":
                final_confidence = fused_risk
            elif final_label == "Legitimate":
                final_confidence = 1.0 - fused_risk
            else:
                # Certainty within the Suspicious [0.35, 0.65] band
                final_confidence = 1.0 - abs(fused_risk - 0.5)

    explanation_summary = _build_explanation_summary(
        final_label=final_label,
        decision_path=decision_path,
        header_risk=header_risk,
        semantic_risk=semantic_risk,
        auth_analysis=auth_analysis,
        url_analysis=url_analysis,
        intent_info=intent_info,
    )

    predicted_class = 1 if final_label == "Phishing" else (2 if final_label == "Suspicious" else 0)

    return {
        "predicted_label": final_label,
        "predicted_class": predicted_class,
        "confidence": round(final_confidence, 4),
        "decision_path": decision_path,
        "header_spam_probability": round(header_risk, 4),
        "header_confidence": round(header_confidence, 4),
        "body_prediction": body_predicted_label,
        "body_is_phishing": is_body_phishing,
        "risk_breakdown": {
            "header_risk": round(header_risk, 4),
            "semantic_risk": round(semantic_risk, 4) if semantic_risk is not None else None,
            "auth_risk": auth_analysis["auth_risk"],
            "url_risk": url_analysis["url_risk"],
            "fused_risk": round(fused_risk, 4),
        },
        "auth_details": {
            "spf": auth_analysis["spf_status"],
            "dkim": auth_analysis["dkim_status"],
            "dmarc": auth_analysis["dmarc_status"],
            "aligned": auth_analysis["aligned"],
        },
        "url_count": url_analysis["url_count"],
        "critical_indicators": {
            "auth": auth_analysis["critical_indicators"],
            "url": url_analysis["critical_indicators"],
        },
        "attack_intent": intent_info["attack_intent"] if intent_info else None,
        "enterprise_impact": intent_info["enterprise_impact"] if intent_info else None,
        "severity": intent_info["severity"] if intent_info else None,
        "explanation_summary": explanation_summary,
        "header_explanations": header_explanations[:4],
        "body_explanations": body_explanations,
    }
