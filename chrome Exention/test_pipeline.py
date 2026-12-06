import os
import sys
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

EXT_DIR = os.path.dirname(os.path.abspath(__file__))
if EXT_DIR not in sys.path:
    sys.path.insert(0, EXT_DIR)

import app as api_app
from risk_analyzers import analyze_auth_risk, analyze_url_risk


LEGIT_HEADER_WITH_AUTH = """Delivered-To: user@kongu.edu
Received: by 2002:a05:7010:9361:b0:526:ac1e:c9ae with SMTP id s1; Fri, 11 Sep 2026 23:38:35 -0700 (PDT)
Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by mx.google.com with SMTPS id s2; Fri, 11 Sep 2026 23:38:34 -0700 (PDT)
Received: from relay1.kongu.edu (relay1.kongu.edu [198.51.100.10]) by mail-sor-f41.google.com with ESMTP id s3; Fri, 11 Sep 2026 23:38:33 -0700 (PDT)
Authentication-Results: mx.google.com; dkim=pass header.i=@kongu.edu; spf=pass smtp.mailfrom=info@kongu.edu; dmarc=pass header.from=kongu.edu
Return-Path: <info@kongu.edu>
From: "Kongu Notices" <info@kongu.edu>
Message-ID: <abc123@kongu.edu>
Date: Fri, 11 Sep 2026 23:38:30 -0700
Subject: Semester Exam Timetable Update
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"
"""

SPOOFED_AUTH_HEADER = """Delivered-To: user@company.com
Received: from mail.evil-relay.tk (mail.evil-relay.tk [203.0.113.99]) by mx.google.com with ESMTP id x1; Sun, 20 Sep 2026 11:20:14 -0700 (PDT)
Authentication-Results: mx.google.com; dkim=fail header.i=@paypal.com; spf=softfail smtp.mailfrom=bounce@evil-relay.tk; dmarc=fail header.from=paypal.com
Return-Path: <bounce@evil-relay.tk>
From: "PayPal Security" <service@paypal.com>
Message-ID: <id123@evil-relay.tk>
Date: Sun, 20 Sep 2026 18:20:10 +0000
Subject: Urgent Account Verification Required
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"
"""


class TestRiskAnalyzers(unittest.TestCase):
    def test_auth_risk_pass(self):
        res = analyze_auth_risk(LEGIT_HEADER_WITH_AUTH)
        self.assertEqual(res["spf_status"], "pass")
        self.assertEqual(res["dkim_status"], "pass")
        self.assertEqual(res["dmarc_status"], "pass")
        self.assertTrue(res["aligned"])
        self.assertEqual(res["auth_risk"], 0.0)
        self.assertEqual(res["critical_indicators"], [])

    def test_auth_risk_fail_and_mismatch(self):
        res = analyze_auth_risk(SPOOFED_AUTH_HEADER)
        self.assertEqual(res["spf_status"], "softfail")
        self.assertEqual(res["dkim_status"], "fail")
        self.assertEqual(res["dmarc_status"], "fail")
        self.assertFalse(res["aligned"])
        self.assertGreaterEqual(res["auth_risk"], 0.70)
        self.assertGreaterEqual(len(res["critical_indicators"]), 3)

    def test_url_risk_clean(self):
        res = analyze_url_risk(
            "Visit https://kongu.edu/exams for timetable details.",
            LEGIT_HEADER_WITH_AUTH,
            [{"href": "https://kongu.edu/exams", "text": "Exam Portal"}],
        )
        self.assertEqual(res["url_risk"], 0.0)
        self.assertEqual(res["critical_indicators"], [])

    def test_url_risk_spoofed_anchor_and_ip(self):
        res = analyze_url_risk(
            "Verify your PayPal account at http://198.51.100.77/login immediately.",
            SPOOFED_AUTH_HEADER,
            [{"href": "http://paypal-check.tk/login", "text": "https://paypal.com/verify"}],
        )
        self.assertGreaterEqual(res["url_risk"], 0.70)
        self.assertGreaterEqual(len(res["critical_indicators"]), 2)


class TestFusionPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(api_app.app)

    def test_step4_header_fast_path_legitimate(self):
        # Mock high-confidence legitimate header LR probability (0.10 -> confidence 0.80)
        with patch.object(api_app.header_model, "predict_proba", return_value=[[0.90, 0.10]]):
            resp = self.client.post(
                "/analyze-email",
                headers={"x-api-key": api_app.API_KEY},
                json={
                    "raw_header": LEGIT_HEADER_WITH_AUTH,
                    "body_text": "Please find the updated semester exam timetable at https://kongu.edu/exams.",
                    "extracted_urls": [{"href": "https://kongu.edu/exams", "text": "Exam Portal"}],
                },
            )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["decision_path"], "header_fast_path")
        self.assertEqual(data["predicted_label"], "Legitimate")
        self.assertIsNone(data["body_prediction"])
        self.assertAlmostEqual(data["confidence"], 0.90, places=2)

    def test_step4_escalation_due_to_critical_url_indicator(self):
        # Header LR says strongly legitimate (0.10), but URL spoofs PayPal -> must NOT fast-path
        with patch.object(api_app.header_model, "predict_proba", return_value=[[0.90, 0.10]]):
            resp = self.client.post(
                "/analyze-email",
                headers={"x-api-key": api_app.API_KEY},
                json={
                    "raw_header": LEGIT_HEADER_WITH_AUTH,
                    "body_text": "Urgent! Verify your bank password and OTP now at http://198.51.100.77/login",
                    "extracted_urls": [{"href": "http://198.51.100.77/login", "text": "https://paypal.com"}],
                },
            )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertNotEqual(data["decision_path"], "header_fast_path")
        self.assertIn(data["predicted_label"], {"Suspicious", "Phishing"})
        self.assertIsNotNone(data["body_prediction"])
        self.assertGreater(data["risk_breakdown"]["url_risk"], 0.5)

    def test_step5_low_confidence_agreement_legitimate(self):
        # Low header confidence (0.42 -> confidence 0.16) + clean body & auth -> header_semantic_agreement
        with patch.object(api_app.header_model, "predict_proba", return_value=[[0.58, 0.42]]):
            resp = self.client.post(
                "/analyze-email",
                headers={"x-api-key": api_app.API_KEY},
                json={
                    "raw_header": LEGIT_HEADER_WITH_AUTH,
                    "body_text": "Hi team, attached are the minutes from Friday's project meeting. Let us meet Monday at 10 AM.",
                    "extracted_urls": [],
                },
            )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn(data["decision_path"], {"header_semantic_agreement", "multimodal_fusion"})
        self.assertEqual(data["predicted_label"], "Legitimate")
        self.assertIsNotNone(data["body_prediction"])

    def test_step9_multimodal_fusion_tanglish_phishing(self):
        # Real XLM-RoBERTa inference on Tanglish credential phishing + spoofed auth + suspicious URL
        resp = self.client.post(
            "/analyze-email",
            headers={"x-api-key": api_app.API_KEY},
            json={
                "raw_header": SPOOFED_AUTH_HEADER,
                "body_text": (
                    "Dear Customer, unga bank account-la suspicious activity detect aagirukku. "
                    "24 hours-kulla verify pannalana account suspend aagum. "
                    "Immediate-ah OTP matrum password share pannunga: http://paypal-verify-kyc.tk/login"
                ),
                "extracted_urls": [{"href": "http://paypal-verify-kyc.tk/login", "text": "https://paypal.com/kyc"}],
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn(data["predicted_label"], {"Suspicious", "Phishing"})
        self.assertIsNotNone(data["risk_breakdown"]["semantic_risk"])
        self.assertGreater(data["risk_breakdown"]["auth_risk"], 0.6)
        self.assertGreater(data["risk_breakdown"]["url_risk"], 0.6)
        self.assertTrue(len(data["explanation_summary"]) > 10)


if __name__ == "__main__":
    unittest.main()
