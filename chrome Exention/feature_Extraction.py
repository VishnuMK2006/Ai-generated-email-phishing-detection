import email
from email import policy
import re
import pandas as pd
import numpy as np
import dateutil.parser
from datetime import datetime, timezone
import pickle


def extract_features_from_raw_email(raw_email: str) -> dict:
    """
    Parses a single raw email header/message string and extracts 
    Temporal, Network, Topological, and Structural features.
    """
    try:
        msg = email.message_from_string(raw_email, policy=policy.default)
    except Exception:
        msg = email.message_from_string("", policy=policy.default)

    features = {}

    # ==========================================
    # 1. TEMPORAL FEATURES
    # ==========================================
    date_header_str = msg.get("Date")
    date_header_ts = None
    if date_header_str:
        try:
            date_str_clean = re.sub(r'\s*\([A-Z]{3,4}\)$', '', str(date_header_str).strip())
            dt = dateutil.parser.parse(date_str_clean)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            date_header_ts = dt.timestamp()
        except Exception:
            date_header_ts = None
            
    # We rely on negative_latency_anomaly instead of the exact date timestamp

    # Extract Received headers
    received_headers = msg.get_all("Received") or []
    if not received_headers:
        received_matches = re.findall(
            r'Received:\s*(.*?)(?=(?:Received:|X-|Date:|From:|To:|Subject:|Message-Id:|Return-Path:|Content-Type:|MIME-Version:|User-Agent:|$))', 
            raw_email, re.IGNORECASE
        )
        received_headers = received_matches

    received_timestamps = []
    for r in received_headers:
        if ";" in r:
            date_part = r.rsplit(";", 1)[-1].strip()
            date_part_clean = re.sub(r'\s*\([A-Z]{3,4}\)$', '', date_part)
            try:
                dt = dateutil.parser.parse(date_part_clean)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                received_timestamps.append(dt.timestamp())
            except Exception:
                pass

    features["received_timestamps_count"] = len(received_timestamps)
    
    # Inter-hop delays & Latency Anomalies
    chrono_timestamps = list(reversed(received_timestamps))
    delays = []
    has_negative_latency = False

    if date_header_ts and chrono_timestamps:
        first_hop_delay = chrono_timestamps[0] - date_header_ts
        delays.append(first_hop_delay)
        if first_hop_delay < 0:
            has_negative_latency = True

    for i in range(len(chrono_timestamps) - 1):
        delay = chrono_timestamps[i+1] - chrono_timestamps[i]
        delays.append(delay)
        if delay < 0:
            has_negative_latency = True

    features["negative_latency_anomaly"] = int(has_negative_latency)

    # ==========================================
    # 2. NETWORK FEATURES
    # ==========================================
    ipv4_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    extracted_ips = set()
    
    for r in received_headers:
        for ip in re.findall(ipv4_pattern, str(r)):
            extracted_ips.add(ip)

    spf_header = msg.get("Received-SPF", "")
    for ip in re.findall(ipv4_pattern, str(spf_header)):
        extracted_ips.add(ip)

    features["ip_address_count"] = len(extracted_ips)

    # Extract Domains to calculate relations
    def extract_domain(email_str):
        if not email_str:
            return ""
        match = re.search(r'[\w\.-]+@([\w\.-]+)', str(email_str))
        return match.group(1).lower() if match else ""

    from_dom = extract_domain(msg.get("From", ""))
    msg_id = msg.get("Message-ID", "")
    msg_dom = ""
    if "@" in str(msg_id):
        msg_dom = str(msg_id).split("@")[-1].strip(">").strip().lower()

    # ==========================================
    # 3. TOPOLOGICAL FEATURES
    # ==========================================
    features["hop_count"] = len(received_headers)
    features["path_length"] = len(received_headers)
    
    unusual_indicators = ["127.0.0.1", "localhost", "::1", "10.", "192.168.", "172.16."]
    has_unusual_relay = any(
        any(ind in str(r).lower() for ind in unusual_indicators)
        for r in received_headers
    )
    features["unusual_relay_indicator"] = int(has_unusual_relay)

# Authentication Results (Unfolded multi-line headers)
    auth_parts = []
    for h_name in ["Authentication-Results", "ARC-Authentication-Results"]:
        vals = msg.get_all(h_name) or []
        for v in vals:
            cleaned = re.sub(r'[\r\n]+[ \t]*', ' ', str(v)).strip()
            if cleaned:
                auth_parts.append(cleaned)

    if not auth_parts:
        pattern = r'(?:Authentication-Results|ARC-Authentication-Results):\s*([^\r\n]+(?:\r?\n[ \t]+[^\r\n]+)*)'
        matches = re.findall(pattern, raw_email, re.IGNORECASE)
        for m in matches:
            cleaned = re.sub(r'[\r\n]+[ \t]*', ' ', m).strip()
            if cleaned:
                auth_parts.append(cleaned)

    auth_str = " ".join(auth_parts).lower()
    spf_pass = "spf=pass" in auth_str
    dkim_pass = "dkim=pass" in auth_str

    # ==========================================
    # 4. STRUCTURAL FEATURES
    # ==========================================
    # Domain Consistency Check
    base_match = bool(from_dom and msg_dom and (from_dom in msg_dom or msg_dom in from_dom))
    
    if spf_pass and dkim_pass:
        features["msg_id_matches_from"] = 1
    else:
        features["msg_id_matches_from"] = int(base_match)
    features["has_x_mailer"] = int("x-mailer:" in raw_email.lower())
    features["has_user_agent"] = int("user-agent:" in raw_email.lower())

    has_plain, has_html = False, False
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype == "text/plain":
                has_plain = True
            elif ctype == "text/html":
                has_html = True
    else:
        ctype = msg.get_content_type()
        if ctype == "text/plain":
            has_plain = True
        elif ctype == "text/html":
            has_html = True

    features["has_plain_text"] = int(has_plain or ("text/plain" in raw_email.lower()))
    features["has_html_text"] = int(has_html or ("text/html" in raw_email.lower()))
    features["is_multipart"] = int(msg.is_multipart() or ("multipart/" in raw_email.lower()))

    header_names = re.findall(r'\b([A-Z][a-zA-Z0-9-]*):', raw_email)
    features["total_header_count"] = len(header_names) if header_names else len(msg.keys())
    features["received_header_count"] = len(received_headers)

    return features


def predict_email(raw_email_str: str, pkl_path: str = 'email_spam_classifier_model.pkl'):
    """
    Preprocesses raw email string, aligns features with trained model schema,
    and runs prediction using loaded .pkl file.
    """
    # 1. Extract Features from Raw Input Header
    raw_features = extract_features_from_raw_email(raw_email_str)
    df_input = pd.DataFrame([raw_features])



    # 3. Load Trained Model File (.pkl)
    try:
        with open(pkl_path, 'rb') as f:
            model_payload = pickle.load(f)

        model = model_payload['model']
        feature_names = model_payload['feature_names']

        # Ensure all features expected by the trained model exist in the DataFrame
        for col in feature_names:
            if col not in df_input.columns:
                df_input[col] = 0

        # Reorder columns to match trained model input format
        X_test = df_input[feature_names]

        # 4. Predict Classification and Probabilities
        prediction = model.predict(X_test)[0]
        spam_probability = model.predict_proba(X_test)[0][1]
        ham_probability = 1.0 - spam_probability

        print("==================================================")
        print("          EMAIL CLASSIFICATION RESULT             ")
        print("==================================================")
        print(f" Hops Count           : {raw_features['received_header_count']}")
        print(f" IPs Count            : {raw_features['ip_address_count']}")
        print(f" Msg ID Matches From  : {'Yes' if raw_features['msg_id_matches_from'] else 'No'}")
        print(f" Negative Latency     : {'Yes' if raw_features['negative_latency_anomaly'] else 'No'}")
        print("--------------------------------------------------")
        
        if prediction == 1:
            print(f" VERDICT: SPAM / PHISHING EMAIL (Confidence: {spam_probability:.2%})")
        else:
            print(f" VERDICT: LEGITIMATE / HAM EMAIL (Confidence: {ham_probability:.2%})")
            
        print("==================================================")

        return {
            'prediction': 'SPAM' if prediction == 1 else 'HAM',
            'spam_probability': spam_probability,
            'ham_probability': ham_probability
        }

    except FileNotFoundError:
        print(f"Error: Model file '{pkl_path}' not found. Please verify file path.")
        return None


# ==========================================
# EXECUTION WITH SAMPLE RAW HEADER INPUT
# ==========================================
if __name__ == "__main__":
    sample_raw_email = """Delivered-To: vishnumanikandant.23cse@kongu.edu
Received: by 2002:a05:7010:9361:b0:526:ac1e:c9ae with SMTP id s33csp1267278mdk; Fri, 11 Sep 2026 23:38:35 -0700 (PDT)
X-Received: by 2002:a05:6a21:a07:b0:3d3:ae0f:526d with SMTP id adf61e73a8af0-3db0e48e169mr3328883637.25.1789195114986; Fri, 11 Sep 2026 23:38:34 -0700 (PDT)
ARC-Seal: i=2; a=rsa-sha256; t=1789195114; cv=pass; d=google.com; s=arc-20260327; b=Y8hFN/iiGhOhVmIF6nC41dkfCgwHlsjQR8jzjOC/hkas4DzMPOwTBbAku7AE9piMOJ 51Cpoy8KqIKQCbvWD3nICqi95dWPtl5qSk9Uvx4i3TN477Ys0bX7+cENudW1a5XsiP79 vg4BMVfM4YI1slsjneCRLYnVla4w0GCr7OQkoEMBwBjYek6ifGlUz1z6kLvtudPQ/wH4 03WDKM/tDM1ySpZ/qZpNVNdyGjh/ugQp+xr6FLG+FCrnWYaVV1hcKx6PrWxW97C8O9kr KZ4N2aWHQd9QB9mePdziKQuQRhF1hZt/0LbpWLMsLR+nkdwskL9kFsgJ3h+ids+AyK5T gEOQ==
ARC-Message-Signature: i=2; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20260327; h=to:subject:message-id:date:from:mime-version:dkim-signature; bh=k0Mt4mNdsIWkEmBtqvqBvaLQEZ1jqyFHzs6FQa3KT00=; fh=WQeRp42YQPREeCmkdOhC/A1BGUuJUvwa1YSBnTRsOww=; b=qsSSZOlQHtgOPEEm2V4WJi5Nf8FYGlOqrZh7Wi/gJYf4BfT5tH2V4ESuE+emtbf5Fe ynzjqjP6yb6crCUZVB0F3MIThrDkKhVgwr84vutsJ/CIpP5KBcax8HgBCnDdKA74MKO3 BXM4LM6Rm0PR4fqmwPDcoPWRYifSdqb4FhSelCSOAbR0DQpktY2a6RwGORnE2kfTRgWt UPizMb+dsG5AwT0GK+mBzzJqvJUbvQVWK/MVO3H954gGgBtL9I24IuZF8dJKkusxCfD5 87oJ4YDpPEBXQlAC2aQX+VtZpX002QYDH0O8gOQjdnB5TL/zJsBy+HxYXjrAA4oG54Xz HCqg==; dara=google.com
ARC-Authentication-Results: i=2; mx.google.com; dkim=pass header.i=@kongu-edu.20251104.gappssmtp.com header.s=20251104 header.b=lC5t9oE1; arc=pass (i=1); spf=pass (google.com: domain of tharneeshsr.23cse@kongu.edu designates 209.85.220.41 as permitted sender) smtp.mailfrom=tharneeshsr.23cse@kongu.edu; dara=fail header.i=@kongu.edu
Return-Path: <tharneeshsr.23cse@kongu.edu>
Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by mx.google.com with SMTPS id 41be03b00d2f7-cc4c6553f35sor2780392a12.4.2026.09.11.23.38.34 for <vishnumanikandant.23cse@kongu.edu> (Google Transport Security); Fri, 11 Sep 2026 23:38:34 -0700 (PDT)
Received-SPF: pass (google.com: domain of tharneeshsr.23cse@kongu.edu designates 209.85.220.41 as permitted sender) client-ip=209.85.220.41;
Authentication-Results: mx.google.com; dkim=pass header.i=@kongu-edu.20251104.gappssmtp.com header.s=20251104 header.b=lC5t9oE1; arc=pass (i=1); spf=pass (google.com: domain of tharneeshsr.23cse@kongu.edu designates 209.85.220.41 as permitted sender) smtp.mailfrom=tharneeshsr.23cse@kongu.edu; dara=fail header.i=@kongu.edu
ARC-Seal: i=1; a=rsa-sha256; t=1789195114; cv=none; d=google.com; s=arc-20260327; b=H5D0EVD1XHRG/JkW/76fSdtaeb2mlgSb0KtMqpKWcm+AEAn6bLxGzK05lh1xx1e25w wxcye91Ps1snARgqhzW4I/5xrX+tXDzsMdAT0b5t11/JAOrDnJeKKjv7Jvy/RHWE4g/f XOVjSNc8VfHP0IRLvyVVb3YGivokvRzuzV3VnGzOvCA+ZKC+2Jj8+5wG5OY9W1yg1oB6 SLCMMLiYk5ispa6CtFeIrJAKi1lRj/KEKdRS2OsKa/EFjYw0J1yUFH+MlIkZiA3IKtuj REdVqIRJa7TNIN1nkjpNK0765vXKLof7JqLZ5ZHoMuz0swv5vEObGmAwfeR7UobIcKJ1 Ak8g==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20260327; h=to:subject:message-id:date:from:mime-version:dkim-signature; bh=k0Mt4mNdsIWkEmBtqvqBvaLQEZ1jqyFHzs6FQa3KT00=; fh=WQeRp42YQPREeCmkdOhC/A1BGUuJUvwa1YSBnTRsOww=; b=SAfGOBkAWUpugpr6ravpio3XC+a4/sQhmL2PgMu3AP4TVG5uM31zroSDWYpoj7+glT zuw61VXv7ECMlkBdLRHtiTETZeIrxE+6IfXvr3TOpdnllxPGaqAdf/K6T3sRP8p+8trL QIHbWOB0Ml11w5+orGGIEjSRVsbz0TANlzm7PiLUxNnTd+QOe5VUN/yXSIVxeSL+Ww41 gmecgIOBTIuI3nZ6KmfI3v4n3V+sntkt5caXOHUrHAwpa14R+OZz3y36IBq6cbLkWEja nugsoOmpU7BiUQ9JBLDMOqDq86nG8Vn+43MlULEcDKUepUF/NJhYWDqS6cBcdgRhbznu Gj8A==; darn=kongu.edu
ARC-Authentication-Results: i=1; mx.google.com; arc=none
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=kongu-edu.20251104.gappssmtp.com; s=20251104; t=1789195114; x=1789799914; darn=kongu.edu; h=content-type:to:subject:message-id:date:from:mime-version:from:to :cc:subject:date:message-id:reply-to:content-type; bh=k0Mt4mNdsIWkEmBtqvqBvaLQEZ1jqyFHzs6FQa3KT00=; b=lC5t9oE16y2mbP1QkHifQK9l4GPYkjSwYY2gwj72lWEIKY8KVzzNX7EpZZGFNLIegB VbA1AJfXmsS6cjiU451yk69q2WZk1ehUb4OIsVv3iqbVcsA+RRockHW8xMfvUBca8Rk1 dl5lBWE96UFiBaAj2L3x5+7MrvI3VZH6ETn/kdE/K0N0WrMxAQdS4i00dqPzG6LD/nJv IPVURBsclO/aivhy9izsN0b2jxbbbRt9N759o8v8ys8oEdfAFx5ORPHaTlMM/XjcsSKj iqcKVbSrOcl34nfQt9cv4J4ga704TmXMBHbvfeB+guuJRTwuSZZalP1ns+jl2j2Tgfec va5Q==
X-Google-DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=1e100.net; s=20251104; t=1789195114; x=1789799914; h=content-type:to:subject:message-id:date:from:mime-version:x-gm-gg :x-gm-message-state:from:to:cc:subject:date:message-id:reply-to :content-type; bh=k0Mt4mNdsIWkEmBtqvqBvaLQEZ1jqyFHzs6FQa3KT00=; b=DzBDTrzQeZODGps5R3jYUAIDrztc1j81p6LJAqjEWUvMYN6nZjnUN6b6S5piP6xODP DEEBFJppT3D1d1as5pPVRL1elnCiljVdRga/Epu1K6Ap96ID4h6ojlgBqJQMe2DGP0tZ ZcuStCuIN49TJwEKAUKcGlyqHu8JUoSH/b9QaeO55XU10GOhvV8XTNwXc7y+vq9Jua2M z+9p0cIJ+0lem4NVEUHOqECOI860Skuf08IOjEJrq7Mds4ID9e5LBwGkKuTcqZ9WhOn3 VGYBfNaa8M2rhYthtNwgAMHjqQ5KnsBBCnxx6lhpo/86opPA+OkO8FfNtnOf/rM0t8i8 FtXQ==
X-Gm-Message-State: AFuF++lr8i0d2S3YZ7Ca3gVBKNLLVm6eLj5KinPlX0TlQH3vXniE8s1p 0+0TV15ZPtsK/xFEz398UizfcV/aFnlB/oEgQcct1CZadqQVpn55PSKR59khXNeDUiFSW+GiPfU 9WtG1EfdmuuHEO2CKuihzCxZNSxTwzaFqu+YQMPErROsQN+Z/mTuf4v7U
X-Gm-Gg: AYBFou1Tqa6zwX0cChcJKQa257FoKB+Qqejep9G9bxz5tQqrn13WLozXUPzq53jTYh1 qxMnnMh1mY9Oi1BM0VSaRMOWpytaNiVl0XyPStDvfmErRJ0+XqXG3EPD7STWVYsRk4ClUdzB4XE TdBTuGHUUGO6LatCkQxZYmhakVxeIj9Tra/KfCBQzgV0z0LTiQ77kL5Ne7fEeeNIzv2V9Lt0efH cuCMEaUW4A/7jix2fU6HgJYT2PpL9z/lkzUf0K9oTeEnfv97MNyDnFHYalSZCNp2Bbb3NLFWjxR 1e5Pq70qkeRDN9A2pQa9Qx22p2d0I1HAkgjXJNmwUggR1KKS6THiXjXDvN4AsbftuU1KsuoLBwr YO6v5wtA0qKCx
X-Received: by 2002:a05:6a20:7348:b0:3da:b8b4:91d7 with SMTP id adf61e73a8af0-3db0e0a9ea3mr2657591637.2.1789195114547; Fri, 11 Sep 2026 23:38:34 -0700 (PDT)
MIME-Version: 1.0
From: THARNEESH S R 23CSL266 <tharneeshsr.23cse@kongu.edu>
Date: Sat, 12 Sep 2026 12:08:23 +0530
X-Gm-Features: AcwNN1U-JAVCqOL32u0AJVdMOlfOs2L-mwcksKm3VAlKGVIW4Hx4BUoAE610riM
Message-ID: <CANHU8Z+W-UVdedsOpfnCgWZXCqnHqM0PsndUOpRs_313-fCavw@mail.gmail.com>
Subject: Subject: Urgent! Unga Bank Account Verify Pannunga
To: vishnumanikandant.23cse@kongu.edu
Content-Type: multipart/alternative; boundary="0000000000003c98b1065b437343"

--0000000000003c98b1065b437343
Content-Type: text/plain; charset="UTF-8"

*Subject:* Urgent! Unga Bank Account Verify Pannunga

Dear Customer,
Unga bank account-la suspicious activity detect aagirukku. 24 hours-kulla
account verify pannalana unga account suspend aagum. Immediate-ah unga
account details matrum OTP-ai share pannunga.

*8. KYC*

--0000000000003c98b1065b437343
Content-Type: text/html; charset="UTF-8"

<div dir="ltr"><blockquote><p class="gmail-PDq2pG_selectionAnchorContainer"><strong>Subject:</strong> Urgent! Unga Bank Account Verify Pannunga<span aria-hidden="true" class="gmail-PDq2pG_selectionAnchor"></span></p>
<p>Dear Customer,<br>
Unga bank account-la suspicious activity detect aagirukku. 24 hours-kulla account verify pannalana unga account suspend aagum. Immediate-ah unga account details matrum OTP-ai share pannunga.</p>
</blockquote>
<p><strong>8. KYC</strong></p></div>

--0000000000003c98b1065b437343--"""

    # Run Prediction
    predict_email(sample_raw_email)