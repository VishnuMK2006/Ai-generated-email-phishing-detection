import re
import pandas as pd
import numpy as np
import dateutil.parser
from datetime import datetime, timezone
from tqdm import tqdm

def preprocess_flattened_email(raw_text: str) -> dict:
    """
    Extracts Temporal, Network, Topological, and Structural features
    from flattened/single-line raw email strings.
    """
    raw_text = str(raw_text)
    features = {}

    # ==========================================
    # 1. TEMPORAL FEATURES
    # ==========================================
    # Extract Date header
    date_match = re.search(r'\bDate:\s*([^\n\r]+?)(?=\s+[A-Z][a-zA-Z0-9-]*:|$)', raw_text, re.IGNORECASE)
    date_ts = None
    if date_match:
        date_str = date_match.group(1).strip()
        # Clean up trailing timezone strings like (EDT), (IST)
        date_str_clean = re.sub(r'\s*\([A-Z]{3,4}\)$', '', date_str)
        try:
            dt = dateutil.parser.parse(date_str_clean)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            date_ts = dt.timestamp()
        except Exception:
            date_ts = None
    # We rely on negative_latency_anomaly instead of exact raw timestamp

    # Extract Received headers
    received_matches = re.findall(
        r'Received:\s*(.*?)(?=(?:Received:|X-|Date:|From:|To:|Subject:|Message-Id:|Return-Path:|Content-Type:|MIME-Version:|User-Agent:|$))', 
        raw_text, re.IGNORECASE
    )
    
    received_timestamps = []
    for r in received_matches:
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

    # Inter-hop delays & Latency Anomaly
    chrono_ts = list(reversed(received_timestamps))
    delays = []
    negative_latency = False

    if date_ts and chrono_ts:
        diff = chrono_ts[0] - date_ts
        delays.append(diff)
        if diff < 0:
            negative_latency = True

    for i in range(len(chrono_ts) - 1):
        diff = chrono_ts[i+1] - chrono_ts[i]
        delays.append(diff)
        if diff < 0:
            negative_latency = True

    features["negative_latency_anomaly"] = int(negative_latency)

    # ==========================================
    # 2. NETWORK FEATURES
    # ==========================================
    ipv4_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    extracted_ips = set()
    for r in received_matches:
        for ip in re.findall(ipv4_pattern, r):
            extracted_ips.add(ip)

    features["ip_address_count"] = len(extracted_ips)

    # Domain relationships (Removed exact string domains, kept relationship in structural section)

    # Authentication Results
    auth_matches = re.findall(r'(?:Authentication-Results|ARC-Authentication-Results):\s*([^\n\r]+)', raw_text, re.IGNORECASE)
    auth_str = " ".join(auth_matches).lower()
    features["spf_pass"] = int("spf=pass" in auth_str)
    features["dkim_pass"] = int("dkim=pass" in auth_str)
    features["dmarc_pass"] = int("dmarc=pass" in auth_str)
    features["has_auth_results_header"] = int(bool(auth_str.strip()))

    # ==========================================
    # 3. TOPOLOGICAL FEATURES
    # ==========================================
    features["hop_count"] = len(received_matches)
    features["path_length"] = len(received_matches)

    unusual_indicators = ["127.0.0.1", "localhost", "::1", "10.", "192.168.", "172.16."]
    has_unusual = any(
        any(ind in r.lower() for ind in unusual_indicators)
        for r in received_matches
    )
    features["unusual_relay_indicator"] = int(has_unusual)

    # ==========================================
    # 4. STRUCTURAL FEATURES
    # ==========================================
    # Calculate domain relation directly from regex matches
    def extract_domain(email_str):
        if not email_str:
            return ""
        match = re.search(r'[\w\.-]+@([\w\.-]+)', str(email_str))
        return match.group(1).lower() if match else ""

    from_match = re.search(r'\bFrom:\s*([^\n\r]+)', raw_text, re.IGNORECASE)
    msgid_match = re.search(r'\bMessage-ID:\s*([^\n\r]+)', raw_text, re.IGNORECASE)
    from_dom = extract_domain(from_match.group(1)) if from_match else ""
    msg_dom = extract_domain(msgid_match.group(1)) if msgid_match else ""
    
    base_match = bool(from_dom and msg_dom and (from_dom in msg_dom or msg_dom in from_dom))
    if features.get("spf_pass", 0) and features.get("dkim_pass", 0):
        features["msg_id_matches_from"] = 1
    else:
        features["msg_id_matches_from"] = int(base_match)

    features["has_x_mailer"] = int("x-mailer:" in raw_text.lower())
    features["has_user_agent"] = int("user-agent:" in raw_text.lower())

    features["has_plain_text"] = int("text/plain" in raw_text.lower())
    features["has_html_text"] = int("text/html" in raw_text.lower())
    features["is_multipart"] = int("multipart/" in raw_text.lower())

    header_names = re.findall(r'\b([A-Z][a-zA-Z0-9-]*):', raw_text)
    features["total_header_count"] = len(header_names)
    features["received_header_count"] = len(received_matches)
    features["dkim_signature_count"] = len(re.findall(r'\bDKIM-Signature:', raw_text, re.IGNORECASE))

    return features

def process_csv(input_csv: str, output_csv: str):
    df_raw = pd.read_csv(input_csv)
    print(f"Processing {len(df_raw)} records from {input_csv}...")
    
    records = []
    for raw_email in tqdm(df_raw['text']):
        records.append(preprocess_flattened_email(raw_email))
        
    df_out = pd.DataFrame(records)
    if 'target' in df_raw.columns:
        df_out['target'] = df_raw['target'].values
        
    df_out.to_csv(output_csv, index=False)
    print(f"Successfully processed and saved to {output_csv}")

if __name__ == "__main__":
    process_csv("D:/VishnuMK/Projects/Header_analysis/Dataset/spam_assassin.csv", "preprocessed_email_dataset_fixed.csv")