import hashlib
import re
from sqlalchemy import create_engine, inspect, text

# Compiled Regex Patterns for Indian & Global Banking PII
PATTERNS = {
    "PAN": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    "AADHAAR": re.compile(r"\b[2-9]{1}[0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b"),
    "CARD": re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|6(?:011|5[0-9]{2})[0-9]{12}|3[47][0-9]{13})\b"),
    "EMAIL": re.compile(r"\b[\w\.-]+@[\w\.-]+\.\w{2,}\b"),
    "PHONE": re.compile(r"\b(?:\+91[\-\s]?|0)?[6-9]\d{9}\b"),
    "IFSC": re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"),
}

PII_COL_KEYWORDS = ("pan", "aadhaar", "aadhar", "card", "ssn", "passport", "phone", "mobile", "email", "dob", "address")
FIN_COL_KEYWORDS = ("balance", "salary", "income", "amount", "cvv", "pin", "account_no", "ifsc", "credit_limit", "loan")
TEXT_COL_KEYWORDS = ("description", "notes", "comment", "message", "ticket_body", "remarks")

# Verhoeff Checksum Tables for Indian Aadhaar Validation
_D_TABLE = [,
 ,
 ,
 ,
 ,
 ,
 ,
 ,
 ,
 ,
]
_P_TABLE = [,
 ,
 ,
 ,
 ,
 ,
 ,
 ,
]


def verhoeff_check(aadhaar_num: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", str(aadhaar_num))]
    if len(digits) != 12:
        return False
    c = 0
    for i, item in enumerate(reversed(digits)):
        c = _D_TABLE[c][_P_TABLE[i % 8][item]]
    return c == 0


def luhn_check(card_num: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", str(card_num))]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def classify_database(db_url: str, sample_limit: int = 100) -> dict:
    """Scans schema metadata and sample rows across SQLite/Postgres/MySQL without altering data."""
    engine = create_engine(db_url)
    inspector = inspect(engine)
    catalog = {}

    with engine.connect() as conn:
        for table in inspector.get_table_names():
            if table == "audit_logs":
                continue
            catalog[table] = {}
            cols = [c["name"] for c in inspector.get_columns(table)]
            rows = conn.execute(text(f"SELECT * FROM {table} LIMIT {sample_limit}")).fetchall()

            for idx, col in enumerate(cols):
                col_lower = col.lower()
                tag = "PUBLIC"
                reason = "No sensitive indicators"

                # 1. Schema Metadata Heuristics
                if any(k in col_lower for k in PII_COL_KEYWORDS):
                    tag = "PII_HIGH"
                    reason = "Column name metadata match"
                elif any(k in col_lower for k in FIN_COL_KEYWORDS):
                    tag = "FINANCIAL_CONFIDENTIAL"
                    reason = "Financial column metadata match"
                elif any(k in col_lower for k in TEXT_COL_KEYWORDS):
                    tag = "PII_UNSTRUCTURED"
                    reason = "Free-text column scanned for inline PII"

                # 2. Sample Row Content Profiling
                sample_vals = [str(r[idx]) for r in rows if r[idx] is not None]
                for val in sample_vals[:30]:
                    clean_val = val.replace("-", "").replace(" ", "")
                    if PATTERNS["PAN"].fullmatch(clean_val):
                        tag, reason = "PII_HIGH", "Regex match: Indian PAN"
                        break
                    if PATTERNS["AADHAAR"].fullmatch(val) and verhoeff_check(clean_val):
                        tag, reason = "PII_HIGH", "Regex + Verhoeff match: Aadhaar"
                        break
                    if PATTERNS["CARD"].fullmatch(clean_val) and luhn_check(clean_val):
                        tag, reason = "PII_HIGH", "Regex + Luhn match: Card Number"
                        break
                    if PATTERNS["EMAIL"].fullmatch(val) or PATTERNS["PHONE"].fullmatch(clean_val):
                        tag, reason = "PII_HIGH", "Regex match: Contact PII"
                        break
                    if PATTERNS["IFSC"].fullmatch(clean_val):
                        tag, reason = "FINANCIAL_CONFIDENTIAL", "Regex match: Bank IFSC"
                        break

                catalog[table][col] = {"tag": tag, "reason": reason}
    return catalog


def compute_db_fingerprint(db_url: str) -> str:
    """Computes a read-only SHA-256 fingerprint of all source tables to prove zero data mutation."""
    engine = create_engine(db_url)
    inspector = inspect(engine)
    hasher = hashlib.sha256()

    with engine.connect() as conn:
        for table in sorted(inspector.get_table_names()):
            if table == "audit_logs":
                continue
            rows = conn.execute(text(f"SELECT * FROM {table}")).fetchall()
            hasher.update(table.encode())
            for r in rows:
                hasher.update(str(tuple(r)).encode())
    return hasher.hexdigest()
