import datetime
import sqlite3
import time
import pandas as pd
import streamlit as st
from rewriter import rewrite_query, scrub_unstructured_text
from tagger import classify_database, compute_db_fingerprint

st.set_page_config(page_title="ShieldQuery — Dynamic PII Masking (BFSI-01)", layout="wide")
st.title("ShieldQuery: Role-Aware Dynamic SQL Data Masking")
st.caption("ZENITH'26 | BFSI-01 — Zero-ML Auto-Tagging, SQL AST Query Rewriting & Compliance Audit Trail")

DB_PATH = "bank_synthetic.db"
DB_URL = f"sqlite:///{DB_PATH}"


def init_synthetic_bank_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS customers (
            customer_id INTEGER PRIMARY KEY,
            full_name TEXT,
            email TEXT,
            phone TEXT,
            city TEXT
        );
        CREATE TABLE IF NOT EXISTS kyc (
            kyc_id INTEGER PRIMARY KEY,
            customer_id INTEGER,
            pan_number TEXT,
            aadhaar_number TEXT,
            kyc_status TEXT
        );
        CREATE TABLE IF NOT EXISTS accounts (
            account_id INTEGER PRIMARY KEY,
            customer_id INTEGER,
            account_no TEXT,
            ifsc TEXT,
            balance REAL
        );
        CREATE TABLE IF NOT EXISTS cards (
            card_id INTEGER PRIMARY KEY,
            customer_id INTEGER,
            card_number TEXT,
            card_type TEXT,
            credit_limit REAL
        );
        CREATE TABLE IF NOT EXISTS support_tickets (
            ticket_id INTEGER PRIMARY KEY,
            customer_id INTEGER,
            subject TEXT,
            description TEXT,
            status TEXT
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            user_role TEXT,
            dialect TEXT,
            raw_query TEXT,
            masked_columns TEXT,
            latency_ms REAL,
            status TEXT
        );
        """
    )
    if cur.execute("SELECT COUNT(*) FROM customers").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO customers VALUES (?, ?, ?, ?, ?)",
            [
                (101, "Aarav Sharma", "aarav.sharma@example.com", "+919876543210", "Chennai"),
                (102, "Priya Nair", "priya.nair@example.com", "+919840112233", "Hyderabad"),
                (103, "Karthik Rao", "karthik.rao@example.com", "+919123456780", "Bengaluru"),
            ],
        )
        cur.executemany(
            "INSERT INTO kyc VALUES (?, ?, ?, ?, ?)",
            [
                (1, 101, "ABCDE1234F", "499118665246", "VERIFIED"),
                (2, 102, "PQRSX9876K", "234123412346", "VERIFIED"),
                (3, 103, "LMNOP4567Q", "987654321098", "PENDING"),
            ],
        )
        cur.executemany(
            "INSERT INTO accounts VALUES (?, ?, ?, ?, ?)",
            [
                (5001, 101, "918273645501", "HDFC0001234", 145250.75),
                (5002, 102, "918273645502", "ICIC0004321", 89400.00),
                (5003, 103, "918273645503", "SBIN0009876", 312000.50),
            ],
        )
        cur.executemany(
            "INSERT INTO cards VALUES (?, ?, ?, ?, ?)",
            [
                (901, 101, "4532015112830366", "VISA_PLATINUM", 200000.0),
                (902, 102, "5425233430109903", "MASTERCARD_GOLD", 150000.0),
                (903, 103, "4539148803436467", "VISA_INFINITE", 500000.0),
            ],
        )
        cur.executemany(
            "INSERT INTO support_tickets VALUES (?, ?, ?, ?, ?)",
            [
                (
                    701,
                    101,
                    "Double charge on card",
                    "My card 4532015112830366 was debited twice. Call me at 9876543210.",
                    "OPEN",
                ),
                (
                    702,
                    102,
                    "PAN update request",
                    "Please link my PAN PQRSX9876K to savings account.",
                    "IN_PROGRESS",
                ),
            ],
        )
    conn.commit()
    conn.close()


init_synthetic_bank_db()
if "baseline_hash" not in st.session_state:
    st.session_state["baseline_hash"] = compute_db_fingerprint(DB_URL)

catalog = classify_database(DB_URL)

# Sidebar Controls
st.sidebar.header("RBAC & Dialect Controls")
role = st.sidebar.selectbox("Active User Role", ["Support", "Analyst", "Auditor", "DBA"])
dialect = st.sidebar.selectbox("Target SQL Dialect", ["sqlite", "postgres", "mysql"])

st.sidebar.markdown("---")
st.sidebar.subheader("Preset Demo Queries")
presets = {
    "1. Cross-Table Customer + KYC + Card + Balance": (
        "SELECT c.customer_id, c.full_name, k.pan_number, cd.card_number, a.balance\n"
        "FROM customers c\n"
        "JOIN kyc k ON c.customer_id = k.customer_id\n"
        "JOIN cards cd ON c.customer_id = cd.customer_id\n"
        "JOIN accounts a ON c.customer_id = a.customer_id;"
    ),
    "2. Wildcard SELECT * on Cards": "SELECT * FROM cards;",
    "3. Free-Text Support Tickets (Unstructured PII)": "SELECT ticket_id, customer_id, subject, description FROM support_tickets;",
    "4. Inference Attack Test (Filter on Balance)": (
        "SELECT c.full_name, a.ifsc FROM customers c JOIN accounts a ON c.customer_id = a.customer_id WHERE a.balance > 100000;"
    ),
}
chosen_preset = st.sidebar.radio("Load Sample Query", list(presets.keys()))

tab1, tab2, tab3 = st.tabs(["Live Role Switcher & SQL Proxy", "Auto-Tag Catalog & DB Integrity", "Compliance Audit Trail"])

with tab1:
    query = st.text_area("SQL Query Input", value=presets[chosen_preset], height=130)
    if st.button("Execute Through ShieldQuery", type="primary"):
        conn = sqlite3.connect(DB_PATH)
        ts = datetime.datetime.now().isoformat(timespec="seconds")
        t0 = time.perf_counter()
        try:
            # Generate dialect preview & executable SQLite query
            preview_sql, masked_cols, scrub_cols = rewrite_query(query, role, catalog, dialect=dialect)
            exec_sql, _, _ = rewrite_query(query, role, catalog, dialect="sqlite")
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)

            st.subheader(f"Rewritten SQL ({dialect.upper()} Dialect | Role: {role})")
            st.code(preview_sql, language="sql")

            df = pd.read_sql_query(exec_sql, conn)
            for col in scrub_cols:
                if col in df.columns:
                    df[col] = df[col].apply(scrub_unstructured_text)

            st.subheader("Masked Query Result")
            st.dataframe(df, use_container_width=True)
            st.success(f"Executed in {latency_ms} ms | Masked Columns: {masked_cols + scrub_cols or 'None'}")

            conn.execute(
                "INSERT INTO audit_logs (timestamp, user_role, dialect, raw_query, masked_columns, latency_ms, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (ts, role, dialect, query, ", ".join(masked_cols + scrub_cols), latency_ms, "SUCCESS"),
            )
        except Exception as err:
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            st.error(f"Query Rejected: {err}")
            conn.execute(
                "INSERT INTO audit_logs (timestamp, user_role, dialect, raw_query, masked_columns, latency_ms, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (ts, role, dialect, query, "NONE", latency_ms, f"BLOCKED: {err}"),
            )
        conn.commit()
        conn.close()

with tab2:
    st.subheader("Zero-Mutation Database Integrity Proof")
    current_hash = compute_db_fingerprint(DB_URL)
    col1, col2 = st.columns(2)
    col1.metric("Baseline DB SHA-256", st.session_state["baseline_hash"][:16] + "...")
    col2.metric(
        "Current DB SHA-256",
        current_hash[:16] + "...",
        delta="0 Bytes Modified" if current_hash == st.session_state["baseline_hash"] else "MODIFIED",
    )

    st.subheader("Auto-Discovered Sensitivity Tags")
    rows_view = []
    for tbl, cols in catalog.items():
        for c_name, meta in cols.items():
            rows_view.append({"Table": tbl, "Column": c_name, "Sensitivity Tag": meta["tag"], "Detection Signal": meta["reason"]})
    st.dataframe(pd.DataFrame(rows_view), use_container_width=True)

with tab3:
    st.subheader("Immutable Compliance & Security Audit Log")
    conn = sqlite3.connect(DB_PATH)
    audit_df = pd.read_sql_query("SELECT * FROM audit_logs ORDER BY log_id DESC", conn)
    conn.close()
    st.dataframe(audit_df, use_container_width=True)
