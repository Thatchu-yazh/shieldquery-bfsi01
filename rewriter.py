import re
import sqlglot
from sqlglot import exp

ROLE_POLICIES = {
    "Support": {
        "PII_HIGH": "PARTIAL",
        "FINANCIAL_CONFIDENTIAL": "REDACT",
        "PII_UNSTRUCTURED": "SCRUB",
        "PUBLIC": "NONE",
    },
    "Analyst": {
        "PII_HIGH": "HASH",
        "FINANCIAL_CONFIDENTIAL": "NONE",
        "PII_UNSTRUCTURED": "SCRUB",
        "PUBLIC": "NONE",
    },
    "Auditor": {
        "PII_HIGH": "PARTIAL",
        "FINANCIAL_CONFIDENTIAL": "NONE",
        "PII_UNSTRUCTURED": "NONE",
        "PUBLIC": "NONE",
    },
    "DBA": {
        "PII_HIGH": "NONE",
        "FINANCIAL_CONFIDENTIAL": "NONE",
        "PII_UNSTRUCTURED": "NONE",
        "PUBLIC": "NONE",
    },
}


def scrub_unstructured_text(text_val: str) -> str:
    """Masks card numbers, PAN, Aadhaar, and phone numbers embedded inside free-text fields."""
    if not isinstance(text_val, str):
        return text_val
    text_val = re.sub(r"\b\d{12,16}\b", "[MASKED_NUMBER]", text_val)
    text_val = re.sub(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "[MASKED_PAN]", text_val)
    text_val = re.sub(r"\b(?:\+91[\-\s]?|0)?[6-9]\d{9}\b", "[MASKED_PHONE]", text_val)
    return text_val


def _lookup_tag(col_name: str, table_alias: str | None, alias_map: dict, catalog: dict) -> str:
    if table_alias and table_alias in alias_map:
        real_table = alias_map[table_alias]
        if real_table in catalog and col_name in catalog[real_table]:
            return catalog[real_table][col_name]["tag"]
    for tbl, cols in catalog.items():
        if col_name in cols:
            return cols[col_name]["tag"]
    return "PUBLIC"


def _build_sql_mask(col_expr: exp.Column, action: str, dialect: str) -> exp.Expression:
    col_sql = col_expr.sql(dialect=dialect)
    if action == "REDACT":
        return exp.Literal.string("[REDACTED]")
    if action == "HASH":
        if dialect == "sqlite":
            return sqlglot.parse_one(f"'SHA256:' || LOWER(HEX({col_sql}))", read="sqlite")
        if dialect == "postgres":
            return sqlglot.parse_one(f"ENCODE(SHA256(CAST({col_sql} AS BYTEA)), 'hex')", read="postgres")
        return sqlglot.parse_one(f"SHA2({col_sql}, 256)", read="mysql")
    if action == "PARTIAL":
        if dialect == "sqlite":
            return sqlglot.parse_one(
                f"SUBSTR(CAST({col_sql} AS TEXT), 1, 4) || '-XXXX-' || SUBSTR(CAST({col_sql} AS TEXT), -4)",
                read="sqlite",
            )
        return sqlglot.parse_one(
            f"CONCAT(LEFT(CAST({col_sql} AS CHAR), 4), '-XXXX-', RIGHT(CAST({col_sql} AS CHAR), 4))",
            read="mysql",
        )
    return col_expr


def rewrite_query(sql: str, role: str, catalog: dict, dialect: str = "sqlite") -> tuple[str, list[str], list[str]]:
    """
    Rewrites SELECT queries for the target SQL dialect and RBAC role.
    Returns: (rewritten_sql, masked_columns, scrub_columns)
    """
    policy = ROLE_POLICIES.get(role, ROLE_POLICIES["Support"])
    parsed = sqlglot.parse_one(sql, read=dialect)

    if not isinstance(parsed, exp.Select):
        raise PermissionError("Read-Only Policy: Only SELECT queries are permitted through ShieldQuery.")

    # Map table aliases (e.g., 'customers c' -> {'c': 'customers', 'customers': 'customers'})
    alias_map = {}
    referenced_tables = []
    for tbl in parsed.find_all(exp.Table):
        real_name = tbl.name
        referenced_tables.append(real_name)
        alias_map[real_name] = real_name
        if tbl.alias:
            alias_map[tbl.alias] = real_name

    # 1. Inference Attack Defense: Block WHERE / HAVING / ORDER BY on REDACT columns
    for clause_key in ("where", "having", "order"):
        clause = parsed.args.get(clause_key)
        if clause:
            for col in clause.find_all(exp.Column):
                tag = _lookup_tag(col.name, col.table, alias_map, catalog)
                if policy.get(tag) == "REDACT":
                    raise PermissionError(
                        f"Inference Attack Blocked: Role '{role}' cannot filter or sort on restricted column '{col.name}'."
                    )

    # 2. Rewrite SELECT Projections & Expand SELECT *
    masked_cols = []
    scrub_cols = []
    new_projections = []

    for proj in parsed.expressions:
        if isinstance(proj, exp.Star):
            target_tables = referenced_tables if referenced_tables else list(catalog.keys())
            for tbl in target_tables:
                for c_name, meta in catalog.get(tbl, {}).items():
                    action = policy.get(meta["tag"], "NONE")
                    col_node = exp.column(c_name, table=tbl if len(target_tables) > 1 else None)
                    if action == "SCRUB":
                        scrub_cols.append(c_name)
                        new_projections.append(col_node)
                    elif action != "NONE":
                        masked_cols.append(c_name)
                        new_projections.append(exp.alias_(_build_sql_mask(col_node, action, dialect), c_name))
                    else:
                        new_projections.append(col_node)
        elif isinstance(proj, exp.Column):
            tag = _lookup_tag(proj.name, proj.table, alias_map, catalog)
            action = policy.get(tag, "NONE")
            if action == "SCRUB":
                scrub_cols.append(proj.name)
                new_projections.append(proj)
            elif action != "NONE":
                masked_cols.append(proj.name)
                new_projections.append(exp.alias_(_build_sql_mask(proj, action, dialect), proj.name))
            else:
                new_projections.append(proj)
        elif isinstance(proj, exp.Alias) and isinstance(proj.this, exp.Column):
            inner_col = proj.this
            tag = _lookup_tag(inner_col.name, inner_col.table, alias_map, catalog)
            action = policy.get(tag, "NONE")
            if action == "SCRUB":
                scrub_cols.append(proj.alias)
                new_projections.append(proj)
            elif action != "NONE":
                masked_cols.append(inner_col.name)
                new_projections.append(exp.alias_(_build_sql_mask(inner_col, action, dialect), proj.alias))
            else:
                new_projections.append(proj)
        else:
            new_projections.append(proj)

    parsed.set("expressions", new_projections)
    return parsed.sql(dialect=dialect), sorted(set(masked_cols)), sorted(set(scrub_cols))
