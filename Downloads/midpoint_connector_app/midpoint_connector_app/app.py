
from flask import Flask, render_template, request, redirect, url_for, flash, send_from_directory
from pathlib import Path
import pandas as pd
import json
from datetime import datetime
import re
import urllib.request
import urllib.error
import base64

BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = BASE_DIR / "storage"
DATA_DIR = STORAGE_DIR / "data"
EXPORT_DIR = STORAGE_DIR / "exports"
CONFIG_DIR = STORAGE_DIR / "configs"
EVIDENCE_DIR = STORAGE_DIR / "evidence"
MAPPINGS_DIR = STORAGE_DIR / "mappings"

for p in [DATA_DIR, EXPORT_DIR, CONFIG_DIR, EVIDENCE_DIR, MAPPINGS_DIR]:
    p.mkdir(parents=True, exist_ok=True)

MIDPOINT_CONFIG = CONFIG_DIR / "midpoint_config.json"
SOD_RULES_FILE = MAPPINGS_DIR / "sod_rules.json"
SERVICE_RULES_FILE = MAPPINGS_DIR / "service_account_rules.json"
REMEDIATION_FILE = MAPPINGS_DIR / "remediation_tracker.json"
FALSE_POSITIVE_FILE = MAPPINGS_DIR / "false_positive_review.json"

DEFAULT_MIDPOINT_CONFIG = {
    "base_url": "https://midpoint.example.com",
    "auth_type": "basic",
    "username": "",
    "password": "",
    "bearer_token": "",
    "verify_ssl": True,
    "users_endpoint": "/ws/rest/users",
    "roles_endpoint": "/ws/rest/roles",
    "orgs_endpoint": "/ws/rest/orgs",
    "tasks_endpoint": "/ws/rest/tasks"
}

DEFAULT_SOD_RULES = [
    {"rule_name": "Create Vendor + Approve Vendor", "left_contains": "create vendor", "right_contains": "approve vendor", "risk": "High"},
    {"rule_name": "Create Payment + Approve Payment", "left_contains": "create payment", "right_contains": "approve payment", "risk": "High"}
]

DEFAULT_SERVICE_RULES = {
    "exact_names": ["krbtgt", "defaultaccount", "guest", "cisguest", "phggblbtn", "bkpadmin", "fp_service"],
    "contains": ["service", "svc", "generic", "shared", "batch", "daemon", "oracle", "backup", "api", "system", "sql", "app", "test", "abcs", "sam", "jhon", "john"],
    "starts_with": ["svc", "sa_", "adm_", "app_", "sys_", "sql_"],
    "ends_with": ["_svc", ".svc", "-svc", "_service", ".service", "_admin"],
    "single_word_suspects": ["test", "abcs", "sam", "jhon", "john"],
    "ou_whitelist": [],
    "ou_blacklist": [],
    "interactive_keywords": ["interactive", "human", "employee"],
    "non_interactive_keywords": ["service", "batch", "daemon", "scheduler", "integration", "api", "job"]
}

for path, default in [
    (MIDPOINT_CONFIG, DEFAULT_MIDPOINT_CONFIG),
    (SOD_RULES_FILE, DEFAULT_SOD_RULES),
    (SERVICE_RULES_FILE, DEFAULT_SERVICE_RULES),
    (REMEDIATION_FILE, []),
    (FALSE_POSITIVE_FILE, []),
]:
    if not path.exists():
        path.write_text(json.dumps(default, indent=2), encoding="utf-8")

app = Flask(__name__)
app.secret_key = "midpoint-connector-app"

def read_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default

def write_json(path, data):
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")

def normalize_cols(df):
    df.columns = [str(c).strip() for c in df.columns]
    return df

def parse_any_date(val):
    if pd.isna(val) or val in ("", None):
        return None
    try:
        return pd.to_datetime(val, errors="coerce")
    except Exception:
        return None

def load_workbook_sheets(path: Path):
    if path.suffix.lower() in [".xlsx", ".xls"]:
        xls = pd.ExcelFile(path)
        return {name: normalize_cols(pd.read_excel(path, sheet_name=name)) for name in xls.sheet_names}
    return {"CSV": normalize_cols(pd.read_csv(path))}

def detect_columns(df):
    mapping = {}
    for c in df.columns:
        lc = c.lower()
        if "samaccountname" in lc or lc in ["username", "user name", "account", "account name", "name", "userid", "user id"]:
            mapping.setdefault("username", c)
        if "display" in lc and "name" in lc:
            mapping.setdefault("display_name", c)
        if ("last" in lc and "log" in lc) or "lastlogon" in lc or "last login" in lc:
            mapping.setdefault("lastlogon", c)
        if "pwdlastset" in lc or "passwordlastset" in lc or "last password change" in lc or "password age" in lc:
            mapping.setdefault("pwdlastset", c)
        if "expiry" in lc or "expires" in lc or "expiration" in lc:
            mapping.setdefault("expiry", c)
        if "member" in lc or "group" in lc:
            mapping.setdefault("memberof", c)
        if lc in ["enabled", "status", "account status", "disabled"]:
            mapping.setdefault("enabled", c)
        if "ou" in lc or "organizational unit" in lc:
            mapping.setdefault("ou", c)
        if "description" in lc or "comment" in lc or "remarks" in lc:
            mapping.setdefault("description", c)
        if "role" in lc or "entitlement" in lc:
            mapping.setdefault("role", c)
        if "owner" in lc:
            mapping.setdefault("owner", c)
        if "spn" in lc or "serviceprincipalname" in lc:
            mapping.setdefault("spn", c)
        if "password never expires" in lc or "pwdneverexpires" in lc:
            mapping.setdefault("password_never_expires", c)
        if "interactive" in lc:
            mapping.setdefault("interactive", c)
        if "ticket" in lc or "request" in lc or "itsm" in lc:
            mapping.setdefault("ticket", c)
    return mapping

def midpoint_request(path_suffix):
    cfg = read_json(MIDPOINT_CONFIG, DEFAULT_MIDPOINT_CONFIG)
    base_url = cfg.get("base_url", "").rstrip("/")
    if not base_url or "example.com" in base_url:
        raise Exception("midPoint base URL not configured")
    url = base_url + path_suffix
    req = urllib.request.Request(url, method="GET")
    auth_type = cfg.get("auth_type", "basic")
    if auth_type == "bearer" and cfg.get("bearer_token"):
        req.add_header("Authorization", f"Bearer {cfg.get('bearer_token')}")
    elif auth_type == "basic" and cfg.get("username"):
        raw = f"{cfg.get('username')}:{cfg.get('password')}".encode("utf-8")
        b64 = base64.b64encode(raw).decode("ascii")
        req.add_header("Authorization", f"Basic {b64}")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return {"status_code": resp.status, "body": resp.read(6000).decode("utf-8", errors="ignore")}

def service_account_score(name, desc="", ou="", spn="", pwd_never="", interactive="", ticket=""):
    rules = read_json(SERVICE_RULES_FILE, DEFAULT_SERVICE_RULES)
    n = str(name or "").strip().lower()
    d = str(desc or "").strip().lower()
    o = str(ou or "").strip().lower()
    s = str(spn or "").strip().lower()
    pne = str(pwd_never or "").strip().lower()
    inter = str(interactive or "").strip().lower()
    t = str(ticket or "").strip().lower()

    score = 0
    reasons = []

    if n in [x.lower() for x in rules.get("exact_names", [])]:
        score += 5; reasons.append("exact-name-match")
    if n in [x.lower() for x in rules.get("single_word_suspects", [])]:
        score += 2; reasons.append("single-word-suspect")

    for x in rules.get("starts_with", []):
        if n.startswith(x.lower()):
            score += 3; reasons.append(f"starts-with:{x}")
    for x in rules.get("ends_with", []):
        if n.endswith(x.lower()):
            score += 3; reasons.append(f"ends-with:{x}")
    for x in rules.get("contains", []):
        xl = x.lower()
        if xl in n:
            score += 2; reasons.append(f"name-contains:{x}")
        if xl in d:
            score += 2; reasons.append(f"description-contains:{x}")
        if xl in o:
            score += 1; reasons.append(f"ou-contains:{x}")

    pieces = re.split(r'[_\.\-]+', n)
    for x in rules.get("contains", []):
        if x.lower() in pieces:
            score += 2; reasons.append(f"token-match:{x}")

    if s not in ("", "nan", "none"):
        score += 4; reasons.append("spn-present")
    if pne in ("true", "yes", "1", "y"):
        score += 2; reasons.append("password-never-expires")
    if inter in ("false", "no", "0", "n"):
        score += 2; reasons.append("non-interactive")
    if t not in ("", "nan", "none"):
        score += 1; reasons.append("itsm-ticket-present")

    for x in rules.get("ou_whitelist", []):
        if x.lower() and x.lower() in o:
            score += 2; reasons.append(f"ou-whitelist:{x}")
    for x in rules.get("ou_blacklist", []):
        if x.lower() and x.lower() in o:
            score -= 2; reasons.append(f"ou-blacklist:{x}")

    if score >= 8:
        confidence = "High"
    elif score >= 5:
        confidence = "Medium"
    elif score >= 3:
        confidence = "Low"
    else:
        confidence = "Very Low"

    return score, confidence, reasons

def aging_band(days):
    if days is None: return "Unknown"
    if days <= 30: return "0-30"
    if days <= 60: return "31-60"
    if days <= 90: return "61-90"
    if days <= 180: return "91-180"
    return "180+"

@app.route("/")
def index():
    data_files = sorted([p.name for p in DATA_DIR.iterdir() if p.is_file()])
    export_files = sorted([p.name for p in EXPORT_DIR.iterdir() if p.is_file()])
    false_pos = read_json(FALSE_POSITIVE_FILE, [])
    rem = read_json(REMEDIATION_FILE, [])
    charts = {
        "data_files": len(data_files),
        "export_files": len(export_files),
        "false_positives": len(false_pos),
        "open_remediation": sum(1 for x in rem if x.get("status","").lower() != "closed")
    }
    return render_template("index.html", charts=charts, data_files=data_files, export_files=export_files)

@app.route("/midpoint", methods=["GET", "POST"])
def midpoint_config():
    cfg = read_json(MIDPOINT_CONFIG, DEFAULT_MIDPOINT_CONFIG)
    connection_result = None
    api_preview = None
    if request.method == "POST":
        cfg = {
            "base_url": request.form.get("base_url","").strip(),
            "auth_type": request.form.get("auth_type","basic").strip(),
            "username": request.form.get("username","").strip(),
            "password": request.form.get("password","").strip(),
            "bearer_token": request.form.get("bearer_token","").strip(),
            "verify_ssl": request.form.get("verify_ssl") == "on",
            "users_endpoint": request.form.get("users_endpoint","/ws/rest/users").strip(),
            "roles_endpoint": request.form.get("roles_endpoint","/ws/rest/roles").strip(),
            "orgs_endpoint": request.form.get("orgs_endpoint","/ws/rest/orgs").strip(),
            "tasks_endpoint": request.form.get("tasks_endpoint","/ws/rest/tasks").strip()
        }
        write_json(MIDPOINT_CONFIG, cfg)
        flash("midPoint configuration saved.", "success")
        return redirect(url_for("midpoint_config"))
    return render_template("midpoint.html", config=cfg, connection_result=connection_result, api_preview=api_preview)

@app.route("/midpoint/test")
def midpoint_test():
    cfg = read_json(MIDPOINT_CONFIG, DEFAULT_MIDPOINT_CONFIG)
    try:
        result = midpoint_request(cfg.get("users_endpoint","/ws/rest/users"))
        return render_template("midpoint.html", config=cfg, connection_result=result, api_preview=None)
    except Exception as e:
        return render_template("midpoint.html", config=cfg, connection_result={"error": str(e)}, api_preview=None)

@app.route("/midpoint/action/<name>")
def midpoint_action(name):
    cfg = read_json(MIDPOINT_CONFIG, DEFAULT_MIDPOINT_CONFIG)
    endpoint_map = {
        "users": cfg.get("users_endpoint","/ws/rest/users"),
        "roles": cfg.get("roles_endpoint","/ws/rest/roles"),
        "orgs": cfg.get("orgs_endpoint","/ws/rest/orgs"),
        "tasks": cfg.get("tasks_endpoint","/ws/rest/tasks")
    }
    try:
        preview = midpoint_request(endpoint_map.get(name, cfg.get("users_endpoint","/ws/rest/users")))
    except Exception as e:
        preview = {"error": str(e)}
    return render_template("midpoint.html", config=cfg, connection_result=None, api_preview=preview)

@app.route("/ad", methods=["GET", "POST"])
def ad_analysis():
    summary = None; preview = []; sheet_names = []; selected_file = None; selected_sheet = None
    if request.method == "POST":
        upload = request.files.get("file")
        selected_file = request.form.get("selected_file","").strip()
        selected_sheet = request.form.get("selected_sheet","").strip()
        if upload and upload.filename:
            target = DATA_DIR / f"ad_upload_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{upload.filename}"
            upload.save(target); flash(f"AD file uploaded: {target.name}", "success"); return redirect(url_for("ad_analysis"))
        if selected_file:
            target = DATA_DIR / selected_file
            books = load_workbook_sheets(target)
            sheet_names = list(books.keys())
            if not selected_sheet: selected_sheet = sheet_names[0]
            df = books[selected_sheet]
            mapping = detect_columns(df)
            rows = []; now = pd.Timestamp.now()
            for _, row in df.iterrows():
                username = str(row.get(mapping.get("username",""), "")).strip()
                desc = str(row.get(mapping.get("description",""), "")).strip()
                ou = str(row.get(mapping.get("ou",""), "")).strip()
                memberof = str(row.get(mapping.get("memberof",""), "")).strip()
                enabled_raw = str(row.get(mapping.get("enabled",""), "")).strip()
                spn = str(row.get(mapping.get("spn",""), "")).strip()
                pne = str(row.get(mapping.get("password_never_expires",""), "")).strip()
                inter = str(row.get(mapping.get("interactive",""), "")).strip()
                ticket = str(row.get(mapping.get("ticket",""), "")).strip()
                lastlogon = parse_any_date(row.get(mapping.get("lastlogon",""))) if mapping.get("lastlogon") else None
                pwdlastset = parse_any_date(row.get(mapping.get("pwdlastset",""))) if mapping.get("pwdlastset") else None
                expiry = parse_any_date(row.get(mapping.get("expiry",""))) if mapping.get("expiry") else None
                dormant_days = int((now - lastlogon).days) if lastlogon is not None and pd.notna(lastlogon) else None
                pwd_days = int((now - pwdlastset).days) if pwdlastset is not None and pd.notna(pwdlastset) else None
                expiry_days = int((expiry - now).days) if expiry is not None and pd.notna(expiry) else None
                score, confidence, reasons = service_account_score(username, desc, ou, spn, pne, inter, ticket)
                service_flag = score >= 5
                enabled_lower = enabled_raw.lower()
                is_disabled = enabled_lower in ("false", "disabled", "no", "0")
                interactive_hint = "Non-Interactive" if inter.lower() in ("false","no","0","n") else ("Interactive" if inter.lower() in ("true","yes","1","y") else "Unknown")
                rows.append({
                    "username": username,
                    "service_account": service_flag,
                    "service_score": score,
                    "confidence": confidence,
                    "reasons": "; ".join(reasons),
                    "spn_present": spn not in ("", "nan", "none"),
                    "password_never_expires": pne,
                    "status": "Disabled" if is_disabled else "Active",
                    "interactive_indicator": interactive_hint,
                    "dormant_band": aging_band(dormant_days),
                    "password_age_band": aging_band(pwd_days),
                    "expiry_band": aging_band(abs(expiry_days)) if expiry_days is not None else "Unknown",
                    "ticket": ticket,
                    "ou": ou,
                    "memberof": memberof
                })
            res_df = pd.DataFrame(rows)
            export_file = f"ad_v3_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
            res_df.to_excel(EXPORT_DIR / export_file, index=False)
            summary = {
                "sheet_used": selected_sheet,
                "total_accounts": int(len(res_df)),
                "service_accounts": int(res_df["service_account"].sum()),
                "high_confidence_service": int((res_df["confidence"] == "High").sum()),
                "spn_present": int(res_df["spn_present"].sum()),
                "active_accounts": int((res_df["status"] == "Active").sum()),
                "disabled_accounts": int((res_df["status"] == "Disabled").sum()),
                "export_file": export_file
            }
            preview = rows[:150]
    data_files = sorted([p.name for p in DATA_DIR.iterdir() if p.is_file() and p.name.startswith("ad_upload_")])
    if selected_file and (DATA_DIR / selected_file).exists():
        sheet_names = list(load_workbook_sheets(DATA_DIR / selected_file).keys())
    return render_template("ad.html", data_files=data_files, summary=summary, preview=preview, sheet_names=sheet_names, selected_sheet=selected_sheet)

@app.route("/applications", methods=["GET", "POST"])
def applications():
    summary = None; preview = []; role_to_user = []; user_to_role = []; sheet_names = []; selected_file = None; selected_sheet = None
    rules = read_json(SOD_RULES_FILE, DEFAULT_SOD_RULES)
    if request.method == "POST":
        upload = request.files.get("file")
        selected_file = request.form.get("selected_file","").strip()
        selected_sheet = request.form.get("selected_sheet","").strip()
        if upload and upload.filename:
            target = DATA_DIR / f"app_upload_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{upload.filename}"
            upload.save(target); flash(f"Application file uploaded: {target.name}", "success"); return redirect(url_for("applications"))
        if selected_file:
            target = DATA_DIR / selected_file
            books = load_workbook_sheets(target)
            sheet_names = list(books.keys())
            if not selected_sheet: selected_sheet = sheet_names[0]
            df = books[selected_sheet]
            mapping = detect_columns(df)
            user_col = mapping.get("username"); role_col = mapping.get("role")
            if not user_col or not role_col:
                flash("Could not detect user/role columns.", "danger")
                return redirect(url_for("applications"))
            sod_conflicts = []
            grouped = df.groupby(user_col)[role_col].apply(lambda x: [str(i) for i in x.tolist()]).to_dict()
            reverse = df.groupby(role_col)[user_col].apply(lambda x: [str(i) for i in x.tolist()]).to_dict()
            for user, roles in grouped.items():
                role_text = " | ".join(r.lower() for r in roles)
                user_to_role.append({"user": user, "roles_count": len(roles), "roles": ", ".join(roles[:20])})
                for rule in rules:
                    if rule.get("left_contains","").lower() in role_text and rule.get("right_contains","").lower() in role_text:
                        sod_conflicts.append({"user": user, "conflict": rule.get("rule_name"), "risk": rule.get("risk","Medium")})
            for role, users in reverse.items():
                role_to_user.append({"role": role, "users_count": len(users), "users": ", ".join(users[:20])})
            export_file = f"app_v3_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
            with pd.ExcelWriter(EXPORT_DIR / export_file) as writer:
                pd.DataFrame(sod_conflicts).to_excel(writer, sheet_name="SoD Conflicts", index=False)
                pd.DataFrame(user_to_role).to_excel(writer, sheet_name="User to Role", index=False)
                pd.DataFrame(role_to_user).to_excel(writer, sheet_name="Role to User", index=False)
            summary = {"sheet_used": selected_sheet, "records": int(len(df)), "users": int(df[user_col].nunique()), "roles": int(df[role_col].nunique()), "sod_conflicts": int(len(sod_conflicts)), "export_file": export_file}
            preview = sod_conflicts[:100]; user_to_role = user_to_role[:100]; role_to_user = role_to_user[:100]
    data_files = sorted([p.name for p in DATA_DIR.iterdir() if p.is_file() and p.name.startswith("app_upload_")])
    if selected_file and (DATA_DIR / selected_file).exists():
        sheet_names = list(load_workbook_sheets(DATA_DIR / selected_file).keys())
    return render_template("applications.html", data_files=data_files, summary=summary, preview=preview, user_to_role=user_to_role, role_to_user=role_to_user, sheet_names=sheet_names, selected_sheet=selected_sheet)

@app.route("/service-rules", methods=["GET", "POST"])
def service_rules():
    rules = read_json(SERVICE_RULES_FILE, DEFAULT_SERVICE_RULES)
    if request.method == "POST":
        rules = {
            "exact_names": [x.strip() for x in request.form.get("exact_names","").split(",") if x.strip()],
            "contains": [x.strip() for x in request.form.get("contains","").split(",") if x.strip()],
            "starts_with": [x.strip() for x in request.form.get("starts_with","").split(",") if x.strip()],
            "ends_with": [x.strip() for x in request.form.get("ends_with","").split(",") if x.strip()],
            "single_word_suspects": [x.strip() for x in request.form.get("single_word_suspects","").split(",") if x.strip()],
            "ou_whitelist": [x.strip() for x in request.form.get("ou_whitelist","").split(",") if x.strip()],
            "ou_blacklist": [x.strip() for x in request.form.get("ou_blacklist","").split(",") if x.strip()],
            "interactive_keywords": [x.strip() for x in request.form.get("interactive_keywords","").split(",") if x.strip()],
            "non_interactive_keywords": [x.strip() for x in request.form.get("non_interactive_keywords","").split(",") if x.strip()],
        }
        write_json(SERVICE_RULES_FILE, rules); flash("Service rules updated.", "success"); return redirect(url_for("service_rules"))
    return render_template("service_rules.html", rules=rules)

@app.route("/false-positives", methods=["GET", "POST"])
def false_positives():
    items = read_json(FALSE_POSITIVE_FILE, [])
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            items.append({
                "username": request.form.get("username","").strip(),
                "reason": request.form.get("reason","").strip(),
                "reviewed_by": request.form.get("reviewed_by","").strip(),
                "date": request.form.get("date","").strip()
            })
            write_json(FALSE_POSITIVE_FILE, items)
            flash("False positive review item added.", "success")
            return redirect(url_for("false_positives"))
        if action == "delete":
            idx = int(request.form.get("index"))
            if 0 <= idx < len(items):
                items.pop(idx); write_json(FALSE_POSITIVE_FILE, items); flash("False positive item deleted.", "success")
            return redirect(url_for("false_positives"))
    return render_template("false_positives.html", items=items)

@app.route("/remediation", methods=["GET", "POST"])
def remediation():
    items = read_json(REMEDIATION_FILE, [])
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            items.append({
                "title": request.form.get("title","").strip(),
                "owner": request.form.get("owner","").strip(),
                "status": request.form.get("status","Open").strip(),
                "due_date": request.form.get("due_date","").strip(),
                "notes": request.form.get("notes","").strip()
            })
            write_json(REMEDIATION_FILE, items); flash("Remediation item added.", "success"); return redirect(url_for("remediation"))
        if action == "delete":
            idx = int(request.form.get("index"))
            if 0 <= idx < len(items):
                items.pop(idx); write_json(REMEDIATION_FILE, items); flash("Remediation item deleted.", "success")
            return redirect(url_for("remediation"))
    return render_template("remediation.html", items=items)

@app.route("/sod", methods=["GET", "POST"])
def sod():
    rules = read_json(SOD_RULES_FILE, DEFAULT_SOD_RULES)
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            rules.append({"rule_name": request.form.get("rule_name","").strip(), "left_contains": request.form.get("left_contains","").strip(), "right_contains": request.form.get("right_contains","").strip(), "risk": request.form.get("risk","Medium").strip()})
            write_json(SOD_RULES_FILE, rules); flash("SoD rule added.", "success"); return redirect(url_for("sod"))
        if action == "delete":
            idx = int(request.form.get("index"))
            if 0 <= idx < len(rules):
                rules.pop(idx); write_json(SOD_RULES_FILE, rules); flash("SoD rule deleted.", "success")
            return redirect(url_for("sod"))
    return render_template("sod.html", rules=rules)

@app.route("/exports")
def exports():
    export_files = sorted([p.name for p in EXPORT_DIR.iterdir() if p.is_file()])
    return render_template("exports.html", export_files=export_files)

@app.route("/download/<path:filename>")
def download(filename):
    return send_from_directory(EXPORT_DIR, filename, as_attachment=True)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8010, debug=True)
