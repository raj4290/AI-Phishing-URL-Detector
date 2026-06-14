import tkinter as tk
from tkinter import ttk, messagebox
import re
import threading
import socket
import ssl
import json
import urllib.request
import urllib.parse
from datetime import datetime

# ─── Global state ───────────────────────────────────────────────────────────
total_scans = 0
high_risk   = 0
medium_risk = 0
low_risk    = 0
VT_API_KEY  = ""
scan_history = []

# ════════════════════════════════════════════════════════════════════════════
#  CORE HEURISTIC SCANNER
# ════════════════════════════════════════════════════════════════════════════
def scan_url(url):
    score   = 0
    reasons = []

    if len(url) > 100:
        score += 30
        reasons.append("Extremely long URL detected")
    elif len(url) > 50:
        score += 20
        reasons.append("Long URL detected")

    if "@" in url:
        score += 30
        reasons.append("@ symbol detected")

    suspicious_words = [
        "login", "verify", "secure", "bank", "update",
        "password", "signin", "confirm", "account", "suspended"
    ]
    for word in suspicious_words:
        if word in url.lower():
            score += 10
            reasons.append(f"Suspicious keyword: '{word}'")

    shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"]
    for s in shorteners:
        if s in url.lower():
            score += 20
            reasons.append(f"URL shortener detected: {s}")

    if re.search(r"https?://\d+\.\d+\.\d+\.\d+", url):
        score += 25
        reasons.append("IP address used instead of domain")

    fake_domains = ["g00gle", "faceb00k", "paypa1", "micr0soft", "amaz0n"]
    for d in fake_domains:
        if d in url.lower():
            score += 30
            reasons.append(f"Lookalike brand domain: '{d}'")

    if url.count("-") >= 3:
        score += 15
        reasons.append("Too many hyphens in URL")

    bad_tlds = [".xyz", ".top", ".click", ".ru", ".tk", ".pw", ".ml"]
    for tld in bad_tlds:
        if tld in url.lower():
            score += 20
            reasons.append(f"Suspicious TLD: {tld}")

    if url.count(".") >= 4:
        score += 15
        reasons.append("Too many subdomains detected")

    if not url.startswith("https://"):
        score += 15
        reasons.append("Not using HTTPS")

    bad_extensions = [".exe", ".scr", ".bat", ".cmd", ".vbs", ".ps1"]
    for ext in bad_extensions:
        if ext in url.lower():
            score += 25
            reasons.append(f"Dangerous file extension: {ext}")

    return min(score, 120), reasons


# ════════════════════════════════════════════════════════════════════════════
#  1. VIRUSTOTAL API INTEGRATION
# ════════════════════════════════════════════════════════════════════════════
def check_virustotal(url):
    """Submit URL to VirusTotal and return (malicious, suspicious, harmless, error)."""
    if not VT_API_KEY:
        return None, None, None, "No API key set — open Settings to add one."

    try:
        # Submit URL
        submit_data = urllib.parse.urlencode({"url": url}).encode()
        req = urllib.request.Request(
            "https://www.virustotal.com/api/v3/urls",
            data=submit_data,
            headers={"x-apikey": VT_API_KEY, "Content-Type": "application/x-www-form-urlencoded"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            submit_resp = json.loads(r.read())

        analysis_id = submit_resp.get("data", {}).get("id")
        if not analysis_id:
            return None, None, None, "No analysis ID returned."

        # Wait a moment then fetch results
        import time; time.sleep(4)

        req2 = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers={"x-apikey": VT_API_KEY}
        )
        with urllib.request.urlopen(req2, timeout=10) as r:
            result = json.loads(r.read())

        stats = result.get("data", {}).get("attributes", {}).get("stats", {})
        return stats.get("malicious", 0), stats.get("suspicious", 0), stats.get("harmless", 0), None

    except Exception as e:
        return None, None, None, f"VT Error: {e}"


# ════════════════════════════════════════════════════════════════════════════
#  2. DOMAIN AGE CHECKER
# ════════════════════════════════════════════════════════════════════════════
def check_domain_age(url):
    """Return (age_days, created_str, error) using a free WHOIS API."""
    try:
        domain = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]
        # Remove www prefix
        if domain.startswith("www."):
            domain = domain[4:]

        api_url = f"https://api.domainsdb.info/v1/domains/search?domain={urllib.parse.quote(domain)}&limit=1"
        req = urllib.request.Request(api_url, headers={"User-Agent": "PhishDetector/1.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read())

        domains = data.get("domains", [])
        if domains and domains[0].get("create_date"):
            created_str = domains[0]["create_date"][:10]
            created_dt  = datetime.strptime(created_str, "%Y-%m-%d")
            age_days    = (datetime.now() - created_dt).days
            return age_days, created_str, None

        return None, None, "Domain not found in database"

    except Exception as e:
        return None, None, f"WHOIS Error: {e}"


# ════════════════════════════════════════════════════════════════════════════
#  3. SSL CERTIFICATE CHECKER
# ════════════════════════════════════════════════════════════════════════════
def check_ssl(url):
    """Return dict with ssl_valid, expiry, issuer, error."""
    if not url.startswith("https://"):
        return {"ssl_valid": False, "error": "Not an HTTPS URL — no SSL to check."}

    try:
        domain = re.sub(r"^https://", "", url).split("/")[0].split(":")[0]
        ctx    = ssl.create_default_context()
        conn   = ctx.wrap_socket(
            socket.create_connection((domain, 443), timeout=8),
            server_hostname=domain
        )
        cert   = conn.getpeercert()
        conn.close()

        # Parse expiry
        not_after  = cert.get("notAfter", "")
        expiry_dt  = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z") if not_after else None
        days_left  = (expiry_dt - datetime.utcnow()).days if expiry_dt else None

        # Issuer
        issuer_raw = dict(x[0] for x in cert.get("issuer", []))
        issuer     = issuer_raw.get("organizationName", "Unknown")

        return {
            "ssl_valid": True,
            "expiry":    expiry_dt.strftime("%Y-%m-%d") if expiry_dt else "Unknown",
            "days_left": days_left,
            "issuer":    issuer,
            "error":     None
        }

    except ssl.SSLCertVerificationError as e:
        return {"ssl_valid": False, "error": f"Certificate verification failed: {e}"}
    except Exception as e:
        return {"ssl_valid": False, "error": f"SSL check failed: {e}"}


# ════════════════════════════════════════════════════════════════════════════
#  UI HELPERS
# ════════════════════════════════════════════════════════════════════════════
def risk_label(score):
    if score >= 50:
        return "HIGH 🔴", "C"
    if score >= 20:
        return "MEDIUM 🟡", "B"
    return "LOW 🟢", "A"


def write(text, tag=None):
    output.config(state=tk.NORMAL)
    if tag:
        output.insert(tk.END, text, tag)
    else:
        output.insert(tk.END, text)
    output.config(state=tk.DISABLED)


def clear_output():
    output.config(state=tk.NORMAL)
    output.delete("1.0", tk.END)
    output.config(state=tk.DISABLED)


def show_stats():
    clear_output()
    write("=== SCANNER STATISTICS ===\n\n", "header")
    write(f"Total Scans : {total_scans}\n")
    write(f"High Risk   : {high_risk}\n",   "high")
    write(f"Medium Risk : {medium_risk}\n", "medium")
    write(f"Low Risk    : {low_risk}\n",    "low")
    if total_scans > 0:
        rate = round((high_risk / total_scans) * 100, 2)
        write(f"\nThreat Detection Rate : {rate}%\n")
    write("\n--- Recent History ---\n\n", "header")
    for entry in scan_history[-10:][::-1]:
        write(f"{entry}\n")


# ════════════════════════════════════════════════════════════════════════════
#  SINGLE SCAN  (runs checks in background thread)
# ════════════════════════════════════════════════════════════════════════════
def scan():
    url = entry.get().strip()
    if not url:
        messagebox.showwarning("Input needed", "Please enter a URL to scan.")
        return
    clear_output()
    write(f"Scanning: {url}\n\n", "header")
    scan_btn.config(state=tk.DISABLED, text="Scanning…")
    threading.Thread(target=_run_scan, args=(url,), daemon=True).start()


def _run_scan(url):
    global total_scans, high_risk, medium_risk, low_risk

    score, reasons = scan_url(url)
    risk, rating   = risk_label(score)

    total_scans += 1
    if score >= 50:  high_risk   += 1
    elif score >= 20: medium_risk += 1
    else:             low_risk    += 1

    # ── Display heuristic results ──────────────────────────────────────────
    root.after(0, lambda: _display_heuristic(url, score, risk, rating, reasons))

    # ── SSL ───────────────────────────────────────────────────────────────
    ssl_result = check_ssl(url)
    root.after(0, lambda: _display_ssl(ssl_result))

    # ── Domain Age ────────────────────────────────────────────────────────
    age_days, created, age_err = check_domain_age(url)
    root.after(0, lambda: _display_domain_age(age_days, created, age_err))

    # ── VirusTotal ────────────────────────────────────────────────────────
    root.after(0, lambda: write("\n[4] VirusTotal Check\n", "section"))
    root.after(0, lambda: write("    Submitting to VirusTotal (may take ~5 s)…\n"))
    mal, sus, harm, vt_err = check_virustotal(url)
    root.after(0, lambda: _display_vt(mal, sus, harm, vt_err))

    # ── History & button re-enable ────────────────────────────────────────
    scan_history.append(f"{url} | Score:{score} | {risk}")
    with open("history.txt", "a") as f:
        f.write(f"{url} | Score: {score} | {risk} | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    root.after(0, lambda: scan_btn.config(state=tk.NORMAL, text="Scan URL"))


def _display_heuristic(url, score, risk, rating, reasons):
    write("══ HEURISTIC ANALYSIS ════════════════════════════\n", "section")
    write(f"  Risk Score    : {score}/120\n")
    write(f"  Risk Level    : {risk}\n")
    write(f"  Rating        : {rating}\n")
    write(f"  URL Length    : {len(url)}\n")
    write(f"  Scan Time     : {datetime.now().strftime('%H:%M:%S')}\n\n")

    if score >= 100:
        meter_tag = "high"
        meter = "  ████████████████████ CRITICAL (100%)\n"
    elif score >= 70:
        meter_tag = "high"
        meter = "  ███████████████░░░░░ HIGH     (75%)\n"
    elif score >= 40:
        meter_tag = "medium"
        meter = "  ██████████░░░░░░░░░░ MEDIUM   (50%)\n"
    else:
        meter_tag = "low"
        meter = "  ████░░░░░░░░░░░░░░░░ LOW      (20%)\n"

    write(meter, meter_tag)

    if reasons:
        write("\n  ⚠ Flags:\n", "section")
        for r in reasons:
            write(f"    • {r}\n")

    write("\n")


def _display_ssl(res):
    write("[2] SSL Certificate Check\n", "section")
    if res.get("ssl_valid"):
        write(f"    ✔ Valid SSL certificate\n", "low")
        write(f"    Issuer    : {res['issuer']}\n")
        write(f"    Expires   : {res['expiry']}")
        days = res.get("days_left")
        if days is not None:
            tag = "low" if days > 30 else "high"
            write(f"  ({days} days left)\n", tag)
        else:
            write("\n")
    else:
        write(f"    ✘ {res.get('error','SSL check failed')}\n", "high")
    write("\n")


def _display_domain_age(age_days, created, err):
    write("[3] Domain Age Check\n", "section")
    if err:
        write(f"    ⚠ {err}\n", "medium")
    elif age_days is not None:
        tag = "high" if age_days < 30 else ("medium" if age_days < 180 else "low")
        write(f"    Created   : {created}\n")
        write(f"    Age       : {age_days} days", tag)
        if age_days < 30:
            write("  ← Very new domain, HIGH RISK\n", "high")
        elif age_days < 180:
            write("  ← Fairly new domain\n", "medium")
        else:
            write("  ← Established domain\n", "low")
    write("\n")


def _display_vt(mal, sus, harm, err):
    if err:
        write(f"    ⚠ {err}\n\n", "medium")
        return
    if mal > 0:
        write(f"    🚨 {mal} engine(s) flagged as MALICIOUS\n", "high")
    if sus > 0:
        write(f"    ⚠  {sus} engine(s) flagged as SUSPICIOUS\n", "medium")
    if mal == 0 and sus == 0:
        write(f"    ✔ Clean — {harm} engines reported safe\n", "low")
    write(f"    (harmless: {harm}  |  malicious: {mal}  |  suspicious: {sus})\n\n")


# ════════════════════════════════════════════════════════════════════════════
#  MULTI-URL SCANNER
# ════════════════════════════════════════════════════════════════════════════
def open_multi_window():
    win = tk.Toplevel(root)
    win.title("Multi-URL Scanner")
    win.geometry("700x520")
    win.configure(bg="black")

    tk.Label(win, text="Multi-URL Scanner", bg="black", fg="lime",
             font=("Courier", 14, "bold")).pack(pady=8)

    frame = tk.Frame(win, bg="black")
    frame.pack(fill=tk.X, padx=10)

    url_entry = tk.Entry(frame, width=60, bg="black", fg="lime", insertbackground="lime")
    url_entry.pack(side=tk.LEFT, padx=(0, 6))

    url_list = []

    multi_out = tk.Text(win, height=22, width=85, bg="black", fg="lime",
                        insertbackground="lime", state=tk.DISABLED)

    def add_url():
        u = url_entry.get().strip()
        if u and u not in url_list:
            url_list.append(u)
            url_entry.delete(0, tk.END)
            refresh_list()

    def refresh_list():
        multi_out.config(state=tk.NORMAL)
        multi_out.delete("1.0", tk.END)
        multi_out.insert(tk.END, "URLs queued:\n")
        for i, u in enumerate(url_list, 1):
            multi_out.insert(tk.END, f"  {i}. {u}\n")
        multi_out.config(state=tk.DISABLED)

    def run_all():
        if not url_list:
            messagebox.showwarning("Empty", "Add at least one URL.", parent=win)
            return
        scan_all_btn.config(state=tk.DISABLED, text="Scanning…")
        threading.Thread(target=_multi_scan_worker, args=(list(url_list),), daemon=True).start()

    def _multi_scan_worker(urls):
        multi_out.config(state=tk.NORMAL)
        multi_out.delete("1.0", tk.END)
        for url in urls:
            multi_out.insert(tk.END, f"\n{'─'*60}\nURL: {url}\n")
            score, reasons = scan_url(url)
            risk, _ = risk_label(score)
            multi_out.insert(tk.END, f"Score: {score}/120   Risk: {risk}\n")
            ssl_r = check_ssl(url)
            if ssl_r.get("ssl_valid"):
                multi_out.insert(tk.END, f"SSL  : ✔ Valid — expires {ssl_r['expiry']} ({ssl_r.get('days_left','?')}d left)\n")
            else:
                multi_out.insert(tk.END, f"SSL  : ✘ {ssl_r.get('error','Failed')}\n")
            age, created, aerr = check_domain_age(url)
            if aerr:
                multi_out.insert(tk.END, f"Age  : {aerr}\n")
            else:
                multi_out.insert(tk.END, f"Age  : {age} days (created {created})\n")
            if reasons:
                multi_out.insert(tk.END, "Flags:\n")
                for r in reasons:
                    multi_out.insert(tk.END, f"  • {r}\n")
        multi_out.config(state=tk.DISABLED)
        win.after(0, lambda: scan_all_btn.config(state=tk.NORMAL, text="Scan All"))

    tk.Button(frame, text="Add URL", command=add_url).pack(side=tk.LEFT)
    url_entry.bind("<Return>", lambda e: add_url())

    scan_all_btn = tk.Button(win, text="Scan All", command=run_all,
                             bg="black", fg="lime", font=("Courier", 10, "bold"))
    scan_all_btn.pack(pady=6)
    multi_out.pack(padx=10, pady=4)


# ════════════════════════════════════════════════════════════════════════════
#  SETTINGS WINDOW  (VirusTotal API key)
# ════════════════════════════════════════════════════════════════════════════
def open_settings():
    win = tk.Toplevel(root)
    win.title("Settings")
    win.geometry("460x180")
    win.configure(bg="black")

    tk.Label(win, text="VirusTotal API Key", bg="black", fg="lime",
             font=("Courier", 12, "bold")).pack(pady=(12, 4))
    tk.Label(win, text="Get a free key at virustotal.com/gui/my-apikey",
             bg="black", fg="gray", font=("Courier", 9)).pack()

    key_var = tk.StringVar(value=VT_API_KEY)
    key_entry = tk.Entry(win, textvariable=key_var, width=48, show="*",
                         bg="black", fg="lime", insertbackground="lime")
    key_entry.pack(pady=8)

    status_lbl = tk.Label(win, text="", bg="black", fg="gray", font=("Courier", 9))
    status_lbl.pack()

    def save():
        global VT_API_KEY
        VT_API_KEY = key_var.get().strip()
        status_lbl.config(text="✔ API key saved for this session.", fg="lime")

    tk.Button(win, text="Save Key", command=save).pack(pady=4)


def show_history():
    clear_output()
    try:
        with open("history.txt", "r") as f:
            content = f.read()
        write(content if content else "No history yet.\n")
    except FileNotFoundError:
        write("No history file found.\n")


def export_report():
    url = entry.get().strip()
    if not url:
        messagebox.showwarning("Input needed", "Enter a URL first.")
        return
    score, reasons = scan_url(url)
    risk, rating = risk_label(score)
    ssl_r   = check_ssl(url)
    age, created, aerr = check_domain_age(url)
    with open("report.txt", "w") as f:
        f.write(f"Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        f.write(f"URL        : {url}\n")
        f.write(f"Risk Score : {score}/120\n")
        f.write(f"Risk Level : {risk}\n")
        f.write(f"Rating     : {rating}\n\n")
        f.write("── SSL ──────────────────────────────\n")
        if ssl_r.get("ssl_valid"):
            f.write(f"Valid | Issuer: {ssl_r['issuer']} | Expires: {ssl_r['expiry']}\n")
        else:
            f.write(f"INVALID: {ssl_r.get('error')}\n")
        f.write("\n── Domain Age ───────────────────────\n")
        f.write(f"{age} days (created {created})\n" if not aerr else f"{aerr}\n")
        f.write("\n── Heuristic Flags ──────────────────\n")
        for r in reasons:
            f.write(f"• {r}\n")
    messagebox.showinfo("Exported", "Report saved to report.txt")


def clear_all():
    entry.delete(0, tk.END)
    clear_output()


# ════════════════════════════════════════════════════════════════════════════
#  BUILD UI
# ════════════════════════════════════════════════════════════════════════════
root = tk.Tk()
root.title("AI Phishing URL Detector v5.0")
root.geometry("920x640")
root.configure(bg="black")

tk.Label(root, text="⚡ AI PHISHING URL DETECTOR v5.0 ⚡",
         bg="black", fg="lime", font=("Courier", 18, "bold")).pack(pady=10)

entry = tk.Entry(root, width=65, bg="black", fg="lime", insertbackground="lime")
entry.pack(pady=6)
entry.bind("<Return>", lambda e: scan())

# Button row 1
btn_row1 = tk.Frame(root, bg="black")
btn_row1.pack(pady=2)
scan_btn = tk.Button(btn_row1, text="Scan URL",      command=scan,             width=14)
tk.Button(btn_row1, text="Multi-URL",                command=open_multi_window, width=14).pack(side=tk.LEFT, padx=3)
scan_btn.pack(side=tk.LEFT, padx=3)
tk.Button(btn_row1, text="Settings (API)",           command=open_settings,    width=14).pack(side=tk.LEFT, padx=3)

# Button row 2
btn_row2 = tk.Frame(root, bg="black")
btn_row2.pack(pady=2)
tk.Button(btn_row2, text="Clear",         command=clear_all,    width=14).pack(side=tk.LEFT, padx=3)
tk.Button(btn_row2, text="View History",  command=show_history, width=14).pack(side=tk.LEFT, padx=3)
tk.Button(btn_row2, text="Export Report", command=export_report,width=14).pack(side=tk.LEFT, padx=3)
tk.Button(btn_row2, text="Statistics",    command=show_stats,   width=14).pack(side=tk.LEFT, padx=3)

# Output area
output = tk.Text(root, height=24, width=100, bg="black", fg="lime",
                 insertbackground="lime", state=tk.DISABLED,
                 font=("Courier", 10))
output.pack(pady=8, padx=10)

# Colour tags
output.tag_config("header",  foreground="#00FF00", font=("Courier", 10, "bold"))
output.tag_config("section", foreground="#00CFFF", font=("Courier", 10, "bold"))
output.tag_config("high",    foreground="#FF4444")
output.tag_config("medium",  foreground="#FFB347")
output.tag_config("low",     foreground="#66FF66")

root.mainloop()