import hashlib
import hmac
import math
import os
import secrets
import sqlite3
from datetime import datetime

import pandas as pd
import plotly.express as px
import streamlit as st

from smart_hospital_simulation import (
    DEPARTMENTS, hourly_cost, run_single_simulation,
    run_replications_crn, optimize_staffing,
)

DB_PATH = os.getenv("HOSPITAL_DB_PATH", "hospital_users.db")
PBKDF2_ROUNDS = 240_000

st.set_page_config(
    page_title="Smart Hospital | Simulation Center",
    page_icon="🏥",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
.stApp { background:#f4f7fa; color:#15283d; }
.block-container { max-width:1450px; padding-top:1.4rem; }
[data-testid="stSidebar"] { background:#102b43; }
[data-testid="stSidebar"] * { color:#eef7fb !important; }
.hero { background:linear-gradient(115deg,#102b43,#075e66 65%,#0c8580);
 padding:25px 28px;border-radius:16px;color:white;margin-bottom:18px; }
.hero h1 { color:white;margin:0;font-size:2rem; }
.hero p { color:#d9f0ef;margin:7px 0 0; }
[data-testid="stMetric"] { background:white;border:1px solid #e5edf2;
 padding:13px 15px;border-radius:12px; }
</style>
""", unsafe_allow_html=True)


# -------------------------- Authentication & storage -------------------------
def db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        salt BLOB NOT NULL,
        password_hash BLOB NOT NULL,
        created_at TEXT NOT NULL
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS simulation_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        run_type TEXT NOT NULL,
        settings TEXT NOT NULL,
        metrics TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )""")
    conn.commit()
    return conn


def password_digest(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)


def register_user(username: str, password: str):
    username = username.strip()
    if len(username) < 3 or len(username) > 40:
        return False, "اسم المستخدم لازم يكون من 3 إلى 40 حرف."
    if len(password) < 8:
        return False, "كلمة المرور لازم تكون 8 أحرف على الأقل."
    salt = secrets.token_bytes(16)
    digest = password_digest(password, salt)
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO users(username,salt,password_hash,created_at) VALUES(?,?,?,?)",
                (username, salt, digest, datetime.now().isoformat(timespec="seconds")),
            )
        return True, "تم إنشاء الحساب. سجّل الدخول الآن."
    except sqlite3.IntegrityError:
        return False, "اسم المستخدم مستخدم بالفعل."


def authenticate(username: str, password: str):
    with db() as conn:
        row = conn.execute(
            "SELECT id,salt,password_hash FROM users WHERE username=?",
            (username.strip(),),
        ).fetchone()
    if not row:
        return None
    user_id, salt, stored = row
    candidate = password_digest(password, salt)
    return user_id if hmac.compare_digest(candidate, stored) else None


def save_history(run_type, settings, metrics):
    import json
    with db() as conn:
        conn.execute(
            "INSERT INTO simulation_history(user_id,created_at,run_type,settings,metrics) VALUES(?,?,?,?,?)",
            (st.session_state["user_id"], datetime.now().isoformat(timespec="seconds"),
             run_type, json.dumps(settings, ensure_ascii=False, default=str),
             json.dumps(metrics, ensure_ascii=False, default=str)),
        )


def get_history():
    with db() as conn:
        rows = conn.execute(
            """SELECT created_at,run_type,settings,metrics
               FROM simulation_history WHERE user_id=? ORDER BY id DESC LIMIT 100""",
            (st.session_state["user_id"],),
        ).fetchall()
    records = []
    import json
    for created, kind, settings, metrics in rows:
        m = json.loads(metrics)
        records.append({
            "Date": created.replace("T", " "),
            "Run": kind,
            "Average wait (min)": m.get("avg_wait"),
            "ER wait (min)": m.get("er_wait"),
            "Throughput (/hr)": m.get("throughput"),
            "Abandonment (%)": m.get("abandon_pct"),
            "Cost ($/hr)": m.get("cost"),
        })
    return pd.DataFrame(records)


if "user_id" not in st.session_state:
    st.session_state.user_id = None
if "username" not in st.session_state:
    st.session_state.username = None

if st.session_state.user_id is None:
    st.markdown('<div class="hero"><h1>🏥 Smart Hospital Queue Management</h1>'
                '<p>Secure access · Patient flow simulation · Queue performance</p></div>',
                unsafe_allow_html=True)
    login_tab, register_tab = st.tabs(["Login", "Create account"])
    with login_tab:
        with st.form("login_form"):
            login_name = st.text_input("Username")
            login_password = st.text_input("Password", type="password")
            login_submit = st.form_submit_button("Login", type="primary", use_container_width=True)
        if login_submit:
            uid = authenticate(login_name, login_password)
            if uid is None:
                st.error("اسم المستخدم أو كلمة المرور غير صحيحة.")
            else:
                st.session_state.user_id = uid
                st.session_state.username = login_name.strip()
                st.rerun()
    with register_tab:
        with st.form("register_form"):
            new_name = st.text_input("Choose username")
            new_password = st.text_input("Choose password", type="password")
            confirm_password = st.text_input("Confirm password", type="password")
            register_submit = st.form_submit_button("Create account", type="primary", use_container_width=True)
        if register_submit:
            if new_password != confirm_password:
                st.error("كلمتا المرور غير متطابقتين.")
            else:
                ok, message = register_user(new_name, new_password)
                (st.success if ok else st.error)(message)
    st.info("كل مستخدم يشاهد سجل محاكاته فقط. كلمات المرور تُخزّن كـ hashes مع salt، وليس كنص صريح.")
    st.stop()


# -------------------------------- Dashboard -----------------------------------
DEPT_LABELS = {d[0]: d[1] for d in DEPARTMENTS}
DEFAULT_STAFF = {
    "reception": 2, "triage": 2, "er": 2, "clinic": 3,
    "lab": 2, "radiology": 1, "pharmacy": 2
}
SCENARIOS = [
    ("A — Baseline (FCFS)", "fcfs_shared", dict(DEFAULT_STAFF)),
    ("B — More doctors (FCFS)", "fcfs_shared",
     {"reception":2,"triage":2,"er":4,"clinic":5,"lab":2,"radiology":1,"pharmacy":2}),
    ("C — More front desk staff", "fcfs_shared",
     {"reception":4,"triage":3,"er":2,"clinic":3,"lab":2,"radiology":1,"pharmacy":2}),
    ("D — Priority + balanced", "priority_shared",
     {"reception":2,"triage":3,"er":3,"clinic":5,"lab":3,"radiology":2,"pharmacy":3}),
]

def run_repeated(staff, policy, arrival, reps, seed):
    return run_replications_crn(
        dict(staff), policy, float(arrival), reps=int(reps), base_seed=int(seed)
    )

def metrics(result):
    c = st.columns(5)
    c[0].metric("Average waiting", f"{result['avg_wait']:.1f} min")
    c[1].metric("Emergency waiting", f"{result['er_wait']:.1f} min")
    c[2].metric("Throughput", f"{result['throughput']:.1f} / hr")
    c[3].metric("Abandonment", f"{result['abandon_pct']:.1f}%")
    c[4].metric("Staffing cost", f"${result['cost']:,.0f} / hr")

def staff_inputs(prefix, initial):
    values = {}
    cols = st.columns(4)
    for i, d in enumerate(DEPARTMENTS):
        did, name, _, _, _, min_staff, max_staff = d
        with cols[i % 4]:
            values[did] = st.number_input(
                f"{name} staff", int(min_staff), int(max_staff),
                int(initial[did]), key=f"{prefix}_{did}"
            )
    return values

def show_depts(result):
    df = pd.DataFrame([
        {"Department": DEPT_LABELS[k], "Utilization (%)": v["util"],
         "Average queue wait (min)": v["wait"]}
        for k, v in result["depts"].items()
    ])
    left, right = st.columns(2)
    with left:
        st.plotly_chart(px.bar(df, x="Department", y="Utilization (%)",
                               title="Staff utilization by department"), use_container_width=True)
    with right:
        st.plotly_chart(px.bar(df, x="Department", y="Average queue wait (min)",
                               title="Average queue wait by department"), use_container_width=True)
    st.dataframe(df.round(2), use_container_width=True, hide_index=True)

def erlang_c(lam, mu, servers):
    if lam <= 0 or mu <= 0 or servers < 1:
        raise ValueError("Rates and server count must be positive.")
    rho = lam / (servers * mu)
    if rho >= 1:
        return None
    a = lam / mu
    s = sum(a**n / math.factorial(n) for n in range(servers))
    tail = a**servers / (math.factorial(servers) * (1-rho))
    p_wait = tail / (s + tail)
    wq = p_wait / (servers*mu-lam)
    return {"rho":rho, "p_wait":p_wait, "wq_min":wq*60, "w_min":(wq+1/mu)*60}

st.markdown('<div class="hero"><h1>🏥 Smart Hospital Queue Management</h1>'
            '<p>Simulation Center · Patient flow · Queue performance · Resource planning</p></div>',
            unsafe_allow_html=True)
with st.sidebar:
    st.markdown(f"### Welcome, {st.session_state.username}")
    arrival = st.slider("Patient arrival rate (per hour)", 6, 35, 18)
    policy_label = st.selectbox("Queue discipline", ["Priority queue", "First Come, First Served"])
    policy = "priority_shared" if policy_label == "Priority queue" else "fcfs_shared"
    reps = st.select_slider("Replications", [1,5,10,12,25], value=10)
    seed = st.number_input("Random seed", 1, 999999, 2026)
    st.caption("8-hour shift · 60-minute warm-up · 7 staffed departments")
    if st.button("Logout"):
        for key in list(st.session_state.keys()):
            del st.session_state[key]
        st.rerun()

overview, custom, compare, optimizer, surge, theory, history = st.tabs([
    "Overview", "Custom simulation", "Scenario comparison",
    "Staff optimizer", "Surge testing", "Queueing theory", "My history"
])

with overview:
    st.subheader("Hospital simulation overview")
    c = st.columns(4)
    c[0].metric("Staffed departments", "7")
    c[1].metric("Priority levels", "3")
    c[2].metric("Simulation shift", "480 min")
    c[3].metric("Warm-up", "60 min")
    st.markdown("**Patient journey**")
    st.write("Arrival → Reception → Triage → Emergency / Clinic → Lab / Radiology → Pharmacy → Discharge")
    st.info("Emergency patients receive the highest queue priority. This is an academic simulation, not a live patient-record system.")

with custom:
    st.subheader("Build and run a custom scenario")
    staff = staff_inputs("custom", DEFAULT_STAFF)
    st.metric("Estimated staffing cost", f"${hourly_cost(staff):,.0f} per hour")
    if st.button("Run custom simulation", type="primary"):
        with st.spinner("Running replications..."):
            result = run_repeated(staff, policy, arrival, reps, seed)
        st.session_state.custom_result = result
        save_history("Custom simulation", {"staff":staff,"policy":policy,"arrival":arrival,"reps":reps,"seed":seed}, result)
    if "custom_result" in st.session_state:
        result = st.session_state.custom_result
        metrics(result)
        show_depts(result)
        st.caption("Flow conservation: " + ("PASSED" if result["all_conserved"] else "FAILED"))

with compare:
    st.subheader("Compare project scenarios")
    st.write("Matched random seeds support a fair comparison between scenarios.")
    if st.button("Run scenario comparison", type="primary"):
        rows = []
        bar = st.progress(0)
        for i, (name, pol, staff) in enumerate(SCENARIOS):
            r = run_repeated(staff, pol, arrival, reps, seed)
            rows.append({"Scenario":name,"Average wait (min)":r["avg_wait"],
                         "ER wait (min)":r["er_wait"],"Throughput (/hr)":r["throughput"],
                         "Abandonment (%)":r["abandon_pct"],"Cost ($/hr)":r["cost"],
                         "Flow conserved":r["all_conserved"]})
            bar.progress((i+1)/len(SCENARIOS))
        df = pd.DataFrame(rows)
        st.session_state.comparison_df = df
        save_history("Scenario comparison", {"arrival":arrival,"reps":reps,"seed":seed}, 
                     {"avg_wait":float(df["Average wait (min)"].mean()),
                      "er_wait":float(df["ER wait (min)"].mean()),
                      "throughput":float(df["Throughput (/hr)"].mean()),
                      "abandon_pct":float(df["Abandonment (%)"].mean()),
                      "cost":float(df["Cost ($/hr)"].mean())})
    if "comparison_df" in st.session_state:
        df = st.session_state.comparison_df
        st.dataframe(df.round(2), use_container_width=True, hide_index=True)
        st.plotly_chart(px.bar(df, x="Scenario", y=["Average wait (min)","ER wait (min)"],
                               barmode="group"), use_container_width=True)
        st.download_button("Download comparison CSV", df.to_csv(index=False).encode(), 
                           "scenario_comparison.csv", "text/csv")

with optimizer:
    st.subheader("Budget-constrained staffing optimizer")
    budget = st.slider("Maximum staffing budget ($/hour)", 500, 3000, 1350, step=50)
    opt_arrival = st.slider("Arrival rate (patients/hour)", 6, 35, arrival, key="opt_arrival")
    if st.button("Optimize staffing allocation", type="primary"):
        with st.spinner("Searching staffing combinations..."):
            best_staff, best_result, trace = optimize_staffing(
                budget_per_hr=budget, base_rate_hr=opt_arrival
            )
        st.session_state.optimization = (best_staff,best_result,trace)
        save_history("Staff optimizer", {"budget":budget,"arrival":opt_arrival},
                     best_result)
    if "optimization" in st.session_state:
        best_staff,best_result,trace = st.session_state.optimization
        metrics(best_result)
        st.dataframe(pd.DataFrame([{"Department":DEPT_LABELS[k],"Staff":v} for k,v in best_staff.items()]),
                     use_container_width=True, hide_index=True)

with surge:
    st.subheader("Patient-arrival surge test")
    plan = st.radio("Staffing plan", ["Baseline staffing","Optimized staffing"], horizontal=True)
    if st.button("Run surge test", type="primary"):
        if plan == "Optimized staffing" and "optimization" not in st.session_state:
            st.error("Run the optimizer first.")
        else:
            chosen = DEFAULT_STAFF if plan == "Baseline staffing" else st.session_state.optimization[0]
            rows = []
            bar = st.progress(0)
            for i, rate in enumerate([12,15,18,21,24,27]):
                r = run_repeated(chosen, policy, rate, min(reps,12), seed+100)
                rows.append({"Arrival rate (/hr)":rate,"Average wait (min)":r["avg_wait"],
                             "ER wait (min)":r["er_wait"],"Abandonment (%)":r["abandon_pct"]})
                bar.progress((i+1)/6)
            st.session_state.surge_df = pd.DataFrame(rows)
            save_history("Surge testing", {"plan":plan,"rates":[12,15,18,21,24,27]},
                         {"avg_wait":float(pd.DataFrame(rows)["Average wait (min)"].mean()),
                          "er_wait":float(pd.DataFrame(rows)["ER wait (min)"].mean()),
                          "throughput":0,"abandon_pct":float(pd.DataFrame(rows)["Abandonment (%)"].mean()),
                          "cost":float(hourly_cost(chosen))})
    if "surge_df" in st.session_state:
        df = st.session_state.surge_df
        st.plotly_chart(px.line(df, x="Arrival rate (/hr)",
                                y=["Average wait (min)","ER wait (min)"], markers=True),
                        use_container_width=True)
        st.dataframe(df.round(2), use_container_width=True, hide_index=True)

with theory:
    st.subheader("Analytical M/M/c queueing model")
    a,b,c = st.columns(3)
    lam = a.number_input("Arrival rate λ (patients/hour)", min_value=0.1, value=2.0, step=0.5)
    mu = b.number_input("Service rate μ (per server/hour)", min_value=0.1, value=3.0, step=0.5)
    servers = c.number_input("Number of servers (c)", min_value=1, max_value=10, value=1)
    if st.button("Calculate theoretical queue", type="primary"):
        result = erlang_c(lam,mu,int(servers))
        if result is None:
            st.error("Queue unstable: λ must be less than c × μ.")
        else:
            m = st.columns(4)
            m[0].metric("Utilization",f"{result['rho']*100:.1f}%")
            m[1].metric("Probability of waiting",f"{result['p_wait']*100:.1f}%")
            m[2].metric("Wq",f"{result['wq_min']:.2f} min")
            m[3].metric("W",f"{result['w_min']:.2f} min")

with history:
    st.subheader("Your simulation history")
    st.caption("History is private to the signed-in account on this deployment.")
    hist = get_history()
    if hist.empty:
        st.info("No saved runs yet. Run a simulation to start your history.")
    else:
        st.dataframe(hist, use_container_width=True, hide_index=True)
        st.download_button("Download my history CSV", hist.to_csv(index=False).encode(),
                           "my_simulation_history.csv", "text/csv")

st.divider()
st.caption("BAS221 · Smart Hospital Queue Management & Simulation System")
