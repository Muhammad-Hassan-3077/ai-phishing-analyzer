import streamlit as st
from app.email_analyzer import analyze_email
from app.url_analyzer import analyze_url
from app.risk_engine import assess_risk
from app.ai_analyzer import explain_findings
from app.report_generator import build_report

st.set_page_config(page_title="PhishGuard AI | Security Analyzer", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.block-container {padding-top: 2rem; padding-bottom: 3rem; max-width: 1250px;}
.hero {padding: 1.5rem 1.7rem; border-radius: 18px; background: linear-gradient(115deg,#101d35,#183c5b); color: white; margin-bottom: 1.2rem;}
.hero h1 {color:white; margin:0; font-size:2.15rem;}
.hero p {color:#d6e6f5; margin:.5rem 0 0 0;}
.small-muted {color:#8290a3; font-size:.85rem;}
.metric-card {padding:1rem; border:1px solid rgba(128,128,128,.25); border-radius:14px;}
.stTabs [data-baseweb="tab-list"] {gap: 8px;}
.stTabs [data-baseweb="tab"] {height: 48px; padding: 0 18px;}
</style>
""", unsafe_allow_html=True)

def get_secret(name, default=""):
    try:
        return st.secrets.get(name, default)
    except Exception:
        return default

st.markdown("""
<div class="hero">
  <h1>🛡️ PhishGuard AI</h1>
  <p>AI-assisted phishing email and URL analysis • Evidence-led risk assessment • Security recommendations</p>
</div>
""", unsafe_allow_html=True)

with st.sidebar:
    st.title("🛡️ PhishGuard AI")
    st.caption("Cybersecurity analysis workspace")
    page = st.radio("Workspace", ["Email Analyzer", "URL Analyzer", "Analysis History", "About & Limitations"])
    st.divider()
    st.markdown("**Analysis principles**")
    st.caption("• Evidence before conclusions")
    st.caption("• AI explanations are advisory")
    st.caption("• No submitted URL is opened")
    st.divider()
    st.caption("Version 1.0 • Portfolio project")

if "history" not in st.session_state:
    st.session_state.history = []

def render_result(kind, raw_input, findings):
    assessment = assess_risk(findings)
    st.subheader("Analysis result")
    score_col, level_col, count_col = st.columns(3)
    score_col.metric("Heuristic risk score", f"{assessment['score']}/100")
    level_col.metric("Risk classification", assessment["level"])
    count_col.metric("Indicators found", len(findings))
    st.progress(assessment["score"] / 100)
    st.caption(assessment["disclaimer"])

    if findings:
        st.markdown("#### Detection evidence")
        for item in findings:
            severity = item.get("severity", "Info")
            title = item.get("title", "Indicator")
            detail = item.get("detail", "")
            if severity in ("High", "Critical"):
                st.error(f"**{title}** — {detail}")
            elif severity == "Medium":
                st.warning(f"**{title}** — {detail}")
            else:
                st.info(f"**{title}** — {detail}")
    else:
        st.success("No configured heuristic indicators were detected. This does not prove the content is safe.")

    st.markdown("#### Recommended actions")
    for action in assessment["recommendations"]:
        st.write(f"• {action}")

    with st.spinner("Preparing AI explanation..."):
        ai_text, ai_status = explain_findings(kind, raw_input, findings, assessment)
    st.markdown("#### AI explanation")
    if ai_status == "ok":
        st.write(ai_text)
    else:
        st.info(ai_text)

    record = {
        "type": kind,
        "input": raw_input[:1500],
        "score": assessment["score"],
        "level": assessment["level"],
        "findings": findings,
        "recommendations": assessment["recommendations"],
        "ai_explanation": ai_text,
    }
    st.session_state.history.insert(0, record)
    st.session_state.history = st.session_state.history[:30]

    report = build_report(record)
    st.download_button(
        "⬇️ Download analysis report",
        data=report,
        file_name=f"phishguard_{kind.lower()}_report.txt",
        mime="text/plain",
        use_container_width=False,
    )

if page == "Email Analyzer":
    st.title("Email phishing analysis")
    st.write("Paste the email text and, if available, provide the sender and subject. Do not paste passwords, private account data, or confidential messages.")
    with st.form("email_form"):
        sender = st.text_input("Sender address (optional)", placeholder="security@example.com")
        subject = st.text_input("Email subject (optional)")
        body = st.text_area("Email content", height=240, placeholder="Paste the suspicious email content here...")
        submitted = st.form_submit_button("Analyze email", type="primary")
    if submitted:
        if not body.strip() and not subject.strip():
            st.warning("Enter at least an email subject or message body.")
        else:
            findings = analyze_email(sender, subject, body)
            render_result("Email", f"Sender: {sender}\nSubject: {subject}\nBody:\n{body}", findings)

elif page == "URL Analyzer":
    st.title("URL security analysis")
    st.write("Inspect a URL string without opening the website. Avoid submitting private or internal URLs.")
    with st.form("url_form"):
        url = st.text_input("Suspicious URL", placeholder="https://example.com/login")
        submitted = st.form_submit_button("Analyze URL", type="primary")
    if submitted:
        if not url.strip():
            st.warning("Enter a URL to analyse.")
        else:
            findings, normalized = analyze_url(url)
            if normalized is None:
                st.error("The supplied value is not a valid HTTP or HTTPS URL. Check the format and try again.")
            else:
                st.caption(f"Parsed hostname: `{normalized['hostname']}`")
                render_result("URL", url, findings)

elif page == "Analysis History":
    st.title("Session analysis history")
    st.caption("History is stored only in this active Streamlit session. It is not a permanent database.")
    if st.button("Clear session history"):
        st.session_state.history = []
        st.rerun()
    if not st.session_state.history:
        st.info("No analyses have been performed in this session.")
    else:
        for index, item in enumerate(st.session_state.history):
            with st.expander(f"{item['type']} • {item['level']} risk • Score {item['score']}/100"):
                st.write(item["input"])
                st.write(f"Indicators: {len(item['findings'])}")
                st.write(item["ai_explanation"])

elif page == "About & Limitations":
    st.title("About PhishGuard AI")
    st.markdown("""
**PhishGuard AI** is an educational and portfolio cybersecurity tool that combines deterministic indicators with an optional LLM explanation.

### What it does
- Checks email text for common social-engineering and phishing signals.
- Parses URL strings and checks for potentially deceptive structures.
- Calculates a transparent heuristic score from detected indicators.
- Uses Groq to explain supplied evidence when a valid API key is configured.

### Important limitations
- A heuristic score is not a probability of compromise.
- No warning does not mean a message or website is safe.
- This version does not fetch, browse, detonate, or scan the destination website.
- This version does not verify SPF, DKIM, DMARC, TLS certificates, DNS records, or attachment contents.
- AI output can be inaccurate and must not be treated as proof.
- Do not submit confidential messages or personal information unless you have permission and understand that selected content is sent to the configured AI provider.

### API configuration
Set `GROQ_API_KEY` in Streamlit Community Cloud → App settings → Secrets. Never put the key in GitHub.
""")
    st.markdown("[Groq model documentation](https://console.groq.com/docs/models) · [Streamlit secrets documentation](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/secrets-management)")
