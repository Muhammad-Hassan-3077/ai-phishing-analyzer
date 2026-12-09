# PhishGuard AI — AI-Powered Phishing Email & URL Analyzer

PhishGuard AI is an educational cybersecurity application built with Python, Streamlit and Groq. It combines deterministic indicators with optional LLM-generated explanations.

## Features

- Email text analysis
- URL structure analysis without opening submitted URLs
- Evidence-based heuristic risk scoring
- Groq LLM explanations
- Session-only analysis history
- Downloadable text reports
- Streamlit Community Cloud deployment support

## Deploy on Streamlit Community Cloud

1. Upload all repository files while preserving the `app/` and `.streamlit/` directories.
2. Open https://share.streamlit.io/ and connect your GitHub account.
3. Select this repository and its default branch.
4. Set the main file path to `streamlit_app.py`.
5. In Advanced settings, add the following under Secrets:

```toml
GROQ_API_KEY = "paste-your-real-groq-api-key-here"
GROQ_MODEL = "openai/gpt-oss-120b"
```

6. Deploy the app.

Never put a real API key in GitHub. Add or update secrets through Streamlit app settings.

## Model

The default model is `openai/gpt-oss-120b`. Model availability and account access can change. Check https://console.groq.com/docs/models and update `GROQ_MODEL` in Streamlit secrets if needed.

## Important limitations

- This version does not visit URLs or fetch web pages.
- It does not query VirusTotal or Google Safe Browsing yet.
- It does not verify SPF, DKIM, DMARC, TLS certificates, DNS, or attachments.
- A heuristic score is not a probability of compromise.
- No detected indicators do not prove an email or URL is safe.
- AI explanations may be inaccurate and must be reviewed.

## Privacy

Email content and URLs are processed by the application. When AI analysis is enabled, a bounded excerpt and detection evidence are sent to Groq for inference. Do not submit confidential or sensitive information unless you are authorised to do so.
