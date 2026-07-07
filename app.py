import streamlit as st
import re
from urllib.parse import urlparse
import pandas as pd

st.set_page_config(page_title="Phishing Detector", page_icon="🛡️", layout="centered")

st.markdown("<h1 style='color:#1f77b4;'>🛡️ Phishing Detector</h1>", unsafe_allow_html=True)
st.markdown("<p style='color:#666;'>Analyze suspicious emails, links, and sender patterns in one place.</p>", unsafe_allow_html=True)

with st.sidebar:
    st.header("Detection Controls")
    risk_threshold = st.slider("Risk threshold", 0, 100, 50, 5)
    keyword_points = st.slider("Keyword sensitivity", 5, 20, 10, 1)
    short_link_warnings = st.toggle("Flag shortened links", value=True)
    insecure_http_warnings = st.toggle("Flag http links", value=True)

text = st.text_area("Paste email text here", height=280)

phishing_keywords = [
    "urgent", "verify", "password", "login", "click here", "suspended",
    "confirm your account", "payment", "invoice", "bank", "security alert",
    "update your details", "reset your password", "act now", "limited time"
]

shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl"]

def extract_urls(text):
    return re.findall(r'https?://\S+', text)

def extract_emails(text):
    return re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', text)

def domain_from_email(email):
    try:
        return email.split("@")[1].lower()
    except:
        return ""

def domain_from_url(url):
    try:
        return urlparse(url).netloc.lower().replace("www.", "")
    except:
        return ""

def highlight_keywords(text, keywords):
    result = text
    for word in sorted(keywords, key=len, reverse=True):
        pattern = re.compile(re.escape(word), re.IGNORECASE)
        result = pattern.sub(f"**{word.upper()}**", result)
    return result

def score_email(text, keyword_points, short_link_warnings, insecure_http_warnings):
    score = 0
    reasons = []
    lower_text = text.lower()
    urls = extract_urls(text)
    emails = extract_emails(text)

    for word in phishing_keywords:
        if word in lower_text:
            score += keyword_points
            reasons.append(f"Contains suspicious phrase: '{word}'")

    if urls:
        score += 10
        reasons.append(f"Contains {len(urls)} link(s)")

    if emails:
        score += 5
        reasons.append(f"Contains {len(emails)} email address(es)")

    sender_domain = domain_from_email(emails[0]) if emails else ""
    url_domains = [domain_from_url(u) for u in urls if domain_from_url(u)]

    for url in urls:
        domain = domain_from_url(url)

        if short_link_warnings and any(short in domain for short in shorteners):
            score += 15
            reasons.append(f"Uses shortened or suspicious domain: {domain}")

        if insecure_http_warnings and "http://" in url.lower():
            score += 10
            reasons.append("Uses insecure http link")

    if sender_domain and url_domains:
        mismatch = all(sender_domain not in d and d not in sender_domain for d in url_domains)
        if mismatch:
            score += 20
            reasons.append(f"Sender domain '{sender_domain}' does not match link domain(s)")

    return min(score, 100), reasons, urls, emails, sender_domain, url_domains

if st.button("Analyze"):
    if not text.strip():
        st.warning("Please paste some email text first.")
    else:
        score, reasons, urls, emails, sender_domain, url_domains = score_email(
            text, keyword_points, short_link_warnings, insecure_http_warnings
        )

        c1, c2, c3 = st.columns(3)
        c1.metric("Risk Score", f"{score}/100")
        c2.metric("Links Found", len(urls))
        c3.metric("Emails Found", len(emails))

        if score >= risk_threshold:
            st.badge("High risk phishing", color="red", icon=":material/warning:")
        elif score >= max(1, risk_threshold // 2):
            st.badge("Possibly suspicious", color="orange", icon=":material/report:")
        else:
            st.badge("Looks low risk", color="green", icon=":material/check_circle:")

        st.subheader("Why it was flagged")
        if reasons:
            for reason in reasons:
                st.markdown(f"- {reason}")
        else:
            st.markdown("- No major phishing indicators found.")

        st.subheader("Extracted details")
        data = [
            ["Sender domain", sender_domain if sender_domain else "Not found"],
            ["Email addresses found", ", ".join(emails) if emails else "None"],
            ["Link domains", ", ".join(sorted(set(url_domains))) if url_domains else "None"],
        ]
        st.table(pd.DataFrame(data, columns=["Item", "Value"]))

        st.subheader("Highlighted email")
        st.markdown(highlight_keywords(text, phishing_keywords))

        if urls:
            st.subheader("Detected links")
            for url in urls:
                st.code(url)