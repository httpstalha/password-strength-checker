"""Streamlit dashboard for the Password Strength Checker.

Importing this module does not start a server; the UI only runs under
``streamlit run app.py``. Analysis is fully offline — the typed password
never leaves the machine and is never stored or logged.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

from passcheck.analyzer import PRIVACY_NOTE, analyze_password  # noqa: E402
from passcheck.suggestions import generate_passphrase, generate_password  # noqa: E402


def main() -> None:
    import streamlit as st

    st.set_page_config(page_title="Password Strength Checker", layout="centered")
    st.title("Password Strength Checker")
    st.caption(PRIVACY_NOTE)

    tab_check, tab_generate = st.tabs(["Check password", "Generate"])

    with tab_check:
        password = st.text_input("Password", type="password",
                                 help="Analysed locally only; never stored or sent anywhere.")
        personal = st.text_input("Personal tokens to check (name, city, phone — comma separated)",
                                 value="")
        if password:
            inputs = [t.strip() for t in personal.split(",") if t.strip()] or None
            report = analyze_password(password, inputs)
            st.metric("Score", f"{report['score']}/4 — {report['label']}")
            st.progress(report["score"] / 4)
            col1, col2, col3 = st.columns(3)
            col1.metric("Length", report["length"])
            col2.metric("Effective bits", f"{report['effective_bits']:.0f}")
            col3.metric("Charset size", report["charset_size"])
            st.subheader("Crack time by attacker scenario")
            st.table([
                {"Scenario": v["label"], "Estimated time": v["display"]}
                for v in report["crack_times"].values()
            ])
            if report["patterns"]:
                st.subheader("Patterns found")
                st.table([
                    {"Kind": p["kind"], "Detail": p["detail"]}
                    for p in report["patterns"]
                ])
            st.subheader("Feedback")
            for line in report["feedback"]:
                st.write(f"- {line}")
            st.subheader("Suggestions")
            for line in report["suggestions"]:
                st.write(f"- {line}")
            st.info(report["roman_urdu_summary"])

    with tab_generate:
        kind = st.radio("Type", ["Passphrase", "Random password"])
        if kind == "Passphrase":
            words = st.slider("Words", 3, 8, 5)
            if st.button("Generate passphrase"):
                phrase = generate_passphrase(words=words)
                st.code(phrase)
                st.write(f"Score: {analyze_password(phrase)['score']}/4")
        else:
            length = st.slider("Length", 12, 32, 16)
            if st.button("Generate password"):
                generated = generate_password(length=length)
                st.code(generated)
                st.write(f"Score: {analyze_password(generated)['score']}/4")
        st.caption("Save generated secrets in a password manager; use a different one per account.")


if __name__ == "__main__":
    main()
