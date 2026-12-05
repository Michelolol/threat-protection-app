# Threat Protection Application (Prototype)

A Streamlit prototype for simulating multi-platform incoming message ingestion, threat detection and risk scoring, security review and quarantine workflows, inbox categorization, and feedback-driven sender sensitivity adaptation.

## Project Structure

Make sure these files are in your project directory:

- `app.py` — Streamlit user interface, navigation, queue views, confirmation/warning dialogs, and risk score gauge.
- `engine.py` — Threat detection rules, risk scoring, exception handling, message categorization, and user feedback adaptation.
- `test_cases.json` — Sample user profile (`users[0]`) and queued test messages (`test_cases`).

## Packages to Install

This prototype uses only Python's standard library (`json`, `datetime`, `urllib.parse`) plus **Streamlit**.

Install Streamlit using `pip`:

```bash
pip install streamlit
```

*(Optional)* If you want a `requirements.txt` file, create one with:

```text
streamlit
```

and run:

```bash
pip install -r requirements.txt
```

## How to Start the Application

1. Open a terminal in the project folder containing `app.py`, `engine.py`, and `test_cases.json`.
2. Start the Streamlit server:

   ```bash
   streamlit run app.py
   ```

3. Your browser should open automatically (usually at `http://localhost:8501`). If it does not, copy the local URL shown in the terminal into your browser.

## Using the Demo

- **Ingest messages:** Use **Ingest Next Message** or **Ingest All Remaining** in the sidebar under **Simulated Inbox Controls**. Each ingested message gets a persistent `#msg_num` surrogate key.
- **Dashboard:** View live counts for **Total Messages**, **In Inbox**, **Needs Review**, and **Threats Blocked**, along with a scrollable **Recent Activity** feed.
- **Inbox:** Filter safe messages by **Platform** (`All`, `email`, `sms`, `social_media`) and **Category** (`All`, `Personal`, `School`, `Job`, `Finances`), or change a message's category directly.
- **Security Review Queue:** Inspect flagged messages, their indicators, and their **Risk Score** gauge, then choose **Mark Safe** (with confirmation dialog) or **Confirm Threat**.
- **Quarantined:** Review blocked high-risk messages and optionally **Restore as Safe** (with confirmation dialog).
- **Un-ingested:** View messages still waiting in `raw_queue`; clicking **Open Message** triggers a warning popup reminding you that the message has not been analyzed yet.
- **Reset Demo:** Click **Reset Demo** in the sidebar to reload `test_cases.json` and clear session state.