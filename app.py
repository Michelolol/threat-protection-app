import json
import streamlit as st
from engine import process_incoming_message, process_user_feedback, determine_category

st.set_page_config(page_title="Threat Protection App", layout="wide")


# ==============================================================================
# INGESTION, LIVE RE-SCORING & DIALOG HELPERS
# Queue ingestion, live sender risk updates, confirmation modals, and risk gauge.
# ==============================================================================
def _clean_payload_for_rescore(raw_msg: dict) -> dict:
    payload = dict(raw_msg)
    # Clear transient simulation errors on already-ingested messages during live rescoring
    if payload.get("simulate_error") in ("NetworkTimeoutException", "AuthenticationRevokedException"):
        payload["simulate_error"] = None
    return payload


def ingest_next():
    raw_msg = st.session_state.raw_queue.pop(0)
    result = process_incoming_message(raw_msg, st.session_state.user)
    result["msg_num"] = st.session_state.next_msg_num
    result["_raw_input"] = dict(raw_msg)
    result["_manual_review"] = False
    st.session_state.next_msg_num += 1
    st.session_state.messages.append(result)


def move_to_security_review(message: dict):
    """Manually routes an Inbox message into Security Review Queue."""
    message["status"] = "SECURITY_REVIEW"
    message["threat_level"] = "HIGH"
    message["category"] = None
    message["_manual_review"] = True
    existing_exp = (message.get("explanation") or "").strip()
    manual_note = "Manually sent to Security Review by user"
    if not existing_exp or existing_exp == "No significant threat indicators detected.":
        message["explanation"] = manual_note
    elif manual_note not in existing_exp:
        message["explanation"] = f"{existing_exp}; {manual_note}"


def recalculate_sender_messages(sender: str, user: dict):
    """Re-evaluates already-ingested messages from the same sender after feedback updates."""
    sender_key = (sender or "").lower()
    if not sender_key:
        return

    for i, existing in enumerate(st.session_state.messages):
        if (existing.get("sender") or "").lower() != sender_key:
            continue
        if existing.get("status") == "INACTIVE":
            continue
        if existing.get("_manual_review") and existing.get("status") == "SECURITY_REVIEW":
            continue

        raw_input = existing.get("_raw_input")
        if not raw_input:
            raw_input = {
                "message_id": existing.get("message_id", "msg_unknown"),
                "user_id": existing.get("user_id", user.get("user_id", "usr_unknown")),
                "source_platform": existing.get("source_platform", "email"),
                "sender": existing.get("sender", "unknown"),
                "subject": existing.get("subject", ""),
                "body": existing.get("body", ""),
                "links": existing.get("links", []),
                "attachments": existing.get("attachments", []),
                "simulate_error": None,
            }

        rescored = process_incoming_message(_clean_payload_for_rescore(raw_input), user)
        rescored["msg_num"] = existing["msg_num"]
        rescored["_raw_input"] = raw_input
        rescored["_manual_review"] = False
        # Preserve manual category override if user explicitly changed it while in INBOX
        if existing.get("_manual_category") and rescored.get("status") == "INBOX":
            rescored["category"] = existing["_manual_category"]
            rescored["_manual_category"] = True
        st.session_state.messages[i] = rescored


def apply_feedback_and_update(message: dict, decision: str, user: dict):
    process_user_feedback(message, decision, user)
    message["_manual_review"] = False
    if decision == "SAFE":
        message["_manual_category"] = False
    recalculate_sender_messages(message.get("sender", ""), user)


@st.dialog("Confirm Mark as Safe")
def confirm_mark_safe_dialog(message: dict, user: dict, heading: str = "Mark this message as safe?"):
    st.write(heading)
    st.markdown(f"**Message #{message['msg_num']}** — **Sender:** `{message['sender']}`")
    if message.get("subject"):
        st.write(f"**Subject:** {message['subject']}")
    st.write(f"**Body:** {message['body']}")
    st.caption("This will move the message to the Inbox and update threat sensitivity/scores for this sender.")

    c1, c2 = st.columns(2)
    with c1:
        if st.button(
            "Yes, Mark Safe",
            type="primary",
            use_container_width=True,
            key=f"dlg_yes_safe_{message['message_id']}",
        ):
            apply_feedback_and_update(message, "SAFE", user)
            st.rerun()
    with c2:
        if st.button(
            "Cancel",
            use_container_width=True,
            key=f"dlg_no_safe_{message['message_id']}",
        ):
            st.rerun()


@st.dialog("Un-Ingested Message Warning")
def uningested_warning_dialog(raw_msg: dict, queue_pos: int):
    st.warning(
        f"Queued Item #{queue_pos} has not been ingested yet and has not gone through threat detection or categorization."
    )
    st.markdown(
        f"**ID:** `{raw_msg.get('message_id', 'unknown')}`  |  **Platform:** `{raw_msg.get('source_platform', 'unknown')}`"
    )
    st.write(f"**Sender:** {raw_msg.get('sender', 'unknown')}")
    if raw_msg.get("subject"):
        st.write(f"**Subject:** {raw_msg.get('subject')}")
    st.caption("Ingest this message first to run threat scoring, routing, and categorization.")

    c1, c2 = st.columns(2)
    with c1:
        if st.button(
            "Ingest Next in Queue",
            type="primary",
            use_container_width=True,
            key=f"dlg_ingest_{queue_pos}",
        ):
            ingest_next()
            st.rerun()
    with c2:
        if st.button(
            "Close",
            use_container_width=True,
            key=f"dlg_close_uningested_{queue_pos}",
        ):
            st.rerun()


def render_risk_donut(risk_score) -> str:
    try:
        val = float(risk_score)
    except (TypeError, ValueError):
        val = 0.0
    val = max(0.0, min(1.0, val))
    pct = round(val * 100)

    radius = 40
    circumference = 2 * 3.14159265 * radius
    dash_len = circumference * val

    if pct >= 70:
        stroke_color = "#f43f5e"
        text_color = "#fb7185"
    elif pct >= 40:
        stroke_color = "#f97316"
        text_color = "#fb923c"
    else:
        stroke_color = "#eab308"
        text_color = "#facc15"

    return f"""
    <div style="display:flex;flex-direction:column;align-items:center;justify-content:center;padding:4px 0;">
        <div style="font-size:15px;font-weight:800;letter-spacing:0.05em;text-transform:uppercase;margin-bottom:8px;color:#f8fafc;">
            Risk Score
        </div>
        <svg width="104" height="104" viewBox="0 0 104 104" style="transform: rotate(-90deg);">
            <circle cx="52" cy="52" r="{radius}" fill="none" stroke="rgba(148,163,184,0.22)" stroke-width="9" />
            <circle cx="52" cy="52" r="{radius}" fill="none" stroke="{stroke_color}" stroke-width="9"
                stroke-linecap="round"
                stroke-dasharray="{dash_len:.2f} {circumference:.2f}" />
        </svg>
        <div style="margin-top:-64px;margin-bottom:34px;font-weight:800;font-size:24px;color:{text_color};line-height:1;">
            {pct}<span style="font-size:13px;font-weight:700;opacity:0.85;margin-left:1px;">%</span>
        </div>
    </div>
    """


def render_risk_analysis_block(m: dict):
    sender_key = (m.get("sender") or "").lower()
    adj = (
        st.session_state.user.get("preferences", {})
        .get("model_weights", {})
        .get("sender_adjustments", {})
        .get(sender_key, 0.0)
    )
    score_val = m.get("risk_score", 0.0)
    threat_lvl = m.get("threat_level", "LOW")
    explanation = m.get("explanation") or "No threat indicators detected."
    st.markdown(
        f"**Risk Analysis:** `{score_val:.2f}` (`{threat_lvl}`)  |  "
        f"**Sender Offset:** `{float(adj):+.2f}`  |  **Reason:** {explanation}"
    )


# ==============================================================================
# SESSION STATE INITIALIZATION
# Loads fixture test cases once and sets up queues, messages, and surrogate keys.
# ==============================================================================
if "initialized" not in st.session_state:
    with open("test_cases.json") as f:
        data = json.load(f)
    st.session_state.user = data["users"][0]
    st.session_state.raw_queue = [tc["raw_message"] for tc in data["test_cases"]]
    st.session_state.messages = []
    st.session_state.alerts = []
    st.session_state.next_msg_num = 1
    st.session_state.initialized = True


# ==============================================================================
# SIDEBAR SIMULATION CONTROLS
# Step/batch ingestion buttons and demo state reset.
# ==============================================================================
with st.sidebar:
    st.header("Simulated Inbox Controls")
    if st.button("Ingest Next Message") and st.session_state.raw_queue:
        ingest_next()
        st.rerun()
    st.caption(f"Remaining queued test messages: {len(st.session_state.raw_queue)}")

    if st.button("Ingest All Remaining") and st.session_state.raw_queue:
        while st.session_state.raw_queue:
            ingest_next()
        st.rerun()

    sender_adjs = (
        st.session_state.user.get("preferences", {})
        .get("model_weights", {})
        .get("sender_adjustments", {})
    )
    if sender_adjs:
        st.divider()
        st.caption("Active Sender Adjustments")
        for s_key, offset in sender_adjs.items():
            st.write(f"`{s_key}`: `{float(offset):+.2f}`")

    if st.button("Reset Demo"):
        with open("test_cases.json") as f:
            data = json.load(f)
        st.session_state.user = data["users"][0]
        st.session_state.raw_queue = [tc["raw_message"] for tc in data["test_cases"]]
        st.session_state.messages = []
        st.session_state.next_msg_num = 1
        st.rerun()


# ==============================================================================
# TOP NAVIGATION BAR
# Switches between Dashboard, Inbox, Security Review, Quarantined, Un-ingested,
# and Inactive / Re-Auth views.
# ==============================================================================
if "page" not in st.session_state:
    st.session_state.page = "Dashboard"

nav_c1, nav_c2, nav_c3, nav_c4, nav_c5, nav_c6 = st.columns(6)
with nav_c1:
    if st.button(
        "Dashboard",
        use_container_width=True,
        type="primary" if st.session_state.page == "Dashboard" else "secondary",
    ):
        st.session_state.page = "Dashboard"
        st.rerun()
with nav_c2:
    if st.button(
        "Inbox",
        use_container_width=True,
        type="primary" if st.session_state.page == "Inbox" else "secondary",
    ):
        st.session_state.page = "Inbox"
        st.rerun()
with nav_c3:
    review_count = sum(1 for m in st.session_state.messages if m["status"] == "SECURITY_REVIEW")
    if st.button(
        f"Security Review ({review_count})",
        use_container_width=True,
        type="primary" if st.session_state.page == "Security Review Queue" else "secondary",
    ):
        st.session_state.page = "Security Review Queue"
        st.rerun()
with nav_c4:
    quarantine_count = sum(1 for m in st.session_state.messages if m["status"] == "QUARANTINED")
    if st.button(
        f"Quarantined ({quarantine_count})",
        use_container_width=True,
        type="primary" if st.session_state.page == "Quarantined" else "secondary",
    ):
        st.session_state.page = "Quarantined"
        st.rerun()
with nav_c5:
    uningested_count = len(st.session_state.raw_queue)
    if st.button(
        f"Un-ingested ({uningested_count})",
        use_container_width=True,
        type="primary" if st.session_state.page == "Un-ingested" else "secondary",
    ):
        st.session_state.page = "Un-ingested"
        st.rerun()
with nav_c6:
    inactive_count = sum(1 for m in st.session_state.messages if m["status"] == "INACTIVE")
    if st.button(
        f"Inactive / Re-Auth ({inactive_count})",
        use_container_width=True,
        type="primary" if st.session_state.page == "Inactive / Re-Auth" else "secondary",
    ):
        st.session_state.page = "Inactive / Re-Auth"
        st.rerun()

page = st.session_state.page
msgs = st.session_state.messages


# ==============================================================================
# DASHBOARD VIEW
# Summary counters, risk analysis summary, and scrollable recent activity feed.
# ==============================================================================
if page == "Dashboard":
    st.title("Dashboard")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Messages", len(msgs))
    c2.metric("In Inbox", sum(1 for m in msgs if m["status"] == "INBOX"))
    c3.metric("Needs Review", sum(1 for m in msgs if m["status"] == "SECURITY_REVIEW"))
    c4.metric("Threats Blocked", sum(1 for m in msgs if m["status"] == "QUARANTINED"))

    st.subheader("Recent Activity")
    if not msgs:
        st.info("No activity yet. Click 'Ingest Next Message' in the sidebar to begin.")
    else:
        with st.container(height=350, border=True):
            for m in reversed(msgs):
                subject_part = f"**{m['subject']}** — " if m.get("subject") else ""
                st.markdown(
                    f"**#{m['msg_num']}** `[{m['status']}]` `(Risk: {float(m.get('risk_score', 0.0)):.2f})` "
                    f"({m['source_platform']}) **{m['sender']}**: {subject_part}{m['body']}"
                )
                st.caption(f"Analysis: {m.get('explanation') or 'No threat indicators detected.'}")
                st.divider()


# ==============================================================================
# INBOX VIEW
# Platform and category filtering with risk analysis, category reassignment,
# and manual escalation to Security Review Queue.
# ==============================================================================
elif page == "Inbox":
    st.title("Inbox")

    if "selected_category" not in st.session_state:
        st.session_state.selected_category = "All"

    platform = st.selectbox("Platform", ["All", "email", "sms", "social_media"])

    platform_inbox_msgs = [m for m in msgs if m["status"] == "INBOX"]
    if platform != "All":
        platform_inbox_msgs = [m for m in platform_inbox_msgs if m["source_platform"] == platform]

    st.caption("Category")
    categories = ["All", "Personal", "School", "Job", "Finances"]
    cat_cols = st.columns(len(categories))
    for col, cat in zip(cat_cols, categories):
        with col:
            count = (
                len(platform_inbox_msgs)
                if cat == "All"
                else sum(1 for m in platform_inbox_msgs if m.get("category") == cat)
            )
            if st.button(
                f"{cat} ({count})",
                key=f"cat_btn_{cat}",
                use_container_width=True,
                type="primary" if st.session_state.selected_category == cat else "secondary",
            ):
                st.session_state.selected_category = cat
                st.rerun()

    category = st.session_state.selected_category

    inbox_msgs = platform_inbox_msgs
    if category != "All":
        inbox_msgs = [m for m in inbox_msgs if m.get("category") == category]

    st.divider()
    if not inbox_msgs:
        st.info("No messages match the selected filters.")

    for m in inbox_msgs:
        score_pct = round(max(0.0, min(1.0, float(m.get("risk_score", 0.0)))) * 100)
        with st.expander(
            f"#{m['msg_num']} | {m['sender']} | {m['source_platform']} | "
            f"Category: {m.get('category')} | Risk: {score_pct}%"
        ):
            left_col, right_col = st.columns([4, 1], vertical_alignment="center")
            with left_col:
                if m.get("subject"):
                    st.write(f"**Subject:** {m['subject']}")
                st.write(m["body"])
                render_risk_analysis_block(m)
            with right_col:
                st.markdown(render_risk_donut(m.get("risk_score", 0.0)), unsafe_allow_html=True)

            action_c1, action_c2 = st.columns([3, 1], vertical_alignment="bottom")
            with action_c1:
                new_cat = st.selectbox(
                    "Change Category",
                    ["Personal", "School", "Job", "Finances"],
                    index=["Personal", "School", "Job", "Finances"].index(m.get("category", "Personal")),
                    key=f"cat_{m['message_id']}",
                )
                if new_cat != m.get("category"):
                    m["category"] = new_cat
                    m["_manual_category"] = True
                    st.rerun()
            with action_c2:
                if st.button(
                    "Send to Security Review",
                    use_container_width=True,
                    key=f"to_review_{m['message_id']}_{m['msg_num']}",
                ):
                    move_to_security_review(m)
                    st.rerun()


# ==============================================================================
# SECURITY REVIEW QUEUE VIEW
# Flagged messages with risk score donut, indicators, and live-updating actions.
# ==============================================================================
elif page == "Security Review Queue":
    st.title("Security Review Queue")
    review_msgs = [m for m in msgs if m["status"] == "SECURITY_REVIEW"]
    st.write(f"Messages Requiring Attention: **{len(review_msgs)}**")

    st.markdown(
        """
        <style>
        div[data-testid="stVerticalBlockBorderWrapper"] div[data-testid="stHorizontalBlock"] button[kind="secondary"] {
            border-color: #16a34a;
            color: #4ade80;
        }
        div[data-testid="stVerticalBlockBorderWrapper"] div[data-testid="stHorizontalBlock"] button[kind="primary"] {
            background-color: #dc2626;
            border-color: #dc2626;
            color: #ffffff;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    for m in review_msgs:
        with st.container(border=True):
            left_col, right_col = st.columns([4, 1], vertical_alignment="center")
            with left_col:
                st.subheader(f"Message #{m['msg_num']}")
                st.write(f"**Sender:** {m['sender']}  |  **Platform:** {m['source_platform']}")
                if m.get("subject"):
                    st.write(f"**Subject:** {m['subject']}")
                st.write(f"**Message:** {m['body']}")
                render_risk_analysis_block(m)
            with right_col:
                st.markdown(render_risk_donut(m.get("risk_score", 0.0)), unsafe_allow_html=True)

            col_safe, col_threat = st.columns(2)
            with col_safe:
                if st.button("Mark Safe", type="secondary", use_container_width=True, key=f"safe_{m['message_id']}"):
                    confirm_mark_safe_dialog(
                        m,
                        st.session_state.user,
                        heading="Are you sure you want to mark this message as safe and send it to the Inbox?",
                    )
            with col_threat:
                if st.button("Confirm Threat", type="primary", use_container_width=True, key=f"threat_{m['message_id']}"):
                    apply_feedback_and_update(m, "THREAT", st.session_state.user)
                    st.rerun()


# ==============================================================================
# QUARANTINED MESSAGES VIEW
# Blocked high-risk messages with risk gauge and restore-to-inbox workflow.
# ==============================================================================
elif page == "Quarantined":
    st.title("Quarantined Messages")
    quarantined_msgs = [m for m in msgs if m["status"] == "QUARANTINED"]
    st.write(f"Blocked High-Risk Messages: **{len(quarantined_msgs)}**")

    if not quarantined_msgs:
        st.info("No quarantined messages.")

    for m in quarantined_msgs:
        with st.container(border=True):
            left_col, right_col = st.columns([4, 1], vertical_alignment="center")
            with left_col:
                st.subheader(f"Message #{m['msg_num']}")
                st.write(f"**Sender:** {m['sender']}  |  **Platform:** {m['source_platform']}")
                if m.get("subject"):
                    st.write(f"**Subject:** {m['subject']}")
                st.write(f"**Message:** {m['body']}")
                render_risk_analysis_block(m)
            with right_col:
                st.markdown(render_risk_donut(m.get("risk_score", 0.0)), unsafe_allow_html=True)

            if st.button("Restore as Safe", key=f"restore_{m['message_id']}"):
                confirm_mark_safe_dialog(
                    m,
                    st.session_state.user,
                    heading="Restore this quarantined message to the Inbox as safe?",
                )


# ==============================================================================
# UN-INGESTED QUEUE VIEW
# Displays queued raw messages and warns before opening unanalyzed items.
# ==============================================================================
elif page == "Un-ingested":
    st.title("Un-ingested Messages")
    st.write(f"Queued Messages Waiting for Ingestion: **{len(st.session_state.raw_queue)}**")

    if not st.session_state.raw_queue:
        st.info("No un-ingested messages remaining in the queue.")
    else:
        for idx, raw_msg in enumerate(st.session_state.raw_queue, start=1):
            with st.container(border=True):
                c_info, c_action = st.columns([4, 1], vertical_alignment="center")
                with c_info:
                    st.subheader(f"Queued Item #{idx}")
                    st.write(
                        f"**Sender:** {raw_msg.get('sender', 'unknown')}  |  "
                        f"**Platform:** {raw_msg.get('source_platform', 'unknown')}"
                    )
                    if raw_msg.get("subject"):
                        st.write(f"**Subject:** {raw_msg.get('subject')}")
                    st.caption("Not yet processed by the Threat Protection Engine.")
                with c_action:
                    if st.button(
                        "Open Message",
                        use_container_width=True,
                        key=f"open_uningested_{idx}_{raw_msg.get('message_id', idx)}",
                    ):
                        uningested_warning_dialog(raw_msg, idx)


# ==============================================================================
# INACTIVE / RE-AUTH VIEW
# Displays halted messages from expired/revoked platform auth, shows their
# alert message, and allows re-authenticating to re-run threat analysis.
# ==============================================================================
elif page == "Inactive / Re-Auth":
    st.title("Inactive / Re-Auth")
    inactive_msgs = [m for m in msgs if m["status"] == "INACTIVE"]
    st.write(f"Messages Halted Due to Inactive Platform Connection: **{len(inactive_msgs)}**")

    if not inactive_msgs:
        st.info("No inactive messages requiring re-authentication.")
    else:
        for m in inactive_msgs:
            with st.container(border=True):
                left_col, right_col = st.columns([4, 1], vertical_alignment="center")
                with left_col:
                    st.subheader(f"Message #{m['msg_num']}")
                    st.write(f"**Sender:** {m['sender']}  |  **Platform:** {m['source_platform']}")
                    st.warning(m.get("alert") or f"Re-authentication required for {m['source_platform']}.")
                    if m.get("subject"):
                        st.write(f"**Subject:** {m['subject']}")
                    st.write(f"**Message:** {m['body']}")
                    render_risk_analysis_block(m)
                with right_col:
                    st.markdown(render_risk_donut(m.get("risk_score", 0.0)), unsafe_allow_html=True)

                if st.button(
                    f"Re-Authenticate {m['source_platform']}",
                    type="primary",
                    key=f"reauth_{m['message_id']}_{m['msg_num']}",
                ):
                    clean_raw = _clean_payload_for_rescore(m.get("_raw_input") or {
                        "message_id": m["message_id"],
                        "user_id": m["user_id"],
                        "source_platform": m["source_platform"],
                        "sender": m["sender"],
                        "subject": m.get("subject", ""),
                        "body": m.get("body", ""),
                        "links": m.get("links", []),
                        "attachments": m.get("attachments", []),
                    })
                    reprocessed = process_incoming_message(clean_raw, st.session_state.user)
                    reprocessed["msg_num"] = m["msg_num"]
                    reprocessed["_raw_input"] = clean_raw
                    reprocessed["_manual_review"] = False
                    idx = msgs.index(m)
                    msgs[idx] = reprocessed
                    st.rerun()