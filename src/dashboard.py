import html

import plotly.graph_objects as go
import streamlit as st

from src.auth import has_permission
from src.incident_manager import (
    MAX_NOTE_LENGTH,
    add_note,
    add_tag,
    get_incident,
    init_db,
    list_audit_events,
    list_incidents,
    list_notes,
    list_tags,
    list_tags_by_incident,
    remove_tag,
    update_incident_status,
    verify_audit_chain,
    verify_notes,
)
from src.report_generator import (
    generate_pdf_report,
    generate_json_report,
    calculate_sha256,
)
from src.trends import compute_trends
from src.ui_style import style_figure

STATUS_OPTIONS = ["NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]

LEVEL_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#22c55e",
}


def _show_chart(fig, key):
    style_figure(fig, 300)
    try:
        st.plotly_chart(fig, width="stretch", key=key)
    except Exception:  # noqa: BLE001 — anciennes versions de Streamlit
        st.plotly_chart(fig, use_container_width=True, key=key)


def render_audit_integrity():
    st.markdown("**Audit Integrity**")
    st.caption(
        "Vérifie que l'historique des actions et les notes n'ont pas été modifiés après coup."
    )

    if not st.button("Vérifier l'intégrité de l'audit", key="dash_verify_chain"):
        return

    try:
        chain = verify_audit_chain()
        notes = verify_notes()
    except Exception:  # noqa: BLE001
        st.error("Impossible de vérifier l'intégrité.")
        return

    if chain["valid"]:
        st.success(
            f"Chaîne d'audit intègre : {chain['checked_events']} événement(s) vérifié(s)."
        )
    else:
        st.error(
            f"Intégrité compromise à l'événement #{chain['invalid_event_id']} : "
            f"{chain['reason']}"
        )

    if notes["valid"]:
        st.success(f"Notes intègres : {notes['checked_notes']} note(s) vérifiée(s).")
    else:
        where = f" (note #{notes['invalid_note_id']})" if notes["invalid_note_id"] else ""
        st.error(f"Intégrité des notes compromise{where} : {notes['reason']}")


def render_trends(incidents, tags_map=None):
    st.markdown("**Trends**")

    if not incidents:
        st.info("Pas encore assez de données pour afficher des tendances.")
        return

    trends = compute_trends(incidents, tags_map)

    c1, c2, c3 = st.columns(3)
    average = trends["average_score"]
    c1.metric("Average risk score", f"{average}/100" if average is not None else "—")
    c2.metric("Closed rate", f'{trends["closed_rate"]} %')
    c3.metric("Days with incidents", sum(1 for _, count in trends["per_day"] if count))

    left, right = st.columns(2)

    with left:
        days = trends["per_day"]
        fig = go.Figure(go.Bar(
            x=[day for day, _ in days],
            y=[count for _, count in days],
            marker_color="#22d3ee",
        ))
        fig.update_layout(title="Incidents per day")
        _show_chart(fig, "dash_trend_days")

    with right:
        levels = [(k, v) for k, v in trends["by_level"].items() if v > 0]
        fig = go.Figure(go.Pie(
            labels=[html.escape(k) for k, _ in levels],
            values=[v for _, v in levels],
            hole=0.55,
            marker={"colors": [LEVEL_COLORS.get(k, "#64748b") for k, _ in levels]},
            sort=False,
        ))
        fig.update_layout(title="Incidents by risk level")
        _show_chart(fig, "dash_trend_levels")

    left, right = st.columns(2)

    with left:
        statuses = trends["by_status"]
        fig = go.Figure(go.Bar(
            x=[html.escape(k) for k in statuses],
            y=list(statuses.values()),
            marker_color="#a78bfa",
        ))
        fig.update_layout(title="Incidents by status")
        _show_chart(fig, "dash_trend_status")

    with right:
        domains = trends["top_domains"]
        fig = go.Figure(go.Bar(
            x=[count for _, count in domains],
            y=[html.escape(domain) for domain, _ in domains],
            orientation="h",
            marker_color="#f97316",
        ))
        fig.update_layout(title="Top sender domains", yaxis={"autorange": "reversed"})
        _show_chart(fig, "dash_trend_domains")

    top_tags = trends["top_tags"]

    if top_tags:
        fig = go.Figure(go.Bar(
            x=[count for _, count in top_tags],
            y=[html.escape(tag) for tag, _ in top_tags],
            orientation="h",
            marker_color="#22c55e",
        ))
        fig.update_layout(
            title=f'Top tags ({trends["tagged_incidents"]} tagged incidents)',
            yaxis={"autorange": "reversed"},
        )
        _show_chart(fig, "dash_trend_tags")


def render_tags(incident_id, actor, can_edit):
    st.markdown("**Tags**")

    if can_edit:
        with st.form(f"dash_tag_form_{incident_id}", clear_on_submit=True):
            new_tag = st.text_input(
                "Add a tag",
                max_chars=30,
                placeholder="phishing-bancaire",
                key=f"dash_new_tag_{incident_id}",
            )
            add_clicked = st.form_submit_button("Add tag")

        if add_clicked:
            try:
                added = add_tag(incident_id, new_tag, actor=actor)
            except ValueError as exc:
                st.error(str(exc))
            else:
                if added:
                    st.success("Tag added.")
                else:
                    st.info("This tag is already present.")

    current = list_tags(incident_id)

    if not current:
        st.caption("No tags yet.")
        return

    st.text(" · ".join(current))

    if not can_edit:
        return

    to_remove = st.selectbox("Remove a tag", current, key=f"dash_remove_tag_{incident_id}")

    if st.button("Remove tag", key=f"dash_remove_tag_btn_{incident_id}"):
        remove_tag(incident_id, to_remove, actor=actor)
        st.rerun()


def render_notes(incident_id, actor, can_edit):
    st.markdown("**Investigation notes**")
    st.caption("Les notes sont ajoutées à l'historique : elles ne peuvent être ni modifiées ni supprimées.")

    if can_edit:
        with st.form(f"dash_note_form_{incident_id}", clear_on_submit=True):
            body = st.text_area(
                "New note",
                max_chars=MAX_NOTE_LENGTH,
                height=100,
                key=f"dash_new_note_{incident_id}",
            )
            add_clicked = st.form_submit_button("Add note")

        if add_clicked:
            try:
                add_note(incident_id, body, actor=actor)
            except ValueError as exc:
                st.error(str(exc))
            else:
                st.success("Note added.")

    notes = list_notes(incident_id)

    if not notes:
        st.info("No notes yet.")
        return

    for note in notes:
        st.caption(f"{note['author']} — {note['created_at']}")
        st.text(note["body"])
        st.divider()


def render_dashboard(user):
    # Appelé depuis pages/2_SOC_Dashboard.py : pas de st.title ici.
    actor = user["username"]
    can_edit = has_permission(user["role"], "edit_incident")

    st.subheader("Gestion des incidents")
    st.caption("Security Operations Center — Incident Management")

    init_db()

    incidents = list_incidents(limit=1000)
    tags_map = list_tags_by_incident()

    total = len(incidents)
    critical = sum(i["risk_level"] == "CRITICAL" for i in incidents)
    high = sum(i["risk_level"] == "HIGH" for i in incidents)
    unresolved = sum(i["status"] in {"NEW", "INVESTIGATING"} for i in incidents)

    st.markdown("**Security Overview**")

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Incidents", total)
    col2.metric("Critical", critical)
    col3.metric("High", high)
    col4.metric("Unresolved", unresolved)

    st.divider()
    render_audit_integrity()

    st.divider()
    render_trends(incidents, tags_map)

    st.divider()
    st.markdown("**Incident History**")

    if not incidents:
        st.info("No incidents recorded yet.")
        return

    all_tags = sorted({tag for tags in tags_map.values() for tag in tags})

    filter_col, tag_col = st.columns(2)

    with filter_col:
        status_filter = st.selectbox(
            "Filter by status",
            ["ALL"] + STATUS_OPTIONS,
            key="dash_status_filter",
        )

    with tag_col:
        tag_filter = st.selectbox(
            "Filter by tag",
            ["ALL"] + all_tags,
            key="dash_tag_filter",
        )

    filtered = [
        item for item in incidents
        if (status_filter == "ALL" or item["status"] == status_filter)
        and (tag_filter == "ALL" or tag_filter in tags_map.get(item["id"], []))
    ]

    st.caption(f"Showing {len(filtered)} incidents")

    st.dataframe(
        [
            {
                "ID": item["id"][:8],
                "Subject": item["subject"],
                "Sender": item["sender"],
                "Risk": item["risk_level"],
                "Score": item["risk_score"],
                "Status": item["status"],
                "Tags": ", ".join(tags_map.get(item["id"], [])),
                "Created": item["created_at"],
            }
            for item in filtered
        ],
        hide_index=True,
    )

    st.divider()
    st.markdown("**Incident Investigation**")

    incident_options = {
        f'{item["id"][:8]} — {item["subject"] or "No subject"}': item["id"]
        for item in filtered
    }

    if not incident_options:
        st.info("No incidents match this filter.")
        return

    selected_label = st.selectbox(
        "Select an incident",
        list(incident_options.keys()),
        key="dash_selected_incident",
    )

    incident_id = incident_options[selected_label]
    incident = get_incident(incident_id)

    if incident is None:
        st.error("Incident not found.")
        return

    # Texte brut : sender et subject viennent de l'e-mail analysé (pas de Markdown).
    st.markdown(f"**Incident ID:** `{incident['id']}`")
    st.text(f"Sender: {incident['sender']}")
    st.text(f"Subject: {incident['subject']}")

    col1, col2 = st.columns(2)
    col1.metric("Risk Score", incident["risk_score"])
    col2.metric("Risk Level", incident["risk_level"])

    st.markdown(f"**Current Status:** {incident['status']}")

    analysis = incident.get("analysis") or {}

    with st.expander("Detection Findings", expanded=True):
        findings = analysis.get("findings", [])
        if findings:
            for finding in findings:
                st.markdown(
                    f"**{finding.get('type', 'Unknown')}** "
                    f"— {finding.get('severity', 'UNKNOWN')}"
                )
                st.text(finding.get("description", ""))
                if finding.get("evidence"):
                    st.caption("Evidence")
                    st.code(finding["evidence"], language=None)
        else:
            st.info("No findings recorded.")

    with st.expander("MITRE ATT&CK"):
        techniques = analysis.get("mitre_techniques", [])
        if techniques:
            for technique in techniques:
                st.markdown(
                    f"**{technique.get('technique_id', '')}** — "
                    f"{technique.get('technique_name', '')}"
                )
                st.caption(technique.get("tactic", ""))
                if technique.get("url"):
                    st.markdown(f"[MITRE reference]({technique['url']})")
        else:
            st.info("No MITRE techniques recorded.")

    with st.expander("Attachment Analysis"):
        attachments = analysis.get("attachments", [])
        if attachments:
            for attachment in attachments:
                st.caption("Filename")
                st.code(attachment.get("filename", "unknown"), language=None)
                st.text(f"SHA-256: {attachment.get('sha256', '')}")
                st.text(f"Size: {attachment.get('size', 0)} bytes")
                st.divider()
        else:
            st.info("No attachment information.")

    st.divider()
    st.markdown("**Analyst Actions**")

    if not can_edit:
        st.info("Lecture seule : votre rôle ne permet pas de modifier cet incident.")
    else:
        current_index = (
            STATUS_OPTIONS.index(incident["status"])
            if incident["status"] in STATUS_OPTIONS else 0
        )

        new_status = st.selectbox(
            "Update status",
            STATUS_OPTIONS,
            index=current_index,
            key=f"dash_status_{incident_id}",
        )

        analyst_note = st.text_area(
            "Summary note",
            value=incident.get("analyst_note") or "",
            max_chars=5000,
            key=f"dash_note_{incident_id}",
        )

        if st.button("Save Investigation", type="primary", key=f"dash_save_{incident_id}"):
            success = update_incident_status(
                incident_id, new_status, analyst_note, actor=actor
            )

            if success:
                st.success("Incident updated successfully.")
                st.rerun()
            else:
                st.error("Could not update incident.")

    st.divider()
    render_tags(incident_id, actor, can_edit)

    st.divider()
    render_notes(incident_id, actor, can_edit)

    st.divider()

    with st.expander("Audit Trail", expanded=True):
        events = list_audit_events(incident_id)

        if events:
            for event in events:
                st.markdown(f"**{event['action']}** — {event['actor']}")

                if event["old_status"] or event["new_status"]:
                    st.caption(
                        f"{event['old_status'] or 'None'}"
                        f" → {event['new_status'] or 'None'}"
                    )

                if event.get("detail"):
                    st.caption(event["detail"])

                st.caption(event["created_at"])
                st.divider()
        else:
            st.info("No audit events available.")

    st.divider()
    st.markdown("**Incident Reports**")

    report_incident = {
        **incident,
        "tags": list_tags(incident_id),
        "notes": list_notes(incident_id),
    }

    try:
        pdf_content = generate_pdf_report(report_incident)
        json_content = generate_json_report(report_incident)
    except Exception as exc:  # noqa: BLE001
        st.error(f"Could not generate reports: {exc}")
        return

    pdf_hash = calculate_sha256(pdf_content)
    st.caption(f"PDF SHA-256: `{pdf_hash}`")

    col1, col2 = st.columns(2)

    with col1:
        st.download_button(
            "Download PDF Report",
            data=pdf_content,
            file_name=f"incident_{incident_id[:8]}.pdf",
            mime="application/pdf",
            key=f"dash_pdf_{incident_id}",
        )

    with col2:
        st.download_button(
            "Download JSON Report",
            data=json_content,
            file_name=f"incident_{incident_id[:8]}.json",
            mime="application/json",
            key=f"dash_json_{incident_id}",
        )