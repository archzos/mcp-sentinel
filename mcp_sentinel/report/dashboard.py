"""Streamlit dashboard for MCP sentinel reports."""

from __future__ import annotations

import argparse

import plotly.express as px
import streamlit as st

from mcp_sentinel.report.store import fetch_dashboard_payload


def render(db_path: str) -> None:
    st.set_page_config(page_title="mcp-sentinel", layout="wide")
    st.title("mcp-sentinel dashboard")

    payload = fetch_dashboard_payload(db_path)
    latest = payload["latest"]
    if latest is None:
        st.info("No reports found. Run `mcp-sentinel scan` first.")
        return

    st.subheader(f"Report {latest['report_id']} - {latest['server_name']}")
    st.caption(f"Snapshot: {latest['snapshot_id']} · Severity: {latest['aggregate_severity']}")
    st.dataframe(latest["findings"], use_container_width=True)

    columns = st.columns(2)
    with columns[0]:
        st.subheader("Report counts")
        st.dataframe(payload["report_counts"], use_container_width=True)
    with columns[1]:
        st.subheader("Diff history")
        st.dataframe(payload["diff_history"], use_container_width=True)

    if latest["findings"]:
        fig = px.bar(
            x=[finding["tool_name"] for finding in latest["findings"]],
            y=[finding["confidence"] for finding in latest["findings"]],
            labels={"x": "tool", "y": "confidence"},
            title="Finding confidence",
        )
        st.plotly_chart(fig, use_container_width=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="report/results.duckdb")
    args = parser.parse_args()
    render(args.db)


if __name__ == "__main__":
    main()
