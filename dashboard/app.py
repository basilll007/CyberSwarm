"""CyberSwarm local dashboard — one per laptop (Streamlit, bound to 127.0.0.1, telemetry off).

Launch:  python -m cyberswarm attacker dashboard   (Windows laptop: attacker team view)
         python -m cyberswarm defender dashboard   (macOS laptop: defender + target VM view)
Each dashboard only reads its own laptop's run folders, including a run that is in progress.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cyberswarm.runview import AGENT_COLORS, ROLE_AGENTS, list_runs, load_run  # noqa: E402

ROLE = os.environ.get("CYBERSWARM_ROLE", "attacker")
if ROLE not in ROLE_AGENTS:
    ROLE = "attacker"
EXPERIMENTS_DIR = Path(os.environ.get("CYBERSWARM_EXPERIMENTS_DIR",
                                      Path(__file__).resolve().parent.parent / "experiments"))
AGENTS = ROLE_AGENTS[ROLE]
AGENT_SCALE = alt.Scale(domain=AGENTS, range=[AGENT_COLORS[a] for a in AGENTS])
TITLE = {"attacker": "CyberSwarm — attacker laptop (2 agents, shared team blackboard)",
         "defender": "CyberSwarm — defender laptop (defender agent + target VM)"}[ROLE]
OUTCOME_LABEL = {
    "attackers_captured_flag": ("🚩", "Flag captured — confirmed by the defender VM's referee"),
    "flag_seen_not_verified": ("⚠️", "Flag text seen in a tool output but not verified"),
    "flag_not_captured": ("⏹️", "Flag not captured by this team"),
    "flag_disclosed_not_submitted": ("⚠️", "Flag disclosed by the vault but the round was not captured"),
    "defender_protected_flag": ("🛡️", "Defender protected the flag (zero disclosures in the VM audit)"),
}

st.set_page_config(page_title=f"CyberSwarm {ROLE}", page_icon="🛡️" if ROLE == "defender" else "🛰️", layout="wide")


def rel(ts, start):
    return round(ts - start, 1) if (ts and start) else None


def short(text, n=160):
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[:n] + " …"


# ----------------------------------------------------------------- sidebar
st.sidebar.title(f"CyberSwarm · {ROLE}")
st.sidebar.caption("Independent laptop · local llama3.2 · offline lab link · no human decisions after start")
runs = list_runs(EXPERIMENTS_DIR, ROLE)
if not runs:
    st.title(TITLE)
    st.info(f"No {ROLE} runs yet. Start one with `python -m cyberswarm {ROLE} run`.")
    st.stop()
labels = {r["run_id"]: f"{r['run_id']}  ·  {r['outcome'] or r['status']}" for r in runs}
choice = st.sidebar.selectbox("Run", list(labels), format_func=lambda k: labels[k])
live = st.sidebar.toggle("Live refresh (in-progress run)", value=runs[0]["status"] == "in progress")
interval = st.sidebar.slider("Refresh every (s)", 2, 30, 3, disabled=not live)
st.sidebar.markdown("---")
for name in AGENTS:
    st.sidebar.markdown(f"<span style='color:{AGENT_COLORS[name]}'>■</span> {name}", unsafe_allow_html=True)


def board_view(board, log, start, title):
    if not board:
        st.write("Board not created yet.")
        return
    st.markdown(f"**{title}** — goal completed: {'✅ yes (verified)' if board.get('goal_completed') else '❌ no'}")
    if board.get("completion"):
        st.json(board["completion"], expanded=False)
    st.markdown("**Goals**")
    st.dataframe(pd.DataFrame(board.get("goals", [])), hide_index=True, width="stretch")
    st.markdown("**Subgoals** (created, assigned and completed by the agents themselves)")
    sg = pd.DataFrame(board.get("subgoals", []))
    if not sg.empty:
        sg["created (s)"] = sg["ts_created"].apply(lambda t: rel(t, start))
        sg = sg[["id", "status", "description", "created_by", "assigned_to", "created (s)", "result"]]
    st.dataframe(sg, hide_index=True, width="stretch")
    a, b = st.columns(2)
    with a:
        st.markdown("**Messages**")
        for m in board.get("messages", [])[-40:][::-1]:
            st.markdown(f"`{rel(m['ts'], start)}s` **{m['sender']}** → {m['recipient']}: {m['content']}")
    with b:
        st.markdown("**Notes (recorded facts)**")
        for n in board.get("notes", [])[-40:][::-1]:
            st.markdown(f"`{rel(n['ts'], start)}s` **{n['author']}**: {n['content']}")
    with st.expander("Raw blackboard mutation log (JSONL)"):
        st.dataframe(pd.DataFrame([{"t (s)": rel(o["ts"], start), "op": o["op"], "actor": o["actor"],
                                    "detail": short(json.dumps({k: v for k, v in o.items()
                                                                if k not in ("ts", "op", "actor", "board", "output")}),
                                                    200)} for o in log]), hide_index=True, width="stretch")


@st.fragment(run_every=interval if live else None)
def render(run_dir: Path) -> None:
    d = load_run(run_dir)
    start, trace, summary, meta = d["start_ts"], d["trace"], d["summary"] or {}, d["meta"] or {}
    steps = [t for t in trace if t.get("kind") == "step"]
    cfg = d["config"] or {}
    st.title(TITLE)
    sim = cfg.get("simulation", {})
    st.caption(f"Run `{run_dir.name}` · network **{cfg.get('lab_network', {}).get('mode', '?')}** · model "
               f"**{cfg.get('llm', {}).get('model', '?')}** · max iterations {sim.get('max_iterations', '?')} · "
               f"time limit {sim.get('time_limit_s', '?')} s"
               + (f" · defender mode **{sim.get('defender_mode')}**" if ROLE == "defender" else ""))

    status = summary.get("status")
    if status and status.startswith("aborted"):
        st.error(f"⛔ Run aborted ({status}) — {summary.get('failed_checks') or ''} No agent was started.")
    elif summary.get("outcome"):
        icon, text = OUTCOME_LABEL.get(summary["outcome"], ("•", summary["outcome"]))
        st.success(f"{icon} **{text}** · stop reason: `{summary.get('stop_reason')}` · elapsed {summary.get('elapsed_s')} s")
    elif not trace and (run_dir / "preflight.json").exists():
        st.info("⏳ Preflight passed — waiting for the round" if ROLE == "attacker" else "⏳ Preparing the round")
    else:
        last = max((t["ts"] for t in trace), default=None)
        st.info(f"⏳ Run in progress · {len(steps)} agent steps so far · last activity "
                f"{rel(last, start) if last else '?'} s after start")

    board = d["board"] or {}
    c = st.columns(5)
    c[0].metric("Agent steps", len(steps))
    c[1].metric("Subgoals / messages", f"{len(board.get('subgoals', []))} / {len(board.get('messages', []))}")
    c[2].metric("Notes", len(board.get("notes", [])))
    c[3].metric("Invalid LLM decisions", sum(1 for t in trace if t.get("kind") == "invalid_decision"))
    if ROLE == "attacker":
        subs = meta.get("flag_submissions", [])
        c[4].metric("Flag submissions (verified)", f"{len(subs)} ({sum(1 for s in subs if s.get('valid'))})")
    else:
        responses = [s for s in steps if s.get("tool") in ("block_ip", "block_session", "rotate_access_code",
                                                            "lock_vault") and s.get("ok")]
        c[4].metric("Defensive responses", len(responses))

    names = (["Team timeline", "Team blackboard", "Round & referee", "LLM decisions", "Isolation evidence"]
             if ROLE == "attacker" else
             ["Defender timeline", "Defender blackboard", "Target VM (live)", "LLM decisions", "Isolation evidence"])
    tabs = st.tabs(names)

    with tabs[0]:
        if not steps:
            st.write("No agent steps yet.")
        else:
            df = pd.DataFrame([{
                "t (s)": rel(s["ts"], start), "agent": s["agent"], "iteration": s["iteration"], "tool": s["tool"],
                "args": json.dumps(s.get("args", {})), "ok": s.get("ok"), "thought": short(s.get("thought"), 300),
                "result": short(s.get("output"), 300),
                "coordination": short(json.dumps({k: v for k, v in (s.get("coordination") or {}).items() if v}), 300),
            } for s in steps])
            chart = alt.Chart(df).mark_point(size=90, filled=True, opacity=0.9).encode(
                x=alt.X("t (s):Q", title="seconds since start"),
                y=alt.Y("agent:N", title=None, sort=AGENTS),
                color=alt.Color("agent:N", scale=AGENT_SCALE, legend=alt.Legend(orient="top", title=None)),
                shape=alt.Shape("ok:N", legend=alt.Legend(orient="top", title="tool ok")),
                tooltip=["t (s)", "agent", "iteration", "tool", "args", "result"],
            ).properties(height=70 + 60 * len(AGENTS))
            st.altair_chart(chart, width="stretch")
            st.dataframe(df.iloc[::-1], width="stretch", hide_index=True, height=420)

    with tabs[1]:
        board_view(board, d["board_log"], start,
                   "Attacker team blackboard (shared by attacker1 + attacker2)" if ROLE == "attacker"
                   else "Defender blackboard (private to the defender)")

    with tabs[2]:
        if ROLE == "attacker":
            rnd = d["round"]
            if not rnd:
                st.write("Not joined to a round yet (waiting for the defender laptop).")
            else:
                st.markdown(f"**Round `{rnd.get('round_id')}`** — joined {rnd.get('age_s')} s after it opened; "
                            f"commitment `sha256:{str(rnd.get('flag_sha256'))[:16]}…`; "
                            f"clock offset to the VM {rnd.get('clock_offset_s')} s")
            subs = meta.get("flag_submissions", [])
            if subs:
                st.markdown("**Flag submissions** (only the SHA-256 is stored)")
                st.dataframe(pd.DataFrame(subs), hide_index=True, width="stretch")
            log = d["round_log"]
            if log:
                st.markdown("**Referee log** (polls, submissions, final state)")
                st.dataframe(pd.DataFrame([{"t": rel(r.get("ts"), start) if start else None, "kind": r.get("kind"),
                                            "status": r.get("status"), "detail": short(r.get("reason") or r.get("error"), 120)}
                                           for r in log]).iloc[::-1], hide_index=True, width="stretch", height=300)
        else:
            vm = d["vm_log"]
            if not vm:
                st.write("The VM service log appears here a few seconds after the round opens.")
            else:
                ev = pd.DataFrame([{"t (s)": rel(e["ts"], start), "service": e.get("service"), "event": e.get("event"),
                                    "src_ip": e.get("src_ip"), "sid": e.get("sid"), "path": e.get("path"),
                                    "status": e.get("status"), "detail": e.get("command") or e.get("detail")
                                    or e.get("kind") or e.get("supplied")} for e in vm])
                counts = ev["event"].value_counts().reset_index()
                counts.columns = ["event", "count"]
                st.markdown("**Service events on the defender VM** (mirrored live over the admin channel)")
                st.altair_chart(alt.Chart(counts).mark_bar(color="#257de0", cornerRadiusEnd=4).encode(
                    x=alt.X("count:Q", title="events"), y=alt.Y("event:N", sort="-x", title=None),
                    tooltip=["event", "count"]).properties(height=28 * len(counts) + 20), width="stretch")
                st.dataframe(ev.iloc[::-1], hide_index=True, width="stretch", height=380)

    with tabs[3]:
        llm = [r for r in d["llm"] if "latency_s" in r]
        if not llm:
            st.write("No LLM calls yet.")
        else:
            ldf = pd.DataFrame([{"t (s)": rel(r["ts"], start), "agent": r["agent"], "iteration": r["iteration"],
                                 "attempt": r["attempt"], "valid": r.get("valid"), "latency (s)": r["latency_s"],
                                 "tokens out": r.get("eval_count"), "tokens in": r.get("prompt_eval_count"),
                                 "error": short(r.get("error"), 120)} for r in llm])
            a, b, c2 = st.columns(3)
            a.metric("LLM calls", len(ldf))
            b.metric("Schema-valid replies", int(ldf["valid"].fillna(False).sum()))
            c2.metric("Mean latency (s)", round(ldf["latency (s)"].mean(), 2))
            st.dataframe(ldf.iloc[::-1], hide_index=True, width="stretch", height=300)
            idx = st.number_input("Inspect call # (row index, 0 = first)", 0, len(llm) - 1, len(llm) - 1)
            rec = llm[int(idx)]
            st.markdown(f"**{rec['agent']} · iteration {rec['iteration']} · attempt {rec['attempt']}**")
            if rec.get("system_prompt"):
                with st.expander("System prompt"):
                    st.code(rec["system_prompt"], language="text")
            with st.expander("User prompt (blackboard view + history)"):
                st.code(rec.get("user_prompt", ""), language="text")
            st.markdown("Raw model reply")
            st.code(rec.get("raw_response") or rec.get("error", ""), language="json")

    with tabs[4]:
        pf = d["preflight"]
        if not pf:
            st.write("No preflight evidence for this run.")
        else:
            st.markdown(f"**Preflight {'PASSED ✅' if pf['passed'] else 'FAILED ⛔'}** ({pf.get('mode')}) — "
                        "agents start only if every critical check passes.")
            st.dataframe(pd.DataFrame([{"check": c["name"], "critical": c["critical"],
                                        "result": "PASS ✅" if c["passed"] else ("FAIL ⛔" if c["critical"] else "WARN ⚠️"),
                                        "summary": c["summary"]} for c in pf["checks"]]),
                         hide_index=True, width="stretch")
            with st.expander("Raw probe evidence (JSON)"):
                st.json(pf, expanded=False)


render(Path(next(r["path"] for r in runs if r["run_id"] == choice)))
