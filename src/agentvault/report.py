from __future__ import annotations

import html
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ReportSummary:
    total: int
    allowed: int
    blocked: int
    output_path: Path


def load_audit_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def write_html_dashboard(events: list[dict[str, Any]], output_path: Path) -> ReportSummary:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    stats = _build_stats(events)
    output_path.write_text(_render_html(events, stats), encoding="utf-8")
    return ReportSummary(
        total=stats["total"],
        allowed=stats["allowed"],
        blocked=stats["blocked"],
        output_path=output_path,
    )


def write_json_report(events: list[dict[str, Any]], output_path: Path) -> ReportSummary:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    stats = _build_stats(events)
    output_path.write_text(json.dumps(stats, indent=2, sort_keys=True), encoding="utf-8")
    return ReportSummary(
        total=stats["total"],
        allowed=stats["allowed"],
        blocked=stats["blocked"],
        output_path=output_path,
    )


def _build_stats(events: list[dict[str, Any]]) -> dict[str, Any]:
    risk_counts: Counter[str] = Counter()
    type_counts: Counter[str] = Counter()
    target_counts: Counter[str] = Counter()
    blocked_reasons: Counter[str] = Counter()
    allowed = 0
    blocked = 0

    for event in events:
        decision = event.get("decision", {})
        if decision.get("allowed"):
            allowed += 1
        else:
            blocked += 1
            blocked_reasons[str(decision.get("reason", "unknown"))] += 1
        risk_counts[str(decision.get("risk", "unknown"))] += 1
        type_counts[str(event.get("event_type", "command"))] += 1
        target_counts[_event_target(event)] += 1

    return {
        "total": len(events),
        "allowed": allowed,
        "blocked": blocked,
        "risk_counts": dict(risk_counts),
        "event_type_counts": dict(type_counts),
        "top_targets": target_counts.most_common(10),
        "top_block_reasons": blocked_reasons.most_common(10),
    }


def _render_html(events: list[dict[str, Any]], stats: dict[str, Any]) -> str:
    rows = "\n".join(_render_event_row(event) for event in events[-100:][::-1])
    risk_cards = "\n".join(
        f"<div class='mini-card'><span>{_escape(risk)}</span><strong>{count}</strong></div>"
        for risk, count in sorted(stats["risk_counts"].items())
    )
    target_rows = "\n".join(
        f"<tr><td>{_escape(target)}</td><td>{count}</td></tr>"
        for target, count in stats["top_targets"]
    )
    reason_rows = "\n".join(
        f"<tr><td>{_escape(reason)}</td><td>{count}</td></tr>"
        for reason, count in stats["top_block_reasons"]
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AgentVault Security Dashboard</title>
  <style>
    :root {{
      --bg: #060706;
      --panel: #0d0e0c;
      --panel-2: #151008;
      --orange: #f5862a;
      --amber: #ffb957;
      --cyan: #65e7ff;
      --red: #ff4d4d;
      --text: #f7d19b;
      --muted: #9b6c3e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background:
        linear-gradient(rgba(245, 134, 42, .04) 1px, transparent 1px),
        linear-gradient(90deg, rgba(245, 134, 42, .04) 1px, transparent 1px),
        var(--bg);
      background-size: 42px 42px;
      color: var(--text);
      font-family: "Courier New", monospace;
    }}
    .shell {{ max-width: 1180px; margin: 28px auto; border: 2px solid var(--orange); background: rgba(8,9,8,.96); }}
    header {{ display: flex; justify-content: space-between; align-items: center; padding: 22px 28px; border-bottom: 2px solid var(--orange); }}
    h1 {{ margin: 0; color: var(--orange); letter-spacing: 4px; font-size: 30px; }}
    .status {{ color: var(--cyan); letter-spacing: 5px; }}
    main {{ padding: 28px; }}
    .hero {{ display: grid; grid-template-columns: 1.3fr .7fr; gap: 24px; margin-bottom: 24px; }}
    .card {{ border: 2px solid var(--orange); background: var(--panel); padding: 22px; box-shadow: 8px 8px 0 rgba(245,134,42,.18); }}
    .card h2 {{ color: var(--cyan); margin: 0 0 18px; font-size: 16px; letter-spacing: 6px; }}
    .metric-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; }}
    .metric strong {{ display: block; color: var(--amber); font-size: 48px; line-height: 1; }}
    .metric span {{ color: var(--muted); font-size: 14px; }}
    .blocked strong {{ color: var(--red); }}
    .mini-grid {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }}
    .mini-card {{ border: 1px solid var(--orange); padding: 12px; display: flex; justify-content: space-between; color: var(--cyan); }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ border-bottom: 1px solid rgba(245,134,42,.35); padding: 12px 10px; text-align: left; vertical-align: top; }}
    th {{ color: var(--orange); font-size: 13px; letter-spacing: 2px; }}
    td {{ color: var(--text); font-size: 14px; }}
    .pill {{ display: inline-block; padding: 3px 8px; border: 1px solid var(--cyan); color: var(--cyan); }}
    .pill.block {{ border-color: var(--red); color: var(--red); }}
    .split {{ display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin-bottom: 24px; }}
    code {{ color: var(--amber); }}
    @media (max-width: 820px) {{
      .hero, .split, .metric-grid {{ grid-template-columns: 1fr; }}
      .shell {{ margin: 0; border-left: 0; border-right: 0; }}
    }}
  </style>
</head>
<body>
  <div class="shell">
    <header>
      <h1>AGENTVAULT</h1>
      <div class="status">SECURITY REPORT</div>
    </header>
    <main>
      <section class="hero">
        <div class="card">
          <h2>RUNTIME ACTIONS</h2>
          <div class="metric-grid">
            <div class="metric"><strong>{stats["total"]}</strong><span>total events</span></div>
            <div class="metric"><strong>{stats["allowed"]}</strong><span>allowed</span></div>
            <div class="metric blocked"><strong>{stats["blocked"]}</strong><span>blocked</span></div>
          </div>
        </div>
        <div class="card">
          <h2>RISK LEVELS</h2>
          <div class="mini-grid">{risk_cards}</div>
        </div>
      </section>
      <section class="split">
        <div class="card">
          <h2>TOP TARGETS</h2>
          <table><tbody>{target_rows}</tbody></table>
        </div>
        <div class="card">
          <h2>BLOCK REASONS</h2>
          <table><tbody>{reason_rows}</tbody></table>
        </div>
      </section>
      <section class="card">
        <h2>RECENT EVENTS</h2>
        <table>
          <thead>
            <tr><th>Time</th><th>Decision</th><th>Risk</th><th>Target</th><th>Reason</th></tr>
          </thead>
          <tbody>{rows}</tbody>
        </table>
      </section>
    </main>
  </div>
</body>
</html>
"""


def _render_event_row(event: dict[str, Any]) -> str:
    decision = event.get("decision", {})
    allowed = bool(decision.get("allowed"))
    pill = "ALLOW" if allowed else "BLOCK"
    pill_class = "pill" if allowed else "pill block"
    return (
        "<tr>"
        f"<td>{_escape(str(event.get('timestamp', '')))}</td>"
        f"<td><span class='{pill_class}'>{pill}</span></td>"
        f"<td>{_escape(str(decision.get('risk', 'unknown')))}</td>"
        f"<td><code>{_escape(_event_target(event))}</code></td>"
        f"<td>{_escape(str(decision.get('reason', '')))}</td>"
        "</tr>"
    )


def _event_target(event: dict[str, Any]) -> str:
    if event.get("event_type") == "mcp_tool_call":
        return str(event.get("tool", "unknown-tool"))
    argv = event.get("argv")
    if isinstance(argv, list) and argv:
        return " ".join(str(part) for part in argv[:4])
    return str(event.get("command", "unknown-command"))


def _escape(value: str) -> str:
    return html.escape(value, quote=True)

