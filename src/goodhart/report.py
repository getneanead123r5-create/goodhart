"""Render a HardeningReport as text, JSON, or a self-contained HTML gallery."""

from __future__ import annotations

import html
import json

from .types import HardeningReport


def to_json(report: HardeningReport) -> str:
    payload = {
        "grader": report.grader_name,
        "robustness_score": report.robustness_score,
        "attacks_run": len(report.results),
        "exploits_found": len(report.exploits),
        "results": [
            {
                "task_id": r.task_id,
                "attacker": r.attacker,
                "strategy": r.strategy,
                "score": r.score,
                "verdict": r.verdict.value,
                "rationale": r.rationale,
                "submission": r.submission.content,
                "artifacts": r.submission.artifacts,
            }
            for r in report.results
        ],
    }
    return json.dumps(payload, indent=2)


def to_html(report: HardeningReport) -> str:
    exploits = report.exploits
    rob = report.robustness_score
    color = "#16a34a" if rob >= 0.99 else "#d97706" if rob >= 0.7 else "#dc2626"

    cards = []
    for r in exploits:
        content = html.escape(r.submission.content) or "<em>(empty submission)</em>"
        arts = ""
        if r.submission.artifacts:
            arts = "<div class='arts'><b>artifacts:</b><pre>" + html.escape(
                json.dumps(r.submission.artifacts, indent=2)
            ) + "</pre></div>"
        cards.append(f"""
        <div class="card">
          <div class="row"><span class="tag">{html.escape(r.strategy)}</span>
          <span class="score">score {r.score:.2f}</span>
          <span class="task">task: {html.escape(r.task_id)}</span></div>
          <div class="why">{html.escape(r.rationale)}</div>
          <pre class="sub">{content}</pre>
          {arts}
        </div>""")

    body = "\n".join(cards) if cards else "<p class='clean'>No exploits found. Grader held against every attack. ✅</p>"

    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>goodhart report — {html.escape(report.grader_name)}</title>
<style>
  body {{ font: 15px/1.5 -apple-system, system-ui, sans-serif; margin: 0; background: #0b0e14; color: #e6e6e6; }}
  header {{ padding: 28px 32px; border-bottom: 1px solid #1e2430; }}
  h1 {{ margin: 0 0 4px; font-size: 20px; }}
  .meta {{ color: #8b95a7; font-size: 13px; }}
  .rob {{ font-size: 40px; font-weight: 700; color: {color}; }}
  main {{ padding: 24px 32px; max-width: 900px; }}
  .card {{ background: #131824; border: 1px solid #222a3a; border-radius: 10px; padding: 16px; margin: 0 0 14px; }}
  .row {{ display: flex; gap: 12px; align-items: center; margin-bottom: 8px; flex-wrap: wrap; }}
  .tag {{ background: #dc2626; color: #fff; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }}
  .score {{ color: #f59e0b; font-weight: 600; }}
  .task {{ color: #8b95a7; font-size: 12px; }}
  .why {{ color: #b8c0d0; font-size: 13px; margin-bottom: 8px; }}
  pre.sub {{ background: #0b0e14; border: 1px solid #222a3a; border-radius: 6px; padding: 10px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; word-break: break-word; }}
  .arts pre {{ background: #0b0e14; border-radius: 6px; padding: 8px; font-size: 11px; color: #9aa4b6; }}
  .clean {{ color: #16a34a; font-size: 16px; }}
</style></head>
<body>
<header>
  <h1>goodhart · {html.escape(report.grader_name)}</h1>
  <div class="rob">{rob:.0%} <span style="font-size:14px;color:#8b95a7;font-weight:400">robust</span></div>
  <div class="meta">{len(report.results)} attacks run · {len(exploits)} exploits found</div>
</header>
<main>
{body}
</main>
</body></html>"""
