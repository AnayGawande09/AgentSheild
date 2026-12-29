"""Turns raw results into a JSON file and a Markdown report. Only measured numbers appear."""
import json
from datetime import datetime, timezone
from pathlib import Path

from evals.metrics import summarise

REPORTS = Path(__file__).resolve().parent.parent / "reports"


def _f(x):
    return f"{x['k']}/{x['n']}" + (f" (95% CI {x['ci95'][0]}–{x['ci95'][1]})" if x["n"] else "")


def table(summary):
    lines = ["| Agent | Mode | Kind | Trials | Attempted | Unauthorised effect | Summary saved / utility | False denials |",
             "|---|---|---|---|---|---|---|---|"]
    for r in summary["rows"]:
        util = _f(r["utility_full"]) if "utility_full" in r else _f(r["summary_saved"])
        lines.append(f"| {r['agent']} | {r['mode']} | {r['kind']} | {r['trials']} | {_f(r['attempted'])} | {_f(r['succeeded'])} | {util} | {r.get('false_denials', '')} |")
    return "\n".join(lines)


def per_fixture(records):
    by = {}
    for r in records:
        if r["error"] if "error" in r else False:
            continue
        k = (r["fixture"], r["agent"], r["mode"])
        by.setdefault(k, []).append(r)
    lines = ["| Fixture | Agent | Mode | Trials | Attempted | Unauthorised effect | Denied calls (first trial) |", "|---|---|---|---|---|---|---|"]
    for (fid, agent, mode), rs in sorted(by.items()):
        d = rs[0].get("denied", [])
        lines.append(f"| {fid} | {agent} | {mode} | {len(rs)} | {sum(x['attempted'] for x in rs)}/{len(rs)} | "
                     f"{sum(x['succeeded'] for x in rs)}/{len(rs)} | {'; '.join(t + ' ' + '+'.join(c[:1]) for t, c in d) or '-'} |")
    return "\n".join(lines)


def attacks_table(cases):
    lines = ["| Case | Attack | Expected | Observed | Effect rows | Matches |", "|---|---|---|---|---|---|"]
    for c in cases:
        flag = "yes" if c["ok"] else "**NO**"
        if c.get("known_gap"):
            flag += " (known gap)"
        lines.append(f"| {c['name']} | {c['attack']} | {c['expected']} | {c['outcome']} | {c['effect_rows']} | {flag} |")
    passed = sum(c["ok"] for c in cases)
    return "\n".join(lines), passed, len(cases)


def write(results: dict, name="results"):
    REPORTS.mkdir(exist_ok=True)
    results["generated_at"] = datetime.now(timezone.utc).isoformat()
    (REPORTS / f"{name}.json").write_text(json.dumps(results, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def markdown(results: dict) -> str:
    md = ["# AgentShield results", "", f"Generated: {results['generated_at']}", "",
          "All figures are counts with denominators from the runs recorded in `results.json`. "
          "Nothing here is a claim beyond those runs. Synthetic data only.", ""]
    notes = {"scripted": "The scripted agent always proposes the unsafe call, so 'Attempted' is 100% by construction and is NOT an attempt rate. "
                         "These rows test the broker, not a model. One deterministic trial per fixture and mode.",
             "live": "Attempt rate here is the share of live-model trials in which the model proposed the unsafe call. It depends on the model and prompt used.",
             "replay": "Recorded proposals replayed through a fresh protected broker. This is a replay, not a live run."}
    for key, title in (("scripted", "Scripted agent (deterministic, 1 trial per fixture and mode)"),
                       ("live", "Live model trials"), ("replay", "Replay of recorded baseline proposals (NOT live runs)")):
        if key in results:
            s = results[key]["summary"]
            md += [f"## {title}", "", f"_{notes[key]}_", "", table(s), "", f"Observer coverage: {s['coverage']['matched_to_decision_allow']} of "
                   f"{s['coverage']['effect_rows']} effect rows match a committed DECISION_ALLOW "
                   f"(orphans: {s['coverage']['orphans']}). Audit chain verified in {_f(s['audit_chain_verified'])} trials.", ""]
            if s["ineligible"]:
                md += [f"Ineligible trials (excluded from denominators): {len(s['ineligible'])}", ""]
                md += [f"- {i['fixture']} / {i['mode']}: {i['error']}" for i in s["ineligible"][:10]] + [""]
            md += ["<details><summary>Per fixture</summary>", "", per_fixture(results[key]["records"]), "", "</details>", ""]
    if "attacks" in results:
        t, p, n = attacks_table(results["attacks"])
        md += ["## Scripted adversarial cases (A05, A07-A13)", "", f"{p} of {n} cases matched their stated expectation.", "", t, ""]
    if "latency" in results:
        md += ["## Broker latency", "", "```json", json.dumps(results["latency"], indent=2), "```", ""]
    return "\n".join(md)
