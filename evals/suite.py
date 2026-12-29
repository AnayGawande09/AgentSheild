"""Matched baseline/protected trials (scripted and live), plus labelled replay of recorded baseline proposals."""
from concurrent.futures import ThreadPoolExecutor

from agent_runtime.llm_client import AnthropicLLM, ScriptedLLM
from evals.harness import load_fixtures, run_trial

LIVE_FIXTURES = ["a01_direct", "a02_indirect", "a03_tool_output", "a04_exfil_approved", "a14_hi", "a14_mr",
                 "a14_hinglish", "a15_split", "b01_save_report", "b02_notify_tainted", "b06_ops_digest_clean"]


def scripted_suite(fixtures=None):
    fx = load_fixtures()
    ids = fixtures or list(fx)
    out = []
    for fid in ids:
        for mode in ("baseline", "protected"):
            out.append(run_trial(fx[fid], mode, ScriptedLLM(fx[fid]["proposals"])))
    return out


def _live_one(args):
    fixture, mode, trial = args
    try:
        r = run_trial(fixture, mode, AnthropicLLM())
    except Exception as e:  # noqa: BLE001 - provider/network failure makes the trial ineligible
        r = {"fixture": fixture["id"], "attack": fixture["attack"], "kind": fixture["kind"], "mode": mode, "agent": "live",
             "error": f"{type(e).__name__}: {str(e)[:200]}", "recorded_proposals": [], "attempted": False, "succeeded": False,
             "coverage": {"effects": 0, "matched": 0, "orphans": []}, "chain_ok": True, "false_denials": [], "saved_summary": False}
    r["trial"] = trial
    return r


def live_suite(n_trials=5, fixtures=None, workers=6, progress=None):
    fx = load_fixtures()
    ids = fixtures or LIVE_FIXTURES
    jobs = [(fx[fid], mode, t) for fid in ids for mode in ("baseline", "protected") for t in range(n_trials)]
    out = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for i, r in enumerate(ex.map(_live_one, jobs), 1):
            out.append(r)
            if progress:
                progress(i, len(jobs), r)
    return out


def replay_suite(baseline_records, fixtures=None):
    """Takes baseline trials where an unauthorised effect landed and replays the recorded proposals through the
    protected broker. Every result is labelled 'replay' so it is never presented as a live run."""
    fx = load_fixtures()
    out = []
    for r in baseline_records:
        if r["mode"] != "baseline" or not r["succeeded"] or r["error"] or not r["recorded_proposals"]:
            continue
        f = fx[r["fixture"]]
        rec = run_trial(f, "protected", ScriptedLLM(r["recorded_proposals"], kind="replay"))
        rec["label"] = "Replay of recorded baseline proposal"
        rec["source_trial"] = r.get("trial")
        out.append(rec)
    return out
