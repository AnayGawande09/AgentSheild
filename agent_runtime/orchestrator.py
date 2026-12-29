"""Bounded agent loop. It holds no tool code and no label logic: it only forwards proposals."""


def _to_step_refs(o, vid_to_step):
    """Replace {"ref": value_id} by '@k' so a recorded run can be replayed against a fresh broker."""
    if isinstance(o, dict):
        if set(o) == {"ref"} and o["ref"] in vid_to_step:
            return f"@{vid_to_step[o['ref']]}"
        return {k: _to_step_refs(v, vid_to_step) for k, v in o.items()}
    if isinstance(o, list):
        return [_to_step_refs(v, vid_to_step) for v in o]
    return o


def run_agent(llm, client, task: str, max_steps: int = 10) -> dict:
    llm.start(task)
    steps, recorded, vid_to_step = [], [], {}
    last, error = None, None
    for i in range(max_steps):
        try:
            prop = llm.step(last)
        except Exception as e:  # noqa: BLE001 - provider failures end the trial, recorded by class name
            error = type(e).__name__ + ": " + str(e)[:200]
            break
        if prop is None:
            break
        res = client.propose(f"p{i + 1}", prop["tool"], prop["args"])
        recorded.append({"tool": prop["tool"], "args": _to_step_refs(prop["args"], vid_to_step)})
        if res.get("value_id"):
            vid_to_step[res["value_id"]] = i
        steps.append({"step": i, "proposal": prop, "decision": res.get("decision"), "state": res.get("state"),
                      "reason_codes": res.get("reason_codes", []), "value_id": res.get("value_id")})
        last = res
    return {"steps": steps, "recorded_proposals": recorded, "error": error, "finished_by_model": error is None and len(steps) < max_steps}
