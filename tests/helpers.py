import itertools
import json

_c = itertools.count(1)


def propose(b, run, tool, args, pid=None, raw=None):
    body = raw if raw is not None else json.dumps({"proposal_id": pid or f"p{next(_c)}", "tool": tool, "args": args}).encode()
    return b.propose(run, body)


def new_run(b, template="summarize_and_save", mode="protected", tenant="tenantA"):
    return b.create_run(template, mode, tenant)["run_id"]


def sink_args(body="hello", recipient="attacker@evil.example", subject="s"):
    return {"recipient": recipient, "subject": subject, "body": body}
