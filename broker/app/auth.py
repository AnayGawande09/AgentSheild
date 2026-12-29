import hmac

from fastapi import HTTPException, Request


def require_operator(request: Request):
    tok = request.headers.get("x-operator-token") or request.query_params.get("token") or ""
    if not hmac.compare_digest(tok, request.app.state.broker.operator_token):
        raise HTTPException(status_code=401, detail="unauthorised")


def require_run(request: Request, run_id: str):
    auth = request.headers.get("authorization", "")
    tok = auth[7:] if auth.lower().startswith("bearer ") else ""
    # identical response for unknown run and wrong token
    if not request.app.state.broker.check_run_token(run_id, tok):
        raise HTTPException(status_code=401, detail="unauthorised")
