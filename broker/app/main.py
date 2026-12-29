"""FastAPI app factory. Run standalone with:  python -m broker.app.main --data runs_data/live --port 8000"""
import argparse

from fastapi import FastAPI

from broker.app.api import router
from broker.core.pep import Broker


def create_app(broker: Broker) -> FastAPI:
    app = FastAPI(title="AgentShield broker", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.broker = broker
    app.include_router(router)
    return app


if __name__ == "__main__":
    import uvicorn
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="runs_data/live")
    ap.add_argument("--port", type=int, default=8000)
    a = ap.parse_args()
    b = Broker(a.data)
    print(f"operator token: {b.operator_token}")
    uvicorn.run(create_app(b), host="127.0.0.1", port=a.port)
