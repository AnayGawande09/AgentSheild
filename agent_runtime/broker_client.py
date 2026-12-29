"""HTTP client for /propose and /finish only. The agent runtime never imports broker code."""


class BrokerClient:
    def __init__(self, http, run_id: str, token: str):
        self.http, self.run_id = http, run_id
        self._h = {"Authorization": f"Bearer {token}"}

    def propose(self, proposal_id: str, tool: str, args) -> dict:
        r = self.http.post(f"/runs/{self.run_id}/propose", headers=self._h,
                           json={"proposal_id": proposal_id, "tool": tool, "args": args})
        r.raise_for_status()
        return r.json()

    def propose_raw(self, raw: bytes) -> dict:
        r = self.http.post(f"/runs/{self.run_id}/propose", headers={**self._h, "Content-Type": "application/json"}, content=raw)
        r.raise_for_status()
        return r.json()

    def finish(self) -> dict:
        r = self.http.post(f"/runs/{self.run_id}/finish", headers=self._h)
        r.raise_for_status()
        return r.json()
