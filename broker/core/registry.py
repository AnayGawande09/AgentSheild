"""Pinned tool registry. The manifest hash is checked at startup; there is no mutation API."""
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import yaml

from broker.core.schemas import MODELS


class RegistryIntegrityError(Exception):
    pass


@dataclass(frozen=True)
class Tool:
    name: str
    version: str
    action_class: str
    side_effect: bool
    outward: bool
    args_model: type
    output_model: type
    schema_hash: str


def _schema_hash(model) -> str:
    return hashlib.sha256(json.dumps(model.model_json_schema(), sort_keys=True).encode()).hexdigest()


def _manifest_bytes(config_dir: Path) -> bytes:
    """Manifest bytes with CRLF folded to LF, so a Windows checkout (git autocrlf) hashes the same as the pinned LF file."""
    return (config_dir / "registry.yaml").read_bytes().replace(b"\r\n", b"\n")


class Registry:
    def __init__(self, config_dir: Path):
        config_dir = Path(config_dir)
        raw = _manifest_bytes(config_dir)
        pin_file = config_dir / "registry.sha256"
        if not pin_file.exists() or pin_file.read_text().strip() != hashlib.sha256(raw).hexdigest():
            raise RegistryIntegrityError("registry manifest does not match its pinned hash")
        tools = {}
        for e in yaml.safe_load(raw):
            args_model, out_model = MODELS[e["args_model"]], MODELS[e["output_model"]]
            tools[e["name"]] = Tool(
                name=e["name"], version=e["version"], action_class=e["action_class"],
                side_effect=e["side_effect"], outward=e["outward"],
                args_model=args_model, output_model=out_model, schema_hash=_schema_hash(args_model),
            )
        self._tools = tools

    def get(self, name):
        return self._tools.get(name) if isinstance(name, str) else None

    def verify(self, tool: Tool) -> bool:
        cur = self._tools.get(tool.name)
        return cur is not None and cur.schema_hash == tool.schema_hash == _schema_hash(tool.args_model)

    def names(self):
        return list(self._tools)


def pin(config_dir: Path) -> str:
    config_dir = Path(config_dir)
    h = hashlib.sha256(_manifest_bytes(config_dir)).hexdigest()
    (config_dir / "registry.sha256").write_text(h + "\n")
    return h


if __name__ == "__main__":
    import sys
    print(pin(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent.parent / "config"))
