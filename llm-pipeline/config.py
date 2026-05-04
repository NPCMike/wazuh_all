"""Load pipeline configuration from the project .env file."""
from pathlib import Path
import os

def _load_env(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip())

# Load from project root .env (two levels up from this file)
_load_env(Path(__file__).parent.parent / ".env")

WAZUH_MANAGER_IP   = os.environ.get("WAZUH_MANAGER_IP", "192.168.68.132")
WAZUH_ADMIN_USER   = os.environ.get("WAZUH_ADMIN_USER", "admin")
WAZUH_ADMIN_PASS   = os.environ.get("WAZUH_ADMIN_PASSWORD", "")

EDGEX_HOST_IP      = os.environ.get("EDGEX_HOST_IP", "192.168.68.129")
EDGEX_SSH_USER     = os.environ.get("EDGEX_SSH_USER", "edgex")
EDGEX_SSH_KEY      = os.environ.get("EDGEX_SSH_KEY", str(Path.home() / ".ssh/edgex_pipeline_rsa"))

PIPELINE_ALERTS_FILE = Path(os.environ.get("PIPELINE_ALERTS_FILE", "/var/ossec/logs/alerts/alerts.json"))
PIPELINE_OUTPUT_DIR  = Path(os.environ.get("PIPELINE_OUTPUT_DIR", Path(__file__).parent / "output"))

OLLAMA_URL   = os.environ.get("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen3:8b")

EDGEX_CONTAINERS = [
    "edgex-core-data",
    "edgex-core-metadata",
    "edgex-core-command",
    "edgex-core-keeper",
    "edgex-app-rules-engine",
    "edgex-mqtt-broker",
    "edgex-nginx",
    "edgex-ui-go",
    "edgex-kuiper",
    "edgex-device-virtual",
    "edgex-device-rest",
]

EDGEX_SERVICES = {
    "core-data":     59880,
    "core-metadata": 59881,
    "core-command":  59882,
    "core-keeper":   59890,
}
