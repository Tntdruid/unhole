"""Læser appens filer med Home Assistants egen kode. Køres af GitHub inde i Supervisors billede med repoet i /r."""
import pathlib

from supervisor.apps.validate import SCHEMA_APP_CONFIG, SCHEMA_APP_TRANSLATIONS
from supervisor.store.validate import SCHEMA_REPOSITORY_CONFIG
from supervisor.utils.yaml import read_yaml_file

ROOT = pathlib.Path("/r")
# Home Assistant leder efter config.* i alle mapper, og hver fil bliver til en app
found = [p for p in ROOT.glob("**/config.*") if p.suffix in (".yaml", ".yml", ".json")]
assert found == [ROOT / "config.yaml"], found
app = SCHEMA_APP_CONFIG(read_yaml_file(ROOT / "config.yaml"))
assert app["ingress"] and app["panel_admin"] and app["host_network"], "kun administratorer må se websiden"
SCHEMA_REPOSITORY_CONFIG(read_yaml_file(ROOT / "repository.yaml"))
for language in ("en", "da"):
    SCHEMA_APP_TRANSLATIONS(read_yaml_file(ROOT / "translations" / (language + ".yaml")))
print("OK    Home Assistant kan læse appen, version", app["version"])
