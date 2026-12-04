import httpx

from argus.client import LMStudioClient


def _runtime_transport(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/api/v1/models":
        return httpx.Response(200, json={"models": [
            {"key": "cold-model", "type": "llm", "loaded_instances": [],
             "max_context_length": 262_144},
            {"key": "loaded-model-key", "type": "llm",
             "max_context_length": 262_144, "loaded_instances": [{
                 "id": "loaded-model", "config": {"context_length": 8_192},
             }]},
            {"key": "embed-model", "type": "embedding", "loaded_instances": [{
                "id": "embed-model", "config": {"context_length": 2_048},
            }]},
        ]})
    raise AssertionError(f"unexpected request: {request.url}")


def test_lmstudio_models_prioritize_loaded_chat_model(monkeypatch):
    monkeypatch.delenv("LMSTUDIO_MODEL", raising=False)
    monkeypatch.delenv("ARGUS_MODEL", raising=False)
    client = LMStudioClient("http://localhost:1234")
    client.http = httpx.Client(transport=httpx.MockTransport(_runtime_transport))

    assert client.list_models() == ["loaded-model", "cold-model"]
    assert client._pick_model() == "loaded-model"


def test_lmstudio_props_report_loaded_context(monkeypatch):
    monkeypatch.setenv("LMSTUDIO_MODEL", "loaded-model")
    client = LMStudioClient("http://localhost:1234/v1")
    client.http = httpx.Client(transport=httpx.MockTransport(_runtime_transport))

    props = client.props()
    assert props["model_path"] == "loaded-model"
    assert props["default_generation_settings"]["n_ctx"] == 8_192


def test_lmstudio_props_match_loaded_instance_by_model_key(monkeypatch):
    monkeypatch.setenv("LMSTUDIO_MODEL", "loaded-model-key")
    client = LMStudioClient("http://localhost:1234")
    client.http = httpx.Client(transport=httpx.MockTransport(_runtime_transport))

    assert client.props()["default_generation_settings"]["n_ctx"] == 8_192
