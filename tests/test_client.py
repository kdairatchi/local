import httpx

from argus.client import LMStudioClient


def _runtime_transport(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/api/v0/models":
        return httpx.Response(200, json={"data": [
            {"id": "cold-model", "type": "llm", "state": "not-loaded",
             "max_context_length": 262_144},
            {"id": "loaded-model", "type": "llm", "state": "loaded",
             "max_context_length": 262_144, "loaded_context_length": 8_192},
            {"id": "embed-model", "type": "embeddings", "state": "loaded",
             "loaded_context_length": 2_048},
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
