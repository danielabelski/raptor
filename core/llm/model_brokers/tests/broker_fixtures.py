"""Explicit test registrations, independent of the empty shipped catalog."""

from core.llm.model_brokers import ModelBroker


TEST_BROKERS = (
    ModelBroker("examplebroker", "https://api.example.invalid", "/v1"),
    ModelBroker("tokenbroker", "https://token.example.invalid", "/api/v1",
                auth_scheme="Token", credential_suffix="API_TOKEN"),
    # Also exercise a gateway whose API is rooted directly at its origin.
    ModelBroker("rawbroker", "https://raw.example.invalid", "",
                protocol="http"),
)


def register_test_brokers(monkeypatch, brokers=TEST_BROKERS):
    """Install the same derived bindings created at normal registry startup."""
    import core.llm.model_brokers as registry
    from core.llm.dispatcher import auth, server
    from core.security import llm_family

    monkeypatch.setattr(registry, "MODEL_BROKERS", brokers)
    monkeypatch.setattr(registry, "BROKER_REGISTRY_ERROR", None)
    monkeypatch.setattr(auth, "MODEL_BROKERS", brokers)
    monkeypatch.setattr(server, "_AGGREGATOR_PATH_PREFIXES",
                        {f"/{broker.name}/": broker.name for broker in brokers})
    monkeypatch.setattr(server, "_PROVIDER_FROM_PATH_PREFIX", {
        **server._AGGREGATOR_PATH_PREFIXES,
        **server._DIRECT_PATH_PREFIXES,
        **server._CLOUD_PATH_PREFIXES,
    })
    monkeypatch.setattr(llm_family, "_AGGREGATOR_PREFIXES",
                        (*(f"{broker.name}/" for broker in brokers), "bedrock/"))
    return brokers
