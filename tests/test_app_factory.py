from conftest import login
from netguard import create_app


def test_factory_isolates_login_limits_and_keeps_workers_stopped(test_app):
    first, _ = test_app
    first.config["LOGIN_ATTEMPT_LIMIT"] = 1
    second = create_app({"TESTING": True, "LOGIN_ATTEMPT_LIMIT": 1})
    first_client = first.test_client()
    second_client = second.test_client()

    assert first.extensions["scan_worker"] is not second.extensions["scan_worker"]
    assert first_client.get("/healthz").get_json()["worker"] is False
    assert second_client.get("/healthz").get_json()["worker"] is False
    assert login(first_client, "unknown", "invalid").status_code == 401
    assert login(first_client, "unknown", "invalid").status_code == 429
    assert login(second_client, "unknown", "invalid").status_code == 401
