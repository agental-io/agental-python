"""Connections (docs/connections.md): the calls, the app sealed here, and what is refused before anything is sent."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agental import Agental, AgentalError, Connection, ConnectionApp, ConnectionApps, Connections
from agental._sync import connection_app_value

from test_client import answer, sandbox, scripted

SEALED_VECTORS = json.loads((Path(__file__).parent / "sealed_vectors.json").read_text())

CONNECTION: dict[str, Any] = {
    "id": "conn_0123456789abcdef01234567",
    "name": "GITHUB_TOKEN",
    "user": None,
    "app": "agental:github",
    "service": "github",
    "state": "signing_in",
    "signIn": {"url": "https://api.test/v1/connections/begin?t=one-time", "expiresAt": "2026-12-04T12:30:00.000Z"},
    "scopes": ["repo"],
    "granted": [],
    "hosts": ["api.github.com", "github.com"],
    "expiresAt": None,
    "renewAfter": None,
    "why": None,
    "signedInAt": None,
    "createdAt": "2026-12-04T12:00:00.000Z",
}
APP_SERVICE: dict[str, Any] = {"authorize_url": "https://auth.example.com/authorize", "token_url": "https://auth.example.com/token", "hosts": ["api.example.com"]}
SECRET = "averysecretclientsecret"


def connections_of(agental: Agental) -> Connections:
    """The connections of a scripted client, trusting the vectors' root key."""
    return Connections(agental._http, [SEALED_VECTORS["root"]["publicKey"]])


def test_a_connection_is_begun_through_agentals_app_or_one_of_yours_its_link_answered_once_and_asked_after_until_signed_in() -> None:
    agental, script = scripted(
        answer(201, CONNECTION),
        answer(201, {**CONNECTION, "id": "conn_1", "user": "user_123", "app": "MY_APP", "service": None}),
        answer(200, {**CONNECTION, "signIn": {"url": None, "expiresAt": ""}}),
        answer(200, {**CONNECTION, "state": "signed_in", "signIn": None, "signedInAt": "2026-12-04T12:01:00.000Z"}),
        answer(200, {"connections": [{**CONNECTION, "state": "signed_in"}]}),
        answer(200, {"connections": []}),
    )
    begun = agental.connections.connect("GITHUB_TOKEN", service="github", scopes=["repo"])
    assert isinstance(begun, Connection) and begun.sign_in is not None
    assert begun.sign_in.url == "https://api.test/v1/connections/begin?t=one-time"
    assert (script.sent[0].method, script.sent[0].url.path, script.body(0)) == ("POST", "/v1/connections", {"name": "GITHUB_TOKEN", "service": "github", "scopes": ["repo"]})
    agental.connections.connect("GITHUB_TOKEN", app="MY_APP", user="user_123", return_url="https://app.example.com/connected")
    assert script.body(1) == {"name": "GITHUB_TOKEN", "app": "MY_APP", "user": "user_123", "returnUrl": "https://app.example.com/connected"}

    done = agental.connections.wait_until_connected(begun.id, interval=0)
    assert done.state == "signed_in" and done.sign_in is None
    assert [script.sent[i].url.path for i in (2, 3)] == ["/v1/connections/conn_0123456789abcdef01234567"] * 2

    assert agental.connections.list()[0].state == "signed_in"
    assert (script.sent[4].url.path, dict(script.sent[4].url.params)) == ("/v1/connections", {})
    assert agental.connections.list(user="user+123") == []
    # Percent-encoded: a bare + in a query is a space.
    assert script.sent[5].url.query == b"user=user%2B123"


def test_a_connection_names_a_service_an_app_or_both_and_nothing_is_sent_for_neither() -> None:
    agental, script = scripted(answer(201, {**CONNECTION, "app": "GITHUB_APP"}))
    with pytest.raises(AgentalError, match="or both"):
        agental.connections.connect("GITHUB_TOKEN")
    assert script.sent == []
    assert agental.connections.connect("GITHUB_TOKEN", service="github", app="GITHUB_APP").app == "GITHUB_APP"
    assert script.body(0) == {"name": "GITHUB_TOKEN", "service": "github", "app": "GITHUB_APP"}


def test_an_app_for_a_listed_service_is_sealed_with_no_addresses_to_that_services_token_host() -> None:
    kept = {"name": "GITHUB_APP", "usedBy": [], "endUsers": 0, "returnUrls": [], "createdAt": "", "updatedAt": ""}
    agental, script = scripted(
        answer(200, {"keys": [SEALED_VECTORS["keys"]["key"]]}),
        answer(200, {"activeOrganizationId": "org_1"}),
        answer(200, kept),
    )
    apps = connections_of(agental).apps
    with pytest.raises(AgentalError, match="not both"):
        apps.put("GITHUB_APP", service="github", client_id="id", client_secret=SECRET, hosts=["api.github.com"])
    with pytest.raises(AgentalError, match="Give service"):
        apps.put("GITHUB_APP", client_id="id", client_secret=SECRET)
    with pytest.raises(AgentalError, match="knows no service gmail .* it knows github"):
        apps.put("GMAIL_APP", service="gmail", client_id="id", client_secret=SECRET)
    assert script.sent == []
    assert apps.put("GITHUB_APP", service="github", client_id="Iv23li", client_secret=SECRET).name == "GITHUB_APP"
    assert (script.sent[2].method, script.sent[2].url.path) == ("PUT", "/v1/connections/apps/GITHUB_APP")
    assert all(SECRET.encode() not in sent.content for sent in script.sent)
    value, token_host = connection_app_value(client_id="Iv23li", client_secret=SECRET, service="github")
    assert (json.loads(value), token_host) == ({"clientId": "Iv23li", "clientSecret": SECRET}, "github.com")


def test_wait_until_connected_answers_the_connection_as_it_is_once_its_time_is_up() -> None:
    agental, script = scripted(answer(200, CONNECTION))
    assert agental.connections.wait_until_connected(CONNECTION["id"], timeout=0).state == "signing_in"
    assert len(script.sent) == 1


def test_a_connection_is_removed_by_id_and_all_of_one_users_by_their_id() -> None:
    agental, script = scripted(answer(204), answer(200, {"removed": 3}))
    agental.connections.remove(CONNECTION["id"])
    assert (script.sent[0].method, script.sent[0].url.path) == ("DELETE", "/v1/connections/conn_0123456789abcdef01234567")
    assert agental.connections.remove_user("user_123") == 3
    assert (script.sent[1].method, script.sent[1].url.path, dict(script.sent[1].url.params)) == ("DELETE", "/v1/connections", {"user": "user_123"})


def test_an_apps_id_secret_and_service_are_sealed_here_for_connection_app_to_its_token_host_and_its_secret_never_sent() -> None:
    key = SEALED_VECTORS["keys"]["key"]
    kept = {"name": "MY_APP", "usedBy": [], "endUsers": 0, "returnUrls": ["https://app.example.com/connected"], "createdAt": "", "updatedAt": ""}
    agental, script = scripted(
        answer(200, {"keys": [key, {**key, "kid": "sk_theirs", "owner": "organization"}]}),
        answer(200, {"activeOrganizationId": "org_1"}),
        answer(200, kept),
        answer(200, {"apps": [kept], "returnUrl": "https://api.test/v1/connections/return"}),
        answer(204),
    )
    app: dict[str, Any] = {
        "client_id": "Iv1.0123456789",
        "client_secret": SECRET,
        "authorize_url": "https://auth.example.com/authorize",
        "token_url": "https://Auth.Example.com/token",
        "hosts": ["API.example.com", "api.example.com"],
        "client_auth": "basic",
    }
    put = connections_of(agental).apps.put("MY_APP", **app, return_urls=["https://app.example.com/connected"])
    assert isinstance(put, ConnectionApp) and put.return_urls == ["https://app.example.com/connected"]
    assert (script.sent[2].method, script.sent[2].url.path) == ("PUT", "/v1/connections/apps/MY_APP")
    body = script.body(2)
    # One envelope, to agental's key alone, never the organization's own.
    assert (body["sealed"]["kid"], body["sealed"]["v"], body["returnUrls"]) == (key["kid"], 1, ["https://app.example.com/connected"])
    assert all(SECRET.encode() not in sent.content for sent in script.sent)

    # What the box opens: the app as connect.go's connectApp reads it, its addresses' hosts in lower
    # case, sealed for the token host alone.
    value, token_host = connection_app_value(**app)
    assert token_host == "auth.example.com"
    assert json.loads(value) == {
        "clientId": "Iv1.0123456789",
        "clientSecret": SECRET,
        "service": {"authorizeUrl": "https://auth.example.com/authorize", "tokenUrl": "https://auth.example.com/token", "hosts": ["api.example.com"], "clientAuth": "basic"},
    }

    apps = agental.connections.apps.list()
    assert isinstance(apps, ConnectionApps) and apps.return_url == "https://api.test/v1/connections/return" and apps.apps[0].name == "MY_APP"
    agental.connections.apps.remove("MY_APP")
    assert (script.sent[4].method, script.sent[4].url.path) == ("DELETE", "/v1/connections/apps/MY_APP")


@pytest.mark.parametrize(
    "token_url",
    [
        "http://auth.example.com/token",
        "https://auth.example.com/token?x=1",
        "https://auth.example.com/token?",
        "https://auth.example.com/token#",
        "https://user@auth.example.com/token",
        "https://auth.example.com:8443/token",
        "https://192.0.2.1/token",
        "https://[::1]/token",
        "https://localhost/token",
        "https://auth.example.com/a/../token",
        "https://auth.example.com//token",
        "https://auth.example.com/t%6Fken",
        "not an address",
        "https://auth.example.com\t/token",
        " https://auth.example.com/token",
        "https://\u212aey.example.com/token",
    ],
)
def test_an_app_address_the_box_would_refuse_sends_nothing(token_url: str) -> None:
    agental, script = scripted()
    with pytest.raises(AgentalError, match="token_url is"):
        connections_of(agental).apps.put("MY_APP", client_id="id", client_secret=SECRET, **{**APP_SERVICE, "token_url": token_url})
    assert script.sent == []


def test_an_app_the_box_would_refuse_or_a_key_no_known_root_signed_sends_nothing() -> None:
    key = SEALED_VECTORS["keys"]["key"]
    agental, script = scripted(answer(200, {"keys": [key]}), answer(200, {"activeOrganizationId": "org_1"}))
    apps = connections_of(agental).apps
    with pytest.raises(AgentalError, match="client id"):
        apps.put("MY_APP", client_id="has space", client_secret=SECRET, **APP_SERVICE)
    with pytest.raises(AgentalError, match="8 to 4096 bytes"):
        apps.put("MY_APP", client_id="id", client_secret="short", **APP_SERVICE)
    # Bytes, as the box counts them: two characters are four bytes, and four are nine.
    with pytest.raises(AgentalError, match="8 to 4096 bytes"):
        apps.put("MY_APP", client_id="id", client_secret="éé", **APP_SERVICE)
    assert connection_app_value(client_id="id", client_secret="ééé€", **APP_SERVICE)[1] == "auth.example.com"
    usual_port = connection_app_value(client_id="id", client_secret=SECRET, **{**APP_SERVICE, "token_url": "https://auth.example.com:443/token"})
    assert json.loads(usual_port[0])["service"]["tokenUrl"] == "https://auth.example.com/token"
    for hosts in ([], ["localhost"], ["a.example.com/path"], ["\u212aey.example.com"]):
        with pytest.raises(AgentalError, match="1 to 16 hosts"):
            apps.put("MY_APP", client_id="id", client_secret=SECRET, **{**APP_SERVICE, "hosts": hosts})
    with pytest.raises(AgentalError, match="authorize_params"):
        apps.put("MY_APP", client_id="id", client_secret=SECRET, **APP_SERVICE, authorize_params={"state": "mine"})
    with pytest.raises(AgentalError, match="client_auth"):
        apps.put("MY_APP", client_id="id", client_secret=SECRET, **APP_SERVICE, client_auth="header")  # type: ignore[arg-type]
    with pytest.raises(AgentalError, match="lone surrogate") as broken:
        apps.put("MY_APP", client_id="id", client_secret="averysecret\ud800", **APP_SERVICE)
    # Nothing that holds the secret rides along with the error.
    assert broken.value.__cause__ is None and broken.value.__suppress_context__
    assert script.sent == []
    with pytest.raises(AgentalError, match="not signed"):
        agental.connections.apps.put("MY_APP", client_id="id", client_secret=SECRET, **APP_SERVICE)
    assert all(sent.method == "GET" for sent in script.sent)


def test_a_create_names_the_accounts_connections_it_uses_and_the_user_it_is_made_for_with_theirs() -> None:
    agental, script = scripted(answer(201, sandbox()))
    agental.sandboxes.create("agent-1", connections=["GITHUB_TOKEN"], user="user_123", user_connections=["GOOGLE_TOKEN"])
    body = script.body(0)
    assert (body["connections"], body["user"], body["userConnections"]) == (["GITHUB_TOKEN"], "user_123", ["GOOGLE_TOKEN"])
