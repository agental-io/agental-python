"""The models against the API's own document, and the client that waits against the one that awaits."""

from __future__ import annotations

import dataclasses
import inspect
import json
import subprocess
import sys
import types
import typing
from pathlib import Path
from typing import Any

import pytest

import agental
from agental import Agental, AsyncAgental, AsyncSandbox, Sandbox, _async, _sync, models
from agental.models import _camel

ROOT = Path(__file__).resolve().parent.parent
# The document is beside the SDK where the API is developed, and not where the SDK is published from.
DOCUMENT = ROOT.parent.parent / "openapi.json"

NAMED = {
    "Sandbox": models.SandboxInfo,
    "Approval": models.Approval,
    "ApprovalApprovers": models.ApprovalApprovers,
    "Guild": models.Guild,
    "GuildChannel": models.GuildChannel,
    "GuildMessage": models.GuildMessage,
    "GuildTrigger": models.GuildTrigger,
    "GuildTriggerWithSecret": models.GuildTriggerWithSecret,
    "GuildWait": models.GuildWait,
    "GuildNotes": models.GuildNotes,
    "GuildMember": models.GuildMember,
    "Sso": models.Sso,
    "Member": models.Member,
    "GuildTemplate": models.GuildTemplate,
    "GuildRole": models.GuildRole,
    "GuildHandoff": models.GuildHandoff,
    "GuildBarrier": models.GuildBarrier,
    "GuildBarrierWithRequests": models.GuildBarrierWithRequests,
    "GuildFormField": models.GuildFormField,
    "SandboxAutoStop": models.SandboxAutoStop,
    "ExecResult": models.ExecResult,
    "Command": models.Command,
    "Snapshot": models.Snapshot,
    "Bucket": models.Bucket,
    "HostRoute": models.HostRoute,
    "DesktopState": models.DesktopState,
    "BrowserState": models.BrowserState,
    "FileWritten": models.FileWritten,
    "Catalog": models.Catalog,
    "Policy": models.Policy,
    "ImageSecurity": models.ImageSecurity,
    "SoftwareUpdates": models.SoftwareUpdates,
    "SandboxUsage": models.SandboxUsage,
    "Usage": models.Usage,
    "SandboxEmail": models.SandboxEmail,
    "EmailMessageSummary": models.EmailMessageSummary,
    "EmailMessage": models.EmailMessage,
    "EmailMessageList": models.EmailMessageList,
    "AccountEmail": models.AccountEmail,
    # What is sent, where the others are what is answered: the SDK offers every field the API takes, and no other.
    "SendEmail": models.SendEmail,
    "Template": models.TemplateInfo,
    "PlainVariable": models.PlainVariable,
    "HiddenVariable": models.HiddenVariable,
    "TemplateStart": models.TemplateStart,
    "TemplateNetwork": models.TemplateNetwork,
    "TemplateBucket": models.TemplateBucket,
    "SandboxNetworkDetail": models.SandboxNetworkDetail,
    "SandboxTemplate": models.SandboxTemplate,
    "TemplateApplied": models.TemplateApplied,
    "SandboxMetrics": models.SandboxMetrics,
    "MetricsAtMoment": models.MetricsAtMoment,
    "RunningOverTime": models.RunningOverTime,
    "Telemetry": models.Telemetry,
    "TelemetryTest": models.TelemetryTest,
    "ApiKey": models.ApiKey,
    "ApiKeyUsage": models.ApiKeyUsage,
    "Burst": models.LimitsNow,
    "Limits": models.Limits,
    "BurstQuote": models.BurstQuote,
    "Prices": models.Prices,
    "Billing": models.Billing,
    # What is sent, as SendEmail is.
    "CreateApiKey": models.CreateApiKey,
}


def resolved(schema: dict[str, Any], schemas: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in schema or "allOf" in schema or "anyOf" in schema or "oneOf" in schema:
        if "$ref" in schema:
            schema = schemas[schema["$ref"].rsplit("/", 1)[-1]]
        elif "allOf" in schema:
            schema = schema["allOf"][0]
        else:
            # oneOf is a union told apart by a field, as a single sign-on connection by its protocol.
            things = [resolved(each, schemas) for each in schema.get("anyOf", schema.get("oneOf", [])) if each.get("type") != "null"]
            if len(things) == 1 or not all("properties" in each for each in things):
                # One thing or null, or a value of one of several types: the first is what a model is held against.
                schema = things[0]
            else:
                # One of several shapes, as a size is one of the five or one of an organization's own: one model holds
                # every field of each.
                schema = {"properties": {name: part for each in things for name, part in each["properties"].items()}}
    return schema


# What the API still sends for older callers and the SDK does not read: the retired volume discount, and the
# plan's count and burst in the shape tiers had, which running_units and free_burst_units replaced.
RETIRED = {"Prices": {"volumeDiscount"}, "Plan": {"sandboxesAtOnce", "burst"}, "Billing": {"discount", "sandboxesAtOnce"}}


SHOWN_ONCE = {"CreatedApiKey": {"secret"}, "JobTriggerWithSecret": {"secret"}, "GuildTriggerWithSecret": {"secret"}, "Webhook": {"signingSecret"}, "ServerJoin": {"token", "installCommand"}}


def differences(model: type, schema: dict[str, Any], schemas: dict[str, Any], where: str) -> list[str]:
    schema = resolved(schema, schemas)
    found: list[str] = []
    hints = typing.get_type_hints(model)
    fields = {_camel(field.name): hints[field.name] for field in dataclasses.fields(model)}
    # A secret the API gives once is a property of its model, kept out of the fields that repr() and asdict() show.
    fields.update({name: str for name in SHOWN_ONCE.get(model.__name__, set())})
    properties = {name: part for name, part in schema["properties"].items() if name not in RETIRED.get(model.__name__, set())}
    if set(fields) != set(properties):
        found.append(f"{where}: the model has {sorted(set(fields) - set(properties))} more and {sorted(set(properties) - set(fields))} less than the API")
    for name, hint in fields.items():
        if name not in properties:
            continue
        target, part = hint, resolved(properties[name], schemas)
        if typing.get_origin(target) in (typing.Union, types.UnionType):
            target = next(each for each in typing.get_args(target) if each is not type(None))
        if typing.get_origin(target) is list:
            target, part = typing.get_args(target)[0], resolved(part["items"], schemas)
        if dataclasses.is_dataclass(target) and isinstance(target, type):
            found += differences(target, part, schemas, f"{where}.{name}")
    return found


@pytest.mark.skipif(not DOCUMENT.exists(), reason="openapi.json is not beside the SDK here")
def test_every_model_names_the_fields_the_api_answers_with() -> None:
    schemas = json.loads(DOCUMENT.read_text())["components"]["schemas"]
    found: list[str] = []
    for name, model in NAMED.items():
        found += differences(model, schemas[name], schemas, name)
    # A template's sandboxes are answered in an object of their own, which the SDK unwraps.
    found += differences(models.TemplateSandbox, schemas["TemplateSandboxes"]["properties"]["sandboxes"]["items"], schemas, "TemplateSandboxes.sandboxes")
    # A key as it is made is a key with its secret, which the document says in two parts.
    key, secret = schemas["CreatedApiKey"]["allOf"]
    found += differences(models.CreatedApiKey, {"properties": {**resolved(key, schemas)["properties"], **secret["properties"]}}, schemas, "CreatedApiKey")
    # So is a guild as a create answers it: a guild, with the addresses a ready-made one came with.
    guild, made = schemas["CreatedGuild"]["allOf"]
    found += differences(models.CreatedGuild, {"properties": {**resolved(guild, schemas)["properties"], **made["properties"]}}, schemas, "CreatedGuild")
    assert found == []


def test_the_client_that_waits_is_written_from_the_one_that_awaits() -> None:
    checked = subprocess.run([sys.executable, str(ROOT / "scripts" / "make_sync.py"), "--check"], capture_output=True, text=True)
    assert checked.returncode == 0, checked.stderr

    def public(kind: type) -> set[str]:
        return {name for name in dir(kind) if not name.startswith("_")}

    assert public(Sandbox) == public(AsyncSandbox)
    assert public(Agental) - {"close"} == public(AsyncAgental) - {"aclose"}


def test_every_model_and_every_part_of_the_client_is_exported() -> None:
    """What a public method answers with, or a client holds as an attribute, can be named from agental itself."""

    def defined(module: types.ModuleType) -> set[str]:
        return {name for name, value in vars(module).items() if inspect.isclass(value) and value.__module__ == module.__name__ and not name.startswith("_")}

    wanted = defined(models) | defined(_async) | defined(_sync)
    assert {"SizeInfo", "RunningAt", "AsyncSandboxes", "Snapshots", "ApiKeys"} <= wanted
    assert wanted - set(agental.__all__) == set()
    assert all(getattr(agental, name) is not None for name in agental.__all__)
    assert len(agental.__all__) == len(set(agental.__all__))


def test_the_version_is_written_in_one_place() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text()
    assert 'dynamic = ["version"]' in pyproject
    assert 'path = "src/agental/_version.py"' in pyproject
    assert agental.__version__ == _async._USER_AGENT.removeprefix("agental-python/")
