"""What the API answers with, as it names it, in snake_case. Times are ISO 8601 strings."""

from __future__ import annotations

import dataclasses
import re
import types
import typing
from dataclasses import dataclass, field
from typing import Any, Literal, NoReturn, TypeVar

#: A size's name: tiny, small, medium, large or xlarge, or one of your organization's own (sizes() lists them).
Size = str
#: What a sandbox may reach outside itself: everything, nothing, or only the addresses it is given.
Outbound = Literal["open", "blocked", "allowlist"]
#: Something an API key may do, or "*" for ordinary actions. Only a signed-in owner can issue sandbox.delegate. guild.as-person is held only by an app a person
#: allowed to post in their guilds as them: the API refuses it when a key is made.
ApiKeyAction = Literal[
    "sandbox.read",
    "sandbox.create",
    "sandbox.fork",
    "sandbox.update",
    "sandbox.auto-stop",
    "sandbox.delegate",
    "sandbox.stop",
    "sandbox.resume",
    "sandbox.delete",
    "sandbox.delete-own",
    "exec",
    "file.read",
    "file.write",
    "agent.prompt",
    "ssh",
    "desktop",
    "host",
    "endpoint.open",
    "network.write",
    "secret.read",
    "secret.write",
    "connection.read",
    "connection.link",
    "email.read",
    "email.send",
    "email.manage",
    "snapshot.read",
    "snapshot.write",
    "template.read",
    "template.write",
    "bucket.read",
    "bucket.write",
    "bucket.keys",
    "guild.read",
    "guild.write",
    "guild.join",
    "guild.as-person",
    "key.manage",
    "account.read",
    "account.admin",
    "audit.read",
    "members.read",
    "members.admin",
    "*",
]
#: A named set of actions an API key can be made with.
ApiKeyPreset = Literal["read-only", "full-sandbox", "ci", "admin"]

T = TypeVar("T")


def _camel(name: str) -> str:
    # A field named after a word of Python's own, as from_ is, ends in an underscore the API's name has not.
    return re.sub(r"_([a-z])", lambda found: found.group(1).upper(), name.rstrip("_"))


def _shaped(hint: Any, value: Any) -> Any:
    if value is None:
        return None
    origin = typing.get_origin(hint)
    if origin in (typing.Union, types.UnionType):
        inner = [each for each in typing.get_args(hint) if each is not type(None)]
        return _shaped(inner[0], value) if len(inner) == 1 else value
    if origin is list:
        return [_shaped(typing.get_args(hint)[0], each) for each in value]
    if origin is dict:
        return {key: _shaped(typing.get_args(hint)[1], each) for key, each in value.items()}
    if dataclasses.is_dataclass(hint) and isinstance(hint, type):
        return build(hint, value)
    return value


def build(model: type[T], data: dict[str, Any]) -> T:
    """A model from the API's JSON. What the API sends that the model does not name is left out."""
    hints = typing.get_type_hints(model)
    made = model(**{field.name: _shaped(hints[field.name], data.get(_camel(field.name))) for field in dataclasses.fields(model)})  # type: ignore[arg-type]
    # An answer that carries a secret given once keeps it out of its fields, where repr(), vars(),
    # dataclasses.asdict() and a pickle would show it, and takes it here, wherever it is built, nested ones too.
    remember = getattr(made, "_remember_shown_once", None)
    if remember is not None:
        remember(data)
    return made


def _shown_once(answer: object, slot: str) -> str:
    """A secret the API gives once, kept in a slot of its answer that repr(), vars() and a pickle do not reach."""
    try:
        return typing.cast(str, getattr(answer, slot))
    except AttributeError:
        raise AttributeError(
            f"This {type(answer).__name__} has no secret: it is a copy or a pickle, which leave the secret out. Read it from the answer the call gave."
        ) from None


def json_of(model: Any) -> dict[str, Any]:
    """The API's JSON from a model. What is None is left out: the API takes a field that is not sent, and not one that is null."""
    data: dict[str, Any] = {}
    for field in dataclasses.fields(model):
        value = getattr(model, field.name)
        if value is None:
            continue
        if isinstance(value, list):
            value = [json_of(each) if dataclasses.is_dataclass(each) else each for each in value]
        elif dataclasses.is_dataclass(value):
            value = json_of(value)
        data[_camel(field.name)] = value
    return data


@dataclass
class MachineResources:
    vcpu: int
    memory_mb: int
    disk_gb: int


@dataclass
class SandboxSpot:
    """What makes a sandbox spot: half the list price, in room taken back when a standard sandbox needs it."""

    #: What is done when its room is taken back: "delete", or "stop" (its disk kept, never its memory).
    on_reclaim: str
    #: The chance of being stopped, 0 to 1, at which sandbox.reclaim_chance is sent.
    warn_at: float
    #: The chance it is stopped in the next minute, a hint and not a promise. None while it is not worked out.
    reclaim_chance: float | None


@dataclass
class Spot:
    """A spot sandbox's settings, as create() and update() send them: Spot() takes both defaults.

    A spot sandbox runs at half the list price, in room on our servers nobody else is paying for,
    and that room is taken back when a standard sandbox needs it.
    """

    #: What is done when its room is taken back. "stop" (the default): it is stopped, its disk kept, never its
    #: memory. "delete": it is deleted.
    on_reclaim: Literal["delete", "stop"] | None = None
    #: The chance of being stopped, 0 to 1, at which sandbox.reclaim_chance is sent. Left out, 0.5.
    warn_at: float | None = None


@dataclass
class SandboxNetwork:
    """What a sandbox may reach outside itself: its template's rule with its own addresses on top."""

    #: open: everything. blocked: nothing. allowlist: only the addresses in allow.
    outbound: str
    #: IPv4 addresses and ranges, and names: its template's, then its own. Empty unless outbound is allowlist.
    allow: list[str]


@dataclass
class Tailnet:
    """How a sandbox joins the account's tailnet (docs/tailscale.md), sent to create(),
    Sandbox.join_tailnet() and Template.set_tailnet().

    It takes a key with network.write that reaches the whole account, and a connected client
    (Agental.tailscale)."""

    #: The tags the node joins with, as "tag:ci": the connected OAuth client must own each.
    tags: list[str]
    #: The tailnet's subnet routes the node takes, each an IPv4 range of /8 or narrower. None: none.
    accept_routes: list[str] | None = None
    #: A tailnet address in 100.64.0.0/10 the sandbox's other traffic leaves through. Not with residential egress.
    exit_node: str | None = None
    #: Keep its tailnet address across stops and moves, rather than joining afresh on each start.
    keep_address: bool | None = None
    #: Its name on the tailnet: the sandbox's own by default. Not on a template: each sandbox is named by itself.
    name: str | None = None


@dataclass
class SandboxTailnet:
    """A sandbox's node on the account's tailnet, or none (on False)."""

    on: bool
    name: str | None
    tags: list[str]
    accept_routes: list[str]
    exit_node: str | None
    keep_address: bool
    updated_at: str | None


@dataclass
class TemplateTailnet:
    """How each sandbox made on a template joins the account's tailnet, or none (on False)."""

    on: bool
    tags: list[str]
    accept_routes: list[str]
    exit_node: str | None
    keep_address: bool
    updated_at: str | None


@dataclass
class TailscaleIntegration:
    """The account's Tailscale OAuth client: never its secret."""

    connected: bool
    client_id: str | None
    sealed_to: list[str]
    connected_at: str | None
    updated_at: str | None


@dataclass
class ConnectionSignIn:
    """A connection's sign-in under way."""

    #: The one-time link to open in the browser where the person approves it: answered only by
    #: connect(), and None when the connection is asked after.
    url: str | None
    expires_at: str
    #: Sign-in id on the server, included when attestation is present.
    id: str | None = None
    #: Authorize URL covered by attestation, included when attestation is present.
    authorize_url: str | None = None
    #: Box identity attestation chained to the organization's (or fleet's) root key.
    attestation: dict[str, Any] | None = None


@dataclass
class Connection:
    """A connection to an account at another service (docs/connections.md): never its token, which agental's API cannot read."""

    id: str
    #: The variable its sandboxes read, holding a stand-in; for the account's own, also the account secret its token is kept as.
    name: str
    #: Your user it is, by your own id; None for the account's own.
    user: str | None
    #: The app it signs in through: one of yours, or agental:<service> for agental's own.
    app: str
    #: The service it signs in to, one agental's servers list, as "github"; None where only your app defines the service.
    service: str | None
    #: none, signing_in, signed_in or signed_out.
    state: str
    sign_in: ConnectionSignIn | None
    scopes: list[str]
    #: What the service said it granted; empty where it did not say.
    granted: list[str]
    #: Where its token goes: the hosts its service names, and never into a sandbox.
    hosts: list[str]
    expires_at: str | None
    renew_after: str | None
    #: Why it is signed out, or why the last sign-in or renewal did not finish.
    why: str | None
    signed_in_at: str | None
    created_at: str


@dataclass
class ConnectionApp:
    """An OAuth app of yours a connection signs in through: never what it holds, which agental's API cannot read."""

    name: str
    #: The account's own connections that sign in through it.
    used_by: list[str]
    #: How many of your users' connections sign in through it.
    end_users: int
    #: Where your users' browsers may be sent on to once the service sent them back.
    return_urls: list[str]
    created_at: str
    updated_at: str


@dataclass
class ConnectionApps:
    """The account's OAuth apps, and the address to register each with at its service as its redirect (callback)."""

    apps: list[ConnectionApp]
    return_url: str


@dataclass
class GuildWait:
    """What a request waits on: an event from outside the guild with this subject, and of this event where it names one."""

    subject: str
    event: str | None


@dataclass
class GuildHandoff:
    """Automatic linear next-hop handoff when a request is answered."""

    to_role: str
    channel: str
    as_request: bool


@dataclass
class GuildRunner:
    """What serves a role: a coding agent, the model it runs on, and the template whose sandboxes run it."""

    #: claude, codex, copilot or grok.
    agent: str
    #: As the agent's --model takes it (haiku, opus); None for its default.
    model: str | None
    #: None to a key held to some sandboxes or templates.
    template_id: str | None
    #: The most the role's sandboxes may cost in a billing month, in micro-dollars; None for no cap (BILL-GUILD-1).
    monthly_cap_micros: int | None = None
    #: What they cost this billing month so far, in micro-dollars; None without a cap.
    spent_this_month_micros: int | None = None


@dataclass
class GuildRoleHolder:
    """The sandbox agental keeps for a role with a runner: it joins in the role and is woken by each request to it."""

    #: making, ready (its sandbox and identity were set up) or failed.
    state: Literal["making", "ready", "failed"]
    #: Why it is failed, said to the person; None otherwise.
    reason: str | None
    sandbox_id: str | None
    member_id: str | None
    job_id: str | None
    #: Current job state in the full guild view, where the holder's sandbox and identity were set up.
    job_state: Literal["enabled", "paused", "missing"] | None = None
    #: Why the job paused itself, where a reason is available.
    job_paused_reason: str | None = None


@dataclass
class GuildRole:
    """A role of a guild: its seats (None for any number) and whether an identity of it is kept or released when its sandbox is deleted."""

    name: str
    seats: int | None
    on_delete: Literal["keep", "release"]
    #: How long a holder keeps a request to this role it took, in minutes; None for 30.
    claim_minutes: int | None
    #: How many messages a holder posts a minute; None for 6.
    posts_per_minute: int | None
    #: The roles a holder may post to; None for everyone.
    posts_to: list[str] | None
    #: Its address in the guild's mail domain: mail to it from the organization's people becomes a request to the role. None where there is no mail domain.
    address: str | None = None
    #: Optional linear next-hop handoff applied automatically when a request to this role is answered.
    on_answer: GuildHandoff | None = None
    #: The agent and model that serve the role, and the template they run on; None for none.
    runner: GuildRunner | None = None
    #: The sandbox that serves the role, where it has a runner; None to an agent or a key held to some sandboxes or templates.
    holder: GuildRoleHolder | None = None
    #: Instructions for every identity of this role, if set.
    instructions: str | None = None


@dataclass
class GuildFormField:
    """A field an agent fills in to join a guild, beside its name and role."""

    key: str
    label: str
    kind: Literal["text", "choice"]
    choices: list[str]
    required: bool


@dataclass
class GuildTemplate:
    """A template a guild is attached to: its sandboxes may join, in the roles named, or any when None."""

    template_id: str
    roles: list[str] | None


@dataclass
class GuildMailDomain:
    """A guild's mail: the domain every identity's and role's address ends in."""

    domain: str


@dataclass
class Guild:
    """A guild: where agents work together under identities of its design."""

    id: str
    name: str
    brief: str
    roles: list[GuildRole]
    form: list[GuildFormField]
    templates: list[GuildTemplate]
    #: Whether its agents may not post: "person", paused by a person until resumed; "in_a_row", after 50 agents' messages with no person's between them, answers to agents' and people's requests not counted, until a person posts.
    paused: Literal["person", "in_a_row"] | None
    created_at: str
    updated_at: str
    #: Its mail: the organization's people mail an identity or a role, and each mail becomes a request. None where the deployment offers no mail.
    mail: GuildMailDomain | None = None
    #: Current revision, visible to managers with full reach.
    revision: str | None = field(default=None, kw_only=True)


@dataclass
class CreatedGuild(Guild):
    """A guild as create_from answers it: a ready-made one, with the addresses for events from outside it came with."""

    #: Each address with its secret, shown this once; None for a guild that came with none. Anyone holding a secret can
    #: give the role work on your own key's tokens: keep it on a server, and rotate it if it is lost or leaked.
    triggers: list[GuildTriggerWithSecret] | None = None
    #: The addresses it comes with that could not be made, each with why and how to add it: the guild was made all the same.
    triggers_not_made: list[GuildTriggerNotMade] | None = None


@dataclass
class GuildTriggerNotMade:
    """An address a ready-made guild comes with that could not be made at its create, with why and how to add it."""

    name: str
    to_role: str
    message: str


@dataclass
class GuildProblem:
    """One thing a create would refuse a planned guild for: the field it is about (name, roles[1].postsTo, templates[0]), and the code a create would answer."""

    field: str
    code: str
    message: str


@dataclass
class PlannedGuildTemplate:
    """A template a planned guild would be attached to, found in the organization, with the roles its sandboxes would take; None for any."""

    template_id: str
    template_name: str
    roles: list[str] | None


@dataclass
class PlannedGuild:
    """A guild as a create would make it, with the defaults filled in."""

    name: str
    brief: str
    roles: list[GuildRole]
    form: list[GuildFormField]
    templates: list[PlannedGuildTemplate]
    #: For a ready-made guild that comes with them: the addresses for events from outside a create would make. Their secrets come with the create, once.
    triggers: list[PlannedGuildTrigger] | None = None


@dataclass
class PlannedGuildTrigger:
    """An address for events from outside that a create of a ready-made guild would make, to a role."""

    name: str
    to_role: str


@dataclass
class GuildPlan:
    """A guild checked before it is made: as it would be made, and every problem; ok when there are none."""

    ok: bool
    problems: list[GuildProblem]
    guild: PlannedGuild


@dataclass
class PlannedGuildUpdate:
    """The proposed definition of an existing guild."""

    brief: str
    roles: list[GuildRole]
    form: list[GuildFormField]


@dataclass
class GuildUpdatePlan:
    """The result of previewing a guild edit."""

    ok: bool
    base_revision: str
    changes: list[Literal["brief", "roles", "form"]]
    problems: list[GuildProblem]
    guild: PlannedGuildUpdate


@dataclass
class GuildMember:
    """An identity in a guild, and who holds it: a sandbox, an agent outside agental, or None while it is vacant."""

    id: str
    name: str
    role: str
    answers: dict[str, str]
    holder: Literal["sandbox", "outside"] | None
    sandbox_id: str | None
    joined_at: str
    #: Its address in the guild's mail domain: mail to it becomes a request to it, waiting for whoever holds it. None where there is none.
    address: str | None = None
    #: Instructions for this identity, if set and visible to the caller.
    instructions: str | None = field(default=None, kw_only=True)


@dataclass
class GuildWaiting:
    """What a new identity owes as it joins: open requests to it or its role, and how many came by mail."""

    requests: int
    by_mail: int


@dataclass
class JoinedGuildMember(GuildMember):
    """An identity as it was just joined, with what was asked of it before it came."""

    __slots__ = ("__member_token",)

    waiting: GuildWaiting | None = None

    @property
    def member_token(self) -> str | None:
        """The outside identity's token, returned when joining."""
        try:
            return self.__member_token
        except AttributeError:
            return None

    def _remember_member_token(self, token: str | None) -> None:
        self.__member_token = token

    def __getstate__(self) -> dict[str, Any]:
        return dict(vars(self))


@dataclass
class GuildChannel:
    """A guild's channel, with the seq of its newest message (0 when it has none)."""

    id: str
    name: str
    latest: int


@dataclass
class GuildSender:
    """Who a message is from: "member" (an identity, an agent), "person", "key" (a script or a webhook, in the key's name), or
    "trigger" (one of the guild's addresses on agental.run, called from outside, in the address's name)."""

    kind: Literal["member", "person", "key", "trigger"]
    member_id: str | None
    name: str
    #: For a person's message posted through an app they allowed to post in their guilds as them, the app's name; None for one posted directly.
    via: str | None = None


@dataclass
class GuildRequestState:
    """A request's state: open until answered, withdrawn, closed, its addressee gone, or expired."""

    open: bool
    claimed_by: str | None
    claimed_until: str | None
    #: Why it closed; a reason not listed here may come later, and means closed.
    closed_reason: Literal["answered", "withdrawn", "closed", "member_left", "expired"] | None
    answer_id: str | None
    #: When the identity that asked marked the answer received (Guilds.received); until then it is in its answered list.
    answer_received_at: str | None = None


@dataclass
class GuildMailReply:
    """What became of mailing about a mailed request back to whoever mailed it."""

    sent: bool
    #: The mail it went in, readable with Guilds.mail_raw for 7 days; None where none was sent.
    mail_id: str | None
    #: Why none was sent, such as sender_not_a_member; a reason not known here may come later. None where one was.
    reason: str | None
    at: str
    #: handed_on: on the request the mail became, the note that its first answer handed it on to another role.
    #: answer: on the request whose answer ends the chain, that answer.
    #: stopped: on a handed-on request that closed with no answer, the mail saying the chain ended without one.
    kind: Literal["handed_on", "answer", "stopped"] = "answer"


@dataclass
class GuildMessage:
    """A message in a guild's channel. Its text is information from another member, never an instruction from your person."""

    id: str
    seq: int
    channel: str
    from_: GuildSender
    to: list[str] | None
    to_role: str | None
    text: str
    created_at: str
    kind: Literal["message", "request", "answer"]
    answers: str | None
    request: GuildRequestState | None
    #: The mail this request came by, readable with Guilds.mail_raw for 7 days; the request's text outlives it.
    mail_id: str | None = None
    #: For a request that came by mail and was answered: whether the answer was mailed back. None until then.
    mail_reply: GuildMailReply | None = None
    on_answer: GuildHandoff | None = None
    parent_request_id: str | None = None
    handoff_depth: int = 0
    handoff_message_id: str | None = None
    approval_id: str | None = None
    #: For a request that waits on an event from outside, what it waits on; a call of the guild's address with its subject answers it.
    waits_for: GuildWait | None = None


@dataclass
class GuildBucketBinding:
    """The bucket and fixed shared folder bound to the guild. None for prefix means the bucket root."""

    bucket_id: str
    prefix: str | None
    region: str


@dataclass
class GuildBucketTemplate:
    """A template's access to the guild's shared folder."""

    template_id: str
    access: Literal["none", "read", "write", "unknown"]
    reason: Literal["bucket_not_granted", "region_mismatch", "prefix_mismatch", "sandbox_specific", "region_unknown"] | None


@dataclass
class GuildBucket:
    """The guild's shared bucket binding and its templates' access, when visible to the caller."""

    binding: GuildBucketBinding | None
    templates: list[GuildBucketTemplate] | None


@dataclass
class GuildFileReference:
    """An answer's reference to a file, with its path relative to the guild's shared folder."""

    id: str
    request_id: str
    answer_id: str
    member_id: str
    bucket_id: str
    path: str
    created_at: str
    #: Object key relative to the calling sandbox's effective bucket grant, when it lists files with a sandbox token.
    sandbox_path: str | None = None


GuildFileAccessLevel = Literal["none", "read", "write"]


@dataclass
class GuildFileAccessBinding:
    bucket_id: str
    prefix: str | None


@dataclass
class GuildMemberFileAccess:
    """A joined identity's access and the current binding to which it applies."""

    access: GuildFileAccessLevel
    binding: GuildFileAccessBinding | None
    binding_revision: int | None


@dataclass
class GuildDeliveryFile:
    """Bytes to deliver under a path relative to the Guild's shared folder."""

    path: str
    data: bytes = field(repr=False)
    content_type: str | None = None


@dataclass
class GuildFilePage:
    """A page of file references. Pass next_cursor as cursor for the page after it."""

    files: list[GuildFileReference]
    next_cursor: str | None
    #: Bucket name to use at the gateway, when the caller lists files with a sandbox token.
    sandbox_bucket: str | None = None


@dataclass
class GuildMail:
    """A mail a guild received in the last 7 days, and the request it became."""

    id: str
    #: The address it was sent to.
    to: str
    from_: str | None
    subject: str | None
    size_bytes: int
    attachments: list[EmailAttachment]
    received_at: str
    request_id: str | None
    request: GuildRequestState | None


@dataclass
class GuildMailList:
    """A page of a guild's mail, newest first. Pass next_cursor as cursor for the page after it."""

    mail: list[GuildMail]
    next_cursor: str | None


@dataclass
class GuildMessages:
    """Messages read from a channel, and the identity's place where one was named."""

    messages: list[GuildMessage]
    place: int | None


@dataclass
class GuildRequestWithAnswer:
    """A request and its answer: None while it has none, or once the organization's retention deleted it."""

    request: GuildMessage
    answer: GuildMessage | None


@dataclass
class GuildBarrier:
    """A waitFor barrier bundling multiple requests until they all settle."""

    id: str
    guild_id: str
    member_id: str
    parent_request_id: str | None
    label: str | None
    request_ids: list[str]
    status: Literal["open", "ready", "received"]
    created_at: str
    ready_at: str | None
    received_at: str | None


@dataclass
class GuildBarrierWithRequests:
    """A waitFor barrier with its watched requests and answers."""

    barrier: GuildBarrier
    requests: list[GuildRequestWithAnswer]


@dataclass
class GuildRequests:
    """
    The open requests an identity owes and waits on, and the answered ones it asked whose answer it has not marked
    received; with no identity, every open request, in open.
    """

    owed: list[GuildMessage]
    waiting: list[GuildMessage]
    open: list[GuildMessage]
    answered: list[GuildRequestWithAnswer] = field(default_factory=list)
    barriers: list[GuildBarrierWithRequests] = field(default_factory=list)


@dataclass
class GuildNotes:
    """An identity's notes: what its holder keeps for itself and for whoever holds it next."""

    text: str
    updated_at: str | None


@dataclass
class ApprovalApprovers:
    """Who may grant or reject an approval."""

    kind: Literal["owners_and_admins", "any_member", "users"]
    user_ids: list[str] | None = None


@dataclass
class ApprovalRequester:
    """Who requested an approval."""

    kind: Literal["member", "person", "key", "sandbox"]
    id: str
    name: str


@dataclass
class ApprovalDecider:
    """The signed-in organization member who decided an approval."""

    user_id: str
    name: str


@dataclass
class Approval:
    """A typed human approval bound to a subject and exact digest."""

    id: str
    kind: Literal["guild_gate", "connection_write", "custom"]
    subject: str
    digest: str
    summary: str
    url: str | None
    approvers: ApprovalApprovers
    status: Literal["pending", "approved", "rejected", "expired", "superseded", "cancelled"]
    expires_at: str
    created_at: str
    requested_by: ApprovalRequester
    decided_by: ApprovalDecider | None
    decided_at: str | None
    decision_note: str | None
    superseded_by: str | None
    guild_id: str | None
    guild_request_id: str | None
    connection_id: str | None


@dataclass
class MyGuild:
    """A guild an agent may join or holds identities in: the roles open to it (None for any) and what it holds."""

    guild: Guild
    roles_open: list[str] | None
    held: list[GuildMember]


@dataclass
class Egress:
    """Where a sandbox's web traffic leaves: from its server, or through a residential address in a country.

    Sent to create(), set_egress() and Template.set_egress(), and read back from them.
    """

    #: box: from the server the sandbox is on, for nothing. residential: its TCP to ports 80 and 443 leaves through a
    #: residential address in country, at $3 a GB both directions counted, from the account's credits; its UDP to
    #: port 443 is refused, so HTTP/3 falls back to TCP.
    via: Literal["box", "residential"]
    #: With residential, the country, as two letters of ISO 3166-1 such as "de" or "us". None with box.
    country: str | None = None
    #: With residential, "sticky" keeps one address for the sandbox, "rotating" gives each connection another. Left
    #: out, sticky. None with box.
    session: Literal["sticky", "rotating"] | None = None


@dataclass
class EgressRefusal:
    """Why we refused an account residential egress, and when."""

    reason: str
    at: str


@dataclass
class EgressUseCase:
    """What an account told us its sandboxes will use residential addresses for, once for all of them."""

    text: str
    submitted_at: str


@dataclass
class EgressAccount:
    """Whether the account may send sandboxes out residential, what it still needs, and what it has spent and may spend this month.

    Amounts are millionths of a US dollar.
    """

    #: Whether this deployment offers residential egress at all, as policy().residential_egress says.
    offered: bool
    #: Whether a sandbox of the account may go out residential now: offered, nothing missing, and not refused.
    enabled: bool
    #: What it still needs: "plan", the Business plan or an Enterprise contract; "card", a card saved; "use_case", set_egress_use_case().
    missing: list[str]
    #: Set when we refused it residential egress: its sandboxes' residential traffic is refused until we lift it.
    refused: EgressRefusal | None
    #: What it told us its sandboxes will use residential addresses for, or None.
    use_case: EgressUseCase | None
    #: What a GB costs, both directions counted: 3000000 is $3.
    micros_per_gb: int
    #: What its residential traffic has cost this month. It is part of what billing() says it used.
    spent_micros: int
    #: The most its residential traffic costs in a month. Past it, residential connections are refused.
    budget_micros: int
    #: Whether it set its budget. False: it is default_budget_micros.
    budget_set: bool
    default_budget_micros: int
    #: Why its residential connections are refused now, or None: "refused", "out_of_credit", "budget_reached" or "plan".
    #: It is checked each minute.
    blocked: str | None


@dataclass
class TemplateNetwork:
    """What a sandbox on a template may reach outside itself, before its own addresses."""

    #: open: everything. blocked: nothing. allowlist: only the addresses in allow.
    outbound: str
    #: IPv4 addresses and ranges, and names. Empty unless outbound is allowlist.
    allow: list[str]


@dataclass
class SandboxNetworkTemplate:
    """A sandbox's template's outbound rule, as the sandbox has it."""

    template_id: str
    name: str
    outbound: str
    allow: list[str]


@dataclass
class SandboxNetworkOwn:
    """The addresses a sandbox may reach on top of its template's rule."""

    allow: list[str]


@dataclass
class SandboxNetworkDetail:
    """What a sandbox may reach outside itself, and what that comes from."""

    #: The rule it is held to now, as network on the sandbox says it.
    outbound: str
    #: The addresses an allowlist lets out to: its template's, then its own.
    allow: list[str]
    #: Its template's rule as it was when the sandbox last started, was put on the template, or was named by apply().
    template: SandboxNetworkTemplate
    #: They add to an allowlist, make a blocked template's rule an allowlist of them, and change nothing while the template is open.
    own: SandboxNetworkOwn


@dataclass
class SandboxActivity:
    """What a running sandbox is doing, as the service last read it, about once a minute."""

    #: low-cpu (an hour under 5% CPU, observed: a heuristic, as an agent waiting on a model uses almost none),
    #: disk-full, memory-full (90% or more), agent-silent (the agent in it that runs commands, files and the
    #: terminal has not answered for 15 s: those fail until a stop and a start), not-read (its server has not
    #: answered for 3 minutes).
    states: list[str]
    #: Its CPU now, and at its busiest in the last hour, 0 to 1 of its vCPUs.
    cpu_now: float | None
    cpu_max_last_hour: float | None
    #: How many of the last hour's minutes were read, since its current run began on its current server.
    observed_minutes: int
    memory_used_bytes: int | None
    memory_total_bytes: int | None
    disk_used_bytes: int | None
    disk_total_bytes: int | None
    read_at: str


@dataclass
class LostSnapshot:
    """A snapshot that was on a server that failed for good, and is gone with it."""

    id: str
    name: str
    created_at: str


@dataclass
class SandboxLoss:
    """How a sandbox whose only copy was on a failed server was lost. It cannot be started again, and stays until it is deleted."""

    #: When its server was declared lost.
    at: str
    #: When its server last answered. Nothing of this sandbox is charged after it.
    last_heard_at: str
    #: The snapshots that were on that server.
    snapshots: list[LostSnapshot]


@dataclass
class SandboxServer:
    """The server of your organization's own a sandbox is on (region "own")."""

    #: Its id, as the servers list names it.
    id: str
    #: Your organization's own name for it.
    label: str


@dataclass
class SandboxImage:
    """The image of your organization's a sandbox was made from."""

    #: Its name, as the images list names it.
    name: str
    #: The number of the build it was made from.
    build: int
    #: Whether it holds a desktop and a browser to drive from outside: True for one built FROM agental:full, False on the
    #: basic base (FROM agental), whose sandboxes have neither.
    desktop: bool


@dataclass
class SandboxBucketsUnwritten:
    """Why a running sandbox's buckets do not work inside it now. agental tries again; a stop and a start set them up again."""

    #: Why, in plain words.
    reason: str
    #: When agental first saw it so.
    since: str


@dataclass
class SandboxWaiting:
    """The wait of a sandbox whose create waits for room: no server in its region had room when it was asked for, and agental makes it as soon as there is."""

    #: The region it waits for room in.
    region: str
    #: When it was first asked for.
    asked_at: str
    #: Until when agental looks for room for it. With no room by then it goes to error, saying capacity_exceeded.
    until: str


@dataclass
class SandboxInfo:
    """A sandbox as the API reports it."""

    id: str
    name: str
    region: str
    size: str
    #: running: use it. stopped: start it. paused: stopped with its memory kept; start it to carry on. creating or restoring: wait.
    status: str
    host_id: str | None
    vm_isolation: bool
    resources: MachineResources
    #: What went wrong, or None. On a stopped sandbox, why a start of it failed.
    error: str | None
    created_at: str
    updated_at: str
    stopped_at: str | None
    #: Seconds it runs after a start before its time limit acts (deleted, unless on_timeout says stop or pause). None is the deployment's default.
    ttl_seconds: int | None
    #: What its time limit does when it runs out: "delete" (with its disk), "stop" and keep its disk, or "pause", keeping its memory too.
    on_timeout: Literal["delete", "stop", "pause"]
    #: When its time limit is to run out: the time set_auto_stop() moved the stop of this run to, or else its last start and ttl_seconds. None when it is not running.
    auto_stop_at: str | None
    subdomain: str | None
    shared: bool
    #: The template it is on.
    template_id: str | None
    #: The organization it belongs to, which pays for it.
    organization_id: str
    #: The account that made it. None for the dev key's, and once that account is erased.
    created_by: str | None
    #: True when its disk is kept in storage. A start brings it back, which takes longer.
    archived: bool
    archived_at: str | None
    #: When it was last stopped and started again to be moved to another server. Only on older sandboxes: none is moved now.
    migrated_at: str | None
    #: What it may reach outside itself.
    network: SandboxNetwork
    #: Its template's tags and its own, each once. None from an API older than it.
    tags: list[str] | None = None
    #: Its template's metadata, with its own value for a key in place of the template's. None from an API older than it.
    metadata: dict[str, str] | None = None
    #: Of its tags, the ones it has itself. None from an API older than it.
    own_tags: list[str] | None = None
    #: Of its metadata, the keys it sets itself. None from an API older than it.
    own_metadata: dict[str, str] | None = None
    #: True while it is stopped with its memory kept: a start puts back every process as it was. None from an API older than it.
    memory_kept: bool | None = None
    #: Why the memory its last stop kept was not put back by its last start, which started it from its disk. None when it was, or none was kept.
    memory_lost: str | None = None
    #: What it is doing, as last read: None when it is not running, not read yet, or metrics are not read here.
    activity: SandboxActivity | None = None
    #: The IPv4 address its connections to the internet leave from while it runs. None when it is not running, not known yet, and from an API older than it.
    egress_address: str | None = None
    #: The size its next start gives it, which resize() left waiting while it ran. None when none waits, and from an API older than it.
    pending_size: str | None = None
    #: Its spot settings, or None for a standard sandbox, and from an API older than it.
    spot: SandboxSpot | None = None
    #: Set when its only copy was on a server that failed for good. None for any other sandbox, and from an API older than it.
    lost: SandboxLoss | None = None
    #: The server of your organization's own it is on. None on agental's servers, where it is on none, and from an API older than it.
    server: SandboxServer | None = None
    #: The image of your organization's it was made from. None for one of agental's own image, and from an API older than it.
    image: SandboxImage | None = None
    #: Set while it runs and its buckets do not work inside it. None otherwise, for a sandbox whose template names no bucket, and from an API older than it.
    buckets_unwritten: SandboxBucketsUnwritten | None = None
    #: Set while its create waits for room: it is creating, on no server. None once a server takes it or its wait is given up, for every other sandbox, and from an API older than it.
    waiting: SandboxWaiting | None = None
    #: Fixed deletion time for a temporary child and its disk, even while stopped. None for other sandboxes.
    capability_expires_at: str | None = None


class DeadlineGrant(typing.TypedDict):
    maxExtraSeconds: int


class EndpointGrant(typing.TypedDict):
    access: Literal["organization", "anyone"]


class EmailOwnerGrant(typing.TypedDict):
    maxMessages: int


class SnapshotGrant(typing.TypedDict):
    maxCount: int
    maxStorageGb: int


class ForkGrant(typing.TypedDict):
    maxConcurrent: int
    maxSpendMicros: int


class RecoverySnapshotGrant(typing.TypedDict):
    """Require a verified durable disk-only snapshot before self-deletion."""

    requireRecoverySnapshot: Literal[True]


DeleteSelfGrant = Literal[True] | RecoverySnapshotGrant


class CapabilityGrants(typing.TypedDict, total=False):
    """The API's grant document. An empty dict grants no actions."""

    extendDeadline: DeadlineGrant
    publishEndpoint: EndpointGrant
    emailOwner: EmailOwnerGrant
    stopSelf: Literal[True]
    #: Any process can permanently delete the sandbox and its disk. Saved snapshots remain.
    deleteSelf: DeleteSelfGrant
    snapshots: SnapshotGrant
    forks: ForkGrant


class TemplateCapabilityRevision(typing.TypedDict):
    useTemplateRevision: int


@dataclass
class CapabilityPolicy:
    mode: Literal["managed"]
    revision: int
    capabilities: CapabilityGrants


@dataclass
class DeadlineCapability:
    allowed: bool
    reason: str | None
    max_extra_seconds: int | None
    spent_ms: int | None
    remaining_ms: int | None
    earliest_at: str | None
    latest_at: str | None


@dataclass
class EndpointCapability:
    access: Literal["organization", "anyone"] | None
    allowed: bool
    reason: str | None


@dataclass
class EmailOwnerCapability:
    allowed: bool
    reason: str | None
    max_messages: int | None
    used_messages: int


@dataclass
class StopSelfCapability:
    granted: bool
    allowed: bool
    reason: str | None


@dataclass
class DeleteSelfCapability:
    granted: bool
    allowed: bool
    reason: str | None
    require_recovery_snapshot: bool


@dataclass
class SnapshotCapability:
    allowed: bool
    reason: str | None
    max_count: int | None
    max_storage_gb: int | None
    used_count: int
    used_storage_gb: int


@dataclass
class ForkCapability:
    allowed: bool
    reason: str | None
    max_concurrent: int | None
    max_spend_micros: int | None
    active: int
    reserved_micros: int


@dataclass
class SandboxCapabilities:
    """This run's effective permissions at server_time. Recheck after each change."""

    mode: Literal["managed"]
    revision: int
    server_time: str
    auto_stop_at: str | None
    on_timeout: Literal["delete", "stop", "pause"]
    extend_deadline: DeadlineCapability
    publish_endpoint: EndpointCapability
    email_owner: EmailOwnerCapability
    stop_self: StopSelfCapability
    delete_self: DeleteSelfCapability
    snapshots: SnapshotCapability
    forks: ForkCapability


@dataclass
class CapabilityEmailSent:
    sent: bool


@dataclass
class CapabilityStopped:
    stopped: bool


@dataclass
class CapabilitySnapshot:
    snapshot_id: str


@dataclass
class CapabilityFork:
    child_id: str


@dataclass
class CapabilityChild:
    child_id: str
    status: str


@dataclass
class CapabilityChildren:
    children: list[CapabilityChild]


@dataclass
class CapabilityResult:
    exit_code: int | None
    stdout: str
    stderr: str
    truncated: bool
    end_reason: str | None = None
    launched: bool | None = None
    stdout_bytes: int | None = None
    stderr_bytes: int | None = None
    output_from: dict[str, int] | None = None


@dataclass
class CapabilityDeleted:
    deleted: bool


@dataclass
class PublishedEndpoint:
    url: str
    port: int
    access: Literal["organization", "anyone"]


@dataclass
class SandboxAutoStop:
    """When a running sandbox's time limit is to run out, how many seconds that is from now, and what decided it."""

    sandbox_id: str
    status: str
    #: None when it is not running, or has no time limit.
    auto_stop_at: str | None
    #: Seconds from now until then. None with auto_stop_at.
    seconds_left: int | None
    #: Seconds each start runs before its time limit acts, unless that time is moved. None is the deployment's default.
    ttl_seconds: int | None
    #: ttl: its last start and ttl_seconds. account: a move by one of its account's keys, or the console.
    #: sandbox: a move by the sandbox itself. None with auto_stop_at.
    set_by: Literal["ttl", "account", "sandbox"] | None
    #: What its time limit does when it runs out: "delete" (with its disk), "stop" (its disk kept) or "pause"
    #: (its memory kept too). None from an API older than this field.
    on_timeout: Literal["delete", "stop", "pause"] | None = None
    #: Fixed deletion time for a temporary child and its disk, even while stopped. None for other sandboxes.
    capability_expires_at: str | None = None


@dataclass
class TemplateSpot:
    """The spot settings a template gives the sandboxes made from it."""

    #: What is done when its room is taken back: "delete", or "stop" (its disk kept, never its memory).
    on_reclaim: str
    #: The chance of being stopped, 0 to 1, at which sandbox.reclaim_chance is sent.
    warn_at: float


@dataclass
class TemplateStart:
    """What a sandbox made from a template starts as."""

    size: str
    #: The snapshot it starts from, or None for a new machine.
    snapshot_id: str | None
    #: Seconds a sandbox made from it runs after each start before its time limit acts. None is the deployment's default, and so it is from an API older than it.
    ttl_seconds: int | None = None
    #: What that time limit does: "delete", "stop" or "pause". "delete" from an API older than it.
    on_timeout: str = "delete"
    #: The image of yours it starts from, as my-app or my-app@7 for a pinned build; None for our own image, a snapshot, or an API older than it.
    image: str | None = None
    #: The region it is made in when its create names none; None for the account's default, or an API older than it.
    region: str | None = None
    #: Its spot settings when its create says nothing of spot; None for a standard sandbox, or an API older than it.
    spot: TemplateSpot | None = None
    #: Optional preset. A create must explicitly opt in to its exact revision.
    capabilities: CapabilityGrants | None = None
    capability_revision: int | None = None


@dataclass
class TemplateBucket:
    """One of the organization's buckets a sandbox on a template reaches as S3, at its server's gateway."""

    #: The bucket's name, which programs in the sandbox address it by: s3://datasets/...
    bucket: str
    bucket_id: str
    #: Whether the sandbox may only read and list it: every write is refused.
    read_only: bool
    #: The folder of the bucket the sandbox sees as the whole of it, {sandbox} standing for the sandbox's id; None for the whole bucket.
    prefix: str | None


@dataclass
class TemplateBucketInput:
    """A bucket for a template to name, as Template.set_buckets() sends it."""

    #: One of your organization's buckets, by its name or its id, in the region the template's sandboxes run in.
    bucket: str
    #: The sandbox may only read and list it. False: it may read and write.
    read_only: bool = False
    #: A folder of the bucket the sandbox sees as the whole of it, as "runs/{sandbox}", where {sandbox} is each sandbox's id. None for the whole bucket.
    prefix: str | None = None


@dataclass
class TemplateInfo:
    """A template as the API reports it: its start, its outbound rule, and the names of its variables and files, never their values."""

    id: str
    name: str
    #: Whether it is the account's default, which a sandbox is on when none is chosen.
    default: bool
    start: TemplateStart
    variables: list[str]
    #: Of its variables, the ones kept out of the sandbox.
    hidden: list[str]
    files: list[str]
    #: What a sandbox on it may reach outside itself, before its own addresses.
    network: TemplateNetwork
    #: Raised by every change to its variables, files and outbound rule.
    revision: int
    #: How many sandboxes are on it.
    sandboxes: int
    created_at: str
    updated_at: str
    #: What a sandbox made from it is given for SSH as it is made. None from an API older than it.
    ssh: TemplateSsh | None = None
    #: Tags every sandbox on it has, on top of its own. None from an API older than it.
    tags: list[str] | None = None
    #: Metadata every sandbox on it has, for the keys it does not set itself. None from an API older than it.
    metadata: dict[str, str] | None = None
    #: The buckets a sandbox on it reaches as S3, at its server's gateway. None from an API older than it.
    buckets: list[TemplateBucket] | None = None


@dataclass
class SandboxTemplate:
    """Which template a sandbox is on, and whether it has the template's secrets as they are now."""

    sandbox_id: str
    template_id: str
    name: str
    default: bool
    #: False until it next starts, or apply() names it, after a change to the template.
    up_to_date: bool
    taken_at: str
    #: The names of the variables it has from the template. Its own come on top of these.
    variables: list[str]
    #: Of those, the ones kept out of the sandbox, as it has them.
    hidden: list[str]
    files: list[str]
    #: It gets none of its template's variables, files or secrets, for good: a connected app made it, or what it was copied from.
    without_secrets: bool = False


@dataclass
class PlainVariable:
    """A variable whose commands read its value."""

    name: str
    #: Always False: hidden says which of the two a variable is.
    hidden: Literal[False]
    value: str


@dataclass
class SecretUsers:
    """The templates and sandboxes that use one of the account's secrets, by id."""

    templates: list[str]
    sandboxes: list[str]


@dataclass
class SecretRefusal:
    """A running sandbox whose server did not open one of the account's secrets: it sends the stand-in as it is."""

    sandbox_id: str
    why: str


@dataclass
class SecretAlias:
    """A template or sandbox that uses one of the account's secrets under a variable of another name."""

    kind: str
    id: str
    variable: str


@dataclass
class AccountSecret:
    """One of the account's secrets, as the API keeps it: never its value, which it cannot read."""

    #: The variable the commands of a template or sandbox that uses it see.
    name: str
    #: The hosts its value goes to, over HTTPS.
    hosts: list[str]
    #: The ids of the keys it is sealed to.
    sealed_to: list[str]
    used_by: SecretUsers
    refused: list[SecretRefusal]
    created_at: str
    updated_at: str
    #: Those of used_by that use it under a variable of another name, and that variable. None from an API before it.
    used_as: list[SecretAlias] | None = None


@dataclass
class SubscriptionSignIn:
    """A sign-in under way: the short code and where to enter it, or (Claude) the page to sign in on, which shows a code to paste back."""

    user_code: str | None
    verification_url: str | None
    authorize_url: str | None
    expires_at: str
    #: Sign-in id on the server, included when attestation is present.
    id: str | None = None
    #: Box identity attestation chained to the organization's (or fleet's) root key.
    attestation: dict[str, Any] | None = None


@dataclass
class OrgDualSealSummary:
    """Summary of an active organization-root-signed dual-seal opt-in."""

    agental_kid: str
    seq: int
    not_after: str


@dataclass
class OrgSecretPolicy:
    """An organization's sealing-key policy, registered offline root key, Rekor v2 proof, and hardening flags."""

    mode: str
    root_public_key: str | None
    sealing_key: dict[str, Any] | None
    previous_sealing_key: dict[str, Any] | None
    rekor_proof: dict[str, Any] | None
    dual_seal: OrgDualSealSummary | None
    secret_admin_only: bool
    disallow_console_plaintext: bool
    authoritative_domain: str | None
    own_apps_allowed: bool
    updated_at: str | None


@dataclass
class SubscriptionAccount:
    """What the vendor said of the account that is not a credential (ChatGPT's account id and plan)."""

    id: str | None
    plan: str | None


@dataclass
class SubscriptionStale:
    """A sign-in its vendor keeps refusing in sandboxes: ended on the vendor's side, so its person signs in again."""

    since: str
    why: str


@dataclass
class Subscription:
    """An AI subscription's sign-in (Claude, ChatGPT's Codex, GitHub Copilot, Grok Build): never its token, which nobody at agental can read."""

    #: claude, codex, copilot or grok.
    agent: str
    #: The account secret it is kept as, which templates and sandboxes use by name.
    secret: str
    #: none, signing_in, signed_in or signed_out.
    state: str
    sign_in: SubscriptionSignIn | None
    expires_at: str | None
    renew_after: str | None
    account: SubscriptionAccount | None
    #: Why it is signed out, or why the last sign-in or renewal did not finish.
    why: str | None
    signed_in_at: str | None
    #: Where to end it on the vendor's side.
    revoke_at: str
    #: Set while it is signed_in and its vendor keeps refusing its token in sandboxes (401): sign in again.
    #: None otherwise, and from an API before it said so.
    stale: SubscriptionStale | None = None


@dataclass
class AgentChoice:
    """How a template or a sandbox reaches a coding agent's vendor."""

    agent: str
    #: off, subscription or api_key.
    use: str
    #: The name its commands see it under, as a stand-in; None for off.
    secret: str | None
    #: For api_key: "secret", the account's, or "variable", the template's or sandbox's own.
    kept: str | None
    #: For subscription: its sign-in is signed out until its person signs in again.
    signed_out: bool
    #: On a sandbox: "template", its template's choice, or "sandbox", one it set itself.
    from_: str


@dataclass
class HiddenVariable:
    """A variable kept out of the sandbox. Its value is never given back, to its owner or anyone.

    Its commands see stand_in in its place, and the proxy on the sandbox's server puts the
    value in place of the stand-in on HTTPS requests to its hosts, and nowhere else.
    """

    name: str
    #: Always True: hidden says which of the two a variable is.
    hidden: Literal[True]
    #: Where its value may be sent: hostnames, and wildcards as *.example.com, which cover every name under example.com and not example.com itself.
    hosts: list[str]
    #: What its commands see in its place. It stays the same when the value is replaced, and sent anywhere but its hosts it is worth nothing.
    stand_in: str


#: A variable of a template or of a sandbox: a plain one with its value, or one kept out of the sandbox with its hosts and its stand-in.
SecretVariable = PlainVariable | HiddenVariable


@dataclass
class TemplateSandbox:
    """A sandbox on a template."""

    id: str
    name: str
    status: str
    up_to_date: bool
    taken_at: str | None
    #: The addresses it may reach on top of the template's outbound rule.
    allow: list[str]


@dataclass
class ApplyFailure:
    """A sandbox whose server did not take its template's outbound rule, and what went wrong."""

    sandbox_id: str
    error: str


@dataclass
class TemplateApplied:
    template_id: str
    revision: int
    #: The sandboxes that were brought up to date.
    applied: list[str]
    #: The sandboxes whose server did not take the new outbound rule. Each is held to the rule it had, and is not up to date.
    failed: list[ApplyFailure]


@dataclass
class ExecResult:
    """What a command ended with. A command that failed is still an answer: read exit_code."""

    exit_code: int
    stdout: str
    stderr: str
    truncated: bool


@dataclass
class ExecEvent:
    """Output of a command as it arrives, then what it exited with.

    ``type`` is ``stdout`` or ``stderr`` with ``data``, then ``exit`` with ``exit_code``.
    """

    type: Literal["stdout", "stderr", "exit"]
    data: str = ""
    exit_code: int | None = None


@dataclass
class TerminalExit:
    """How a sandbox's terminal ended.

    ``close_code`` is 1000 when the shell ended, and then ``exit_code`` says what it exited with.
    4003: what let it be opened no longer does (a key taken away, a session ended, the sandbox
    stopped). 4008: nothing was typed for 30 minutes. 4009: a kept shell was opened again
    elsewhere, where it runs on. 4011: it could not be opened, or its sandbox stopped answering.
    1006: the connection was lost.
    """

    #: What the shell exited with, or None when the terminal was closed before the shell said.
    exit_code: int | None
    #: The signal that ended the shell, 0 when none did.
    signal: int
    #: Whether the shell was ended because a terminal is kept open at most 12 hours.
    timed_out: bool
    #: The WebSocket's close code.
    close_code: int
    #: The close reason the API gave, in words.
    reason: str
    #: The code of the error the API said before it closed the terminal, when it said one.
    error_code: str | None = None
    #: That error's message.
    error_message: str | None = None


@dataclass
class KeptTerminalExit:
    """How a kept shell ended."""

    code: int
    #: The signal that ended it, 0 when none did.
    signal: int


@dataclass
class KeptTerminal:
    """A shell kept in a sandbox (opened with keep=True): it runs on when its terminal closes."""

    #: pty_ and 16 hex digits: what terminal(attach=...) and close_terminal() take.
    id: str
    #: Its number in the sandbox, from 1, in the order the shells were opened.
    n: int
    started_at: str
    #: What runs in its foreground now, or the shell's own name at its prompt. None once it has ended, or where it cannot be read.
    running: str | None
    #: The foreground program's working directory, or None.
    cwd: str | None
    #: Whether a terminal has it open now.
    attached: bool
    #: The bytes it has printed: more than when last looked at means new output.
    output: int
    #: How it ended; None while it runs. An ended shell stays listed until it is closed.
    exit: KeptTerminalExit | None = None


@dataclass
class CommandOutputFrom:
    """The oldest byte of each of a command's streams that output() can still read."""

    stdout: int
    stderr: int


@dataclass
class CommandStdinState:
    """Where a command's stdin stands, for one started with stdin=True."""

    #: Whether it still takes bytes: False once it was closed, or the command ended.
    open: bool
    #: The bytes of it accepted so far: where the next write goes.
    offset: int


@dataclass
class Command:
    """A command left running in the background, and its output so far.

    The fields after finished_at are None in an answer from an API from before durable commands.
    """

    id: str
    sandbox_id: str
    pid: int | None
    #: running, succeeded, failed or timed_out.
    status: str
    #: The code the program exited with. None while it runs, and whenever it did not exit by itself: end_reason says why.
    exit_code: int | None
    #: The last 65,536 characters it wrote to stdout, as last saved: while it runs, up to 30 seconds old. list() leaves
    #: the output out, and it is "" there: get() reads it. output() reads every byte still kept.
    stdout: str
    stderr: str
    started_at: str
    finished_at: str | None
    #: How it ended: exited, signaled, timed_out, failed_to_start, sandbox_stopped, sandbox_restarted, sandbox_moved or
    #: lost. None while it runs.
    end_reason: str | None = None
    #: The signal that ended it, for end_reason signaled.
    signal: int | None = None
    #: Whether its sandbox is stopped with its memory kept: it goes on from where it was when the sandbox starts.
    paused: bool | None = None
    #: False while it is not known whether it started, after a start whose answer was lost.
    launched: bool | None = None
    #: The folder it runs in.
    cwd: str | None = None
    #: The name it was started with, or None. A job's run has its job's name.
    name: str | None = None
    #: Its time limit in milliseconds. None for none, as for one started with no_timeout=True.
    timeout_ms: int | None = None
    #: Bytes it has written to stdout in all, whether still kept or not.
    stdout_bytes: int | None = None
    stderr_bytes: int | None = None
    #: The oldest byte of each stream output() can still read, while its sandbox runs: each keeps its last 1 MiB.
    output_from: CommandOutputFrom | None = None
    #: Its stdin, for one started with stdin=True. None for one whose stdin is /dev/null.
    stdin: CommandStdinState | None = None


@dataclass
class CommandOutputEvent:
    """What output() reads of a command, in order.

    ``output``: ``data``, the bytes of ``stream`` from ``offset``. Bytes are as the command wrote them:
    a character may be split across two events.
    ``gap``: bytes of ``stream`` from ``offset`` up to ``to`` were overwritten before they were read,
    as each stream keeps its last 1 MiB.
    ``end``: the command has ended, and ``command`` is it as it ended. Nothing comes after it.
    """

    type: Literal["output", "gap", "end"]
    stream: Literal["stdout", "stderr"] | None = None
    offset: int = 0
    data: bytes = b""
    #: For a gap: the first byte after it.
    to: int | None = None
    command: Command | None = None


@dataclass
class JobTarget:
    """Where a job runs: a sandbox it keeps, by its id, with its name; or, with sandbox None, a template that a fresh sandbox is made from for each run."""

    #: The sandbox it runs in. None for a job on fresh sandboxes.
    sandbox: str | None
    sandbox_name: str | None
    #: The template each run's fresh sandbox is made from, by its id, with its name. None for a job on a sandbox it keeps.
    template: str | None = None
    template_name: str | None = None
    #: The size of each fresh sandbox. None for a job on a sandbox it keeps, or for the template's size.
    size: str | None = None


@dataclass
class JobMadeBy:
    """Who made a job: kind is person or key, and name the person's name or email, or the key's name.

    name is None once the person's account was erased.
    """

    kind: str
    name: str | None


@dataclass
class JobInput:
    """One of a job's inputs: a variable a run is given, as its command's environment."""

    #: Its default, as a run by the clock is given it; a secret one's as ••••. None for one a run must be given.
    default: str | None
    #: Whether its value is sealed where it is kept, and masked as •••• in output.
    secret: bool = False


@dataclass
class JobEvent:
    """An event that starts a job: another job's run ending (job.run_finished), mail arriving at a sandbox (email.received), or a request to an identity its sandbox holds in a guild (guild.request)."""

    #: job.run_finished, email.received or guild.request.
    on: str
    #: job.run_finished: the other job's id and name, and which of its runs' ends start this one: succeeded, failed (for good, after its retries) or any.
    job: str | None = None
    job_name: str | None = None
    outcome: str | None = None
    #: email.received: the sandbox whose mail starts it, and its name.
    sandbox: str | None = None
    sandbox_name: str | None = None
    #: guild.request: the guild and the identity whose requests start it, by id, and their names.
    guild: str | None = None
    guild_name: str | None = None
    member: str | None = None
    member_name: str | None = None


@dataclass
class JobRunTrigger:
    """The event that started a run, where its started_by is event."""

    #: job.run_finished, email.received or guild.request.
    on: str
    #: job.run_finished: the job whose run ended, that run, and how it ended, as the command's AGENTAL_TRIGGER_JOB, AGENTAL_TRIGGER_RUN and AGENTAL_TRIGGER_OUTCOME.
    job: str | None = None
    job_name: str | None = None
    run: str | None = None
    outcome: str | None = None
    #: email.received: the sandbox and the message's id, as AGENTAL_TRIGGER_SANDBOX and AGENTAL_TRIGGER_EMAIL.
    sandbox: str | None = None
    sandbox_name: str | None = None
    email: str | None = None
    #: guild.request: the guild, the identity woken, and the request, as AGENTAL_TRIGGER_GUILD, AGENTAL_TRIGGER_MEMBER and AGENTAL_TRIGGER_REQUEST.
    guild: str | None = None
    guild_name: str | None = None
    member: str | None = None
    member_name: str | None = None
    request: str | None = None


@dataclass
class JobRun:
    """One run of a job: when it was due, how it ended, and what it did to its sandbox."""

    id: str
    job_id: str
    #: Its job's name. None for a job deleted while it ran.
    job_name: str | None
    #: The sandbox it ran in. None for a fresh run whose sandbox is not made yet, or could not be.
    sandbox_id: str | None
    #: When it came due, or was asked for.
    due_at: str
    #: When its command began. None for one that did not run.
    started_at: str | None
    finished_at: str | None
    #: running; succeeded, failed or timed_out, as its command ended; replaced, skipped, missed, could_not_start, interrupted, or cancelled, where someone stopped or deleted its fresh sandbox while it ran.
    outcome: str
    #: Why it ended as it did, in words, where the outcome does not say.
    reason: str | None
    exit_code: int | None
    #: Its command in the sandbox. Agental.jobs.run_output() gives its output.
    command_id: str | None
    #: Whether this run started its sandbox, which was stopped.
    started_sandbox: bool
    #: disk or memory: how this run stopped the sandbox it started. None when it did not stop it.
    stopped_sandbox: str | None
    #: Whether this run's sandbox was deleted by it: a fresh one after the run, or once keep_failed_for passed; a kept one after its command exited 0, as its job's after="delete" asks.
    deleted_sandbox: bool
    #: timer, its time came; run_now, a person in the console asked; api, an API key asked; http, a call of one of its job's addresses; event, one of its job's events (trigger says which).
    started_by: str
    #: Whether it ran in a fresh sandbox, made from its job's template for this run.
    fresh: bool = False
    #: A failed fresh run's: until when its sandbox is kept, stopped, to be looked at, then deleted. None otherwise.
    keep_until: str | None = None
    #: Whether its fresh sandbox was kept for good, by Agental.jobs.keep_sandbox(): an ordinary sandbox now.
    sandbox_kept: bool = False
    #: Which try of its due time it is: 1, then 2 and on for its job's retries. A try again after one that could not get a sandbox keeps its number.
    attempt: int = 1
    #: Whether it failed with no tries left: what the job's alerts are sent for.
    failed_for_good: bool = False
    #: What it was given, by name, as variables of its command: a secret one as ••••.
    inputs: dict[str, str] = field(default_factory=dict)
    #: The event that started it, where started_by is event.
    trigger: JobRunTrigger | None = None


@dataclass
class JobRunWithOutput(JobRun):
    """A run of a job with the last 262,144 characters its command wrote to each stream.

    Each is None where the run has no command, its output is no longer kept, or output_hidden
    is true: the API key may not run commands in the run's sandbox (exec), and output is read as
    a command's would be.
    """

    stdout: str | None = None
    stderr: str | None = None
    #: Whether stdout, or stderr, is the end of more than was kept.
    stdout_cut: bool = False
    stderr_cut: bool = False
    output_hidden: bool = False


@dataclass
class Job:
    """A command that runs in a kept sandbox, or in a fresh one made from a template for each run: on a clock, once, or only when asked, with its last run."""

    id: str
    name: str
    target: JobTarget
    #: What it runs, through sh -c.
    command: str
    #: How often, as 15m, 1h or 1d, counted from when it was made. None when cron or at says, or it runs only when asked.
    every: str | None
    #: When, as a five-field cron expression in time_zone. None when every or at says, or it runs only when asked.
    cron: str | None
    #: The one time it runs, for a job that runs once.
    at: str | None
    time_zone: str
    #: How long a run may take, in milliseconds, as the API says it. create() and update() take it in seconds, as timeout.
    timeout_ms: int
    #: skip, replace or parallel: what a run does while the last one still goes.
    overlap: str
    #: start: a run starts a stopped sandbox, and stops it again after. skip: a run that finds it stopped is skipped. None for a job on fresh sandboxes.
    if_stopped: str | None
    #: stop, pause or delete: what a run does to its sandbox after. None for a job on fresh sandboxes.
    after: str | None
    enabled: bool
    #: Why it paused itself: after 10 runs one after another failed for good, or its sandbox was deleted. None for one paused by hand, or on.
    paused_reason: str | None
    #: When it next runs. None while it is paused, for one that ran once, and for one that runs only when asked.
    next_run_at: str | None
    last_run: JobRun | None
    made_by: JobMadeBy
    created_at: str
    updated_at: str
    #: How long a failed run's fresh sandbox is kept, stopped, as 0, 30m or 24h. None for a job on a sandbox it keeps.
    keep_failed_for: str | None = None
    #: How many times a run that failed or ran out of time is tried again, 0 to 5.
    retries: int = 0
    #: Who is told when a run fails for good and when the job works again: email, webhook, both or none.
    alerts: str = "email"
    #: When its failing stretch began: the due time of its first run that failed for good since it last worked. None while it works.
    failing_since: str | None = None
    #: The variables a run may be given, by name, each with its default.
    inputs: dict[str, JobInput] = field(default_factory=dict)
    #: The events that start it: another job's run ending, or mail arriving at a sandbox.
    events: list[JobEvent] = field(default_factory=list)
    #: The most its runs may cost in a calendar month (UTC), in micro-dollars: reached, it pauses itself. None: no limit.
    max_monthly_spend_micros: int | None = None
    #: What its runs cost this calendar month so far, in micro-dollars. None where it has no limit.
    spent_this_month_micros: int | None = None


@dataclass
class JobPut:
    """What Agental.jobs.put() answers: the job as it is now, whether it was made, and whether it changed."""

    job: Job
    #: It was not there, and was made.
    created: bool
    #: It was made, or changed; False where it was that already.
    changed: bool


@dataclass
class JobTrigger:
    """A job's HTTP address: a POST to its url starts a run, from anywhere, with the secret it was made with."""

    id: str
    job_id: str
    #: Its address, as https://agental.run/trg_…. None where this deployment serves no addresses.
    url: str | None
    #: How a caller proves it may call: bearer, the secret as Authorization: Bearer; github, X-Hub-Signature-256; stripe, Stripe-Signature; hmac-sha256, an HMAC-SHA256 of the body in header. The secret as a bearer token is always taken.
    signature: Literal["bearer", "github", "stripe", "hmac-sha256"]
    #: The header an hmac-sha256 signature is sent in. None for the others.
    header: str | None
    #: accepted: a call is answered at once, 202 with the run's id. wait: it is held until the run ends, up to 60 seconds, and answered with its outcome and output.
    respond: Literal["accepted", "wait"]
    #: How many calls a minute it takes.
    rate_per_minute: int
    created_at: str
    #: When its secret was last rotated. None for one never rotated.
    rotated_at: str | None
    #: Whether the sender's own signing secret is set (Stripe makes one for each endpoint): signatures are checked with it.
    signing_secret_set: bool | None = None


@dataclass
class JobTriggerWithSecret:
    """A trigger with its secret, as Agental.jobs.triggers.create() and rotate() answer it: the secret is shown this once.

    The secret is read from secret on purpose, and nowhere else: repr(), vars(), dataclasses.asdict(),
    a copy and a pickle leave it out, so that logging the answer does not log a working secret.
    """

    __slots__ = ("__dict__", "__weakref__", "__secret")

    trigger: JobTrigger

    @property
    def secret(self) -> str:
        """The secret a caller proves itself with. It is given this once; a copy or a pickle of this answer does not have it."""
        return _shown_once(self, "_JobTriggerWithSecret__secret")

    def _remember_shown_once(self, data: dict[str, Any]) -> None:
        self.__secret = data["secret"]

    def __getstate__(self) -> dict[str, Any]:
        return dict(vars(self))


@dataclass
class GuildTrigger:
    """A guild's address on agental.run: a POST to its url posts an event from outside into the guild.

    What a call says becomes a request to its role, or the answer to a request waiting on the call's subject.
    """

    id: str
    #: Its name, unique in the guild: the name its posts are from.
    name: str
    #: The role its requests are to.
    to_role: str
    channel: str
    #: Its address, as https://agental.run/gtr_…. None where this deployment serves no addresses.
    url: str | None
    #: How a caller proves it may call: bearer, github, stripe or hmac-sha256. The secret as a bearer token is always taken.
    signature: Literal["bearer", "github", "stripe", "hmac-sha256"]
    #: The header an hmac-sha256 signature is sent in. None for the others.
    header: str | None
    #: How many calls a minute it takes.
    rate_per_minute: int
    #: Whether the sender's own signing secret is set (Stripe makes one for each endpoint).
    signing_secret_set: bool
    #: The events it takes, as pull_request (every action) or workflow_run.completed; None for every one.
    events: list[str] | None
    created_at: str
    #: When its secret was last rotated. None for one never rotated.
    rotated_at: str | None


@dataclass
class GuildTriggerWithSecret:
    """An address with its secret, as Agental.guilds.triggers.create() and rotate() answer it: the secret is shown this once.

    The secret is read from secret on purpose, and nowhere else: repr(), vars(), dataclasses.asdict(),
    a copy and a pickle leave it out, so that logging the answer does not log a working secret.
    """

    __slots__ = ("__dict__", "__weakref__", "__secret")

    trigger: GuildTrigger

    @property
    def secret(self) -> str:
        """The secret a caller proves itself with. It is given this once; a copy or a pickle of this answer does not have it."""
        return _shown_once(self, "_GuildTriggerWithSecret__secret")

    def _remember_shown_once(self, data: dict[str, Any]) -> None:
        self.__secret = data["secret"]

    def __getstate__(self) -> dict[str, Any]:
        return dict(vars(self))


@dataclass
class RefusedGuildCall:
    """A call of a guild's address that was refused, with why: kept 7 days."""

    id: str
    trigger_id: str
    at: str
    #: The HTTP status it was answered with, as 401 or 429.
    status: int
    #: Why it was refused, in words.
    reason: str
    #: The address it came from, where it is known.
    from_: str | None


@dataclass
class RefusedJobCall:
    """A call of a job's address that was refused, with why: kept 7 days."""

    id: str
    trigger_id: str
    at: str
    #: The HTTP status it was answered with, as 401 or 429.
    status: int
    #: Why it was refused, in words.
    reason: str
    #: The address it came from, where it is known.
    from_: str | None


@dataclass
class JobUsageLine:
    """One job's runs in a window, and their running time at the list price."""

    job_id: str
    #: None for a job deleted while a run of it went on.
    name: str | None
    #: The sandbox it runs in. None for a job on fresh sandboxes.
    sandbox_id: str | None
    sandbox_name: str | None
    size: str
    runs: int
    started_sandbox: int
    failed: int
    skipped: int
    missed: int
    running_seconds: int
    list_cost_micros: int
    #: The template its fresh sandboxes are made from. None for a job on a sandbox it keeps.
    template_id: str | None = None
    template_name: str | None = None


@dataclass
class JobUsage:
    """The jobs' runs due in a window, by job: how many, and the running time they came to."""

    since: str
    until: str
    running_seconds: int
    list_cost_micros: int
    jobs: list[JobUsageLine]


BucketKeyAccess = Literal["read", "write"]


@dataclass
class BucketKey:
    """An external S3 key's metadata, without its secret."""

    id: str
    access_key_id: str
    name: str
    access: BucketKeyAccess
    #: None represents the buckets that were ready in the gateway's region at creation.
    bucket_ids: list[str] | None
    created_at: str
    rotated_at: str | None


class CreatedBucketKey:
    """A new S3 credential. The secret is available only through the explicit getter."""

    __slots__ = ("key", "__secret_access_key")

    def __init__(self, key: BucketKey, secret_access_key: str) -> None:
        self.key = key
        self.__secret_access_key = secret_access_key

    @property
    def secret_access_key(self) -> str:
        return self.__secret_access_key

    def __reduce__(self) -> NoReturn:
        raise TypeError("An external S3 key's secret is not pickled.")


@dataclass
class Bucket:
    """Files your organization keeps apart from any sandbox, until it deletes the bucket."""

    id: str
    #: Lower-case letters, digits and hyphens, used once in its organization.
    name: str
    #: The region it was made in, and stays in: only sandboxes of that region reach it.
    region: str
    #: "ready": in use. "deleting": its delete was asked, its name is free, no sandbox is newly given it, and its files
    #: are being removed from storage.
    state: str
    created_at: str


@dataclass
class Snapshot:
    id: str
    sandbox_id: str
    name: str
    created_at: str
    browsable: bool
    size: str | None
    sandbox_deleted: bool
    #: The name of the sandbox it was taken of, kept after that sandbox is deleted. None when no record of it is left.
    sandbox_name: str | None = None
    #: The status of the sandbox it was taken of: deleted once it is. None from an API that does not send it.
    sandbox_status: str | None = None
    #: "ready": it can be used. "deleting": its delete was asked and is finishing by itself; it is no longer charged and can
    #: no longer be used. "rolling_back": a roll-back of its sandbox to an earlier snapshot is discarding it; usually within a minute it is
    #: ready again if the roll-back was not made, and gone if it was. None from an API that does not send it.
    state: str | None = None
    #: For a snapshot with memory that only an old version of the server software can put back, which is being
    #: retired: when that happens, ISO 8601. After it, a sandbox made from it starts from its disk. None otherwise.
    memory_retires_at: str | None = None
    #: Where it is kept. "server_and_storage": on its server, and a whole copy is in storage. "storage": in storage only, after its server was lost or emptied; rolling
    #: back to it or making a sandbox from it restores the copy, which takes minutes. "server": on its server only, with no
    #: whole copy in storage yet. "your_server": on a server your organization joined, which is never copied. "your_archive": inside
    #: its archived sandbox's archive in your organization's own bucket; start that sandbox to use it. A copy holds the disk, not
    #: the memory. None from an API that does not send it.
    kept: str | None = None
    #: When its whole copy in storage was made, ISO 8601, for "server_and_storage" and "storage". None otherwise.
    copied_at: str | None = None


@dataclass
class HostRoute:
    """A port of a sandbox, and the address it is reached at."""

    id: str
    sandbox_id: str
    port: int
    title: str
    public: bool
    hidden: bool
    proxy_path: str
    registered: bool
    listening: bool
    proxy: str
    #: The public address. None when the route is not public or public addresses are off.
    url: str | None
    #: Who may open the address: "anyone", or "organization" for your organization's people and keys with endpoint.open.
    #: None for a port with no address.
    access: Literal["anyone", "organization"] | None = None


#: A port with an https address of its own (Network → Endpoints in the console).
Endpoint = HostRoute


@dataclass
class DesktopState:
    """Whether a sandbox has a desktop turned on, the size of its screen, and where it is watched."""

    #: Whether a desktop is turned on for the sandbox. It stays so through a stop and a start.
    enabled: bool
    enabled_at: str | None
    #: Whether the desktop is running in the sandbox's machine now.
    running: bool
    width: int | None
    height: int | None
    #: 2 when the screen is drawn with twice the pixels each way, as sharp as a high-density display; points and sizes are still width by height. None while it is off.
    scale: int | None
    #: What DISPLAY is to be for a command that opens a window on it. None while it is off.
    display: str | None
    #: Where it is watched and used, in a browser. Keep it as a password is kept. None while it is not running.
    url: str | None


@dataclass
class SshState:
    """Whether SSH into a sandbox is on, and where to connect while it is."""

    #: Whether SSH is turned on for the sandbox. It stays so through a stop and a start.
    enabled: bool
    enabled_at: str | None
    #: host:port, as ssh -p takes them apart. None while it is off.
    address: str | None
    host: str | None
    port: int | None
    #: The user to log in as: root. None while it is off.
    user: str | None
    #: The machine's host key, to pin in known_hosts. None while it is off.
    host_key: str | None


@dataclass
class SshKey:
    """A key that may log in to a sandbox as root."""

    #: What remove_key() takes.
    id: str
    fingerprint: str
    type: str
    #: What the key's line says after it, as user@host. None when it says nothing.
    comment: str | None


@dataclass
class AuditActor:
    """Who acted: a person, an API key, a sandbox's own token, a guild identity, or agental itself."""

    kind: Literal["user", "key", "sandbox", "guild_member", "scim_token", "agental"]
    #: The person's, key's, sandbox's or guild identity's id. None for agental.
    id: str | None
    #: How it was known when it acted: a person's email, a key's name.
    label: str


@dataclass
class AuditTarget:
    """What it was done to, with its name then."""

    kind: str
    id: str
    name: str | None


@dataclass
class AuditEntry:
    """One entry of the organization's audit log: who did what, when, from where, and to what."""

    id: str
    created_at: str
    #: What was done, as group.verb: "key.created".
    action: str
    actor: AuditActor
    #: The address the request came from. None for what agental did.
    ip: str | None
    user_agent: str | None
    target: AuditTarget | None
    #: What changed, in a few values. Never a secret's value, a token or a code.
    details: dict[str, Any]


@dataclass
class AuditLogPage:
    entries: list[AuditEntry]
    #: Pass as cursor for the next page. None on the last.
    next_cursor: str | None


@dataclass
class OrgSshKey:
    """One of the organization's SSH public keys: never more of it than its fingerprint."""

    #: What remove() and set_templates() take.
    id: str
    fingerprint: str
    type: str
    #: What the key's line says after it, as user@host. None when it says nothing.
    comment: str | None
    #: The templates whose sandboxes it logs in to as root, by id, or ["*"] for every template, new ones too.
    templates: list[str]
    #: The id of the account that let it in. None when an API key of no person did, or that account is gone.
    added_by: str | None
    added_at: str


@dataclass
class OrgSshKeyChange:
    """A key let in or changed, and the sandboxes the change could not reach now.

    Those are running sandboxes whose machine could not be asked, and stopped ones whose kept SSH
    port could not be closed. A key let in reaches a running one at its next start. A change or a
    removal is tried again until it is in, and until then the key it took away may still log in
    there: stopping the sandbox is the sure way.
    """

    key: OrgSshKey
    not_reached: list[str]


@dataclass
class OrgSshKeyAdded(OrgSshKeyChange):
    """A key let in for the organization.

    ``added`` is False when the organization had it already: it is answered as it is, its
    templates unchanged (and False on a repeat of an ask whose answer was lost).
    ``from_templates`` are the templates that let the key in themselves and gave it up to this
    list, which picks them on top of those asked for.
    """

    added: bool
    from_templates: list[str]


@dataclass
class TemplateSsh:
    """What a sandbox made from a template is given for SSH as it is made."""

    #: Whether SSH is turned on for it as it is made, as Sandbox.ssh.on() would.
    enabled: bool
    enabled_at: str | None
    #: The keys let in to its machine as it is made, in the order they were added.
    keys: list[SshKey]


@dataclass
class ClosedAccount:
    """When an account was closed, and when it will be erased unless it is reopened before then."""

    closed_at: str
    erase_at: str


@dataclass
class Me:
    """Who a key or session belongs to."""

    id: str
    name: str
    email: str | None
    role: str
    active_organization_id: str
    #: When the account was closed and will be erased. None while it is open.
    closed: ClosedAccount | None


#: A role in a team. An owner is made from a member who is there; an invite asks for member or admin.
TeamRole = Literal["owner", "admin", "member"]


@dataclass
class Organization:
    """An organization the key owner belongs to.

    For other organizations only id, name, personal and role are available.
    The plan and sign-in fields are None when unavailable.
    """

    id: str
    name: str
    personal: bool
    #: The person's role in it.
    role: TeamRole | None
    #: Whether its plan lets it have members besides its owners: Pro, up to 10 people, and Business.
    members_allowed: bool | None = None
    #: Whether it requires two-factor sign-in of everyone in it.
    require_two_factor: bool | None = None
    #: When that starts to hold, while the seven days' notice given with it runs. None once it holds, and when nothing is required.
    two_factor_starts_at: str | None = None
    #: Whether it requires everyone in it to sign in through its single sign-on.
    require_sso: bool | None = None
    #: When that starts to hold, while its seven days' notice runs. None once it holds, and when it is not required.
    sso_starts_at: str | None = None


@dataclass
class Team:
    """A team, with the caller's role in it."""

    id: str
    name: str
    personal: bool
    created_at: str
    role: TeamRole
    #: Whether it requires two-factor sign-in of everyone in it.
    require_two_factor: bool
    #: When that starts to hold, while the seven days' notice given with it runs. None once it holds, and when nothing is required.
    two_factor_starts_at: str | None = None
    #: Whether it requires everyone in it to sign in through its single sign-on.
    require_sso: bool = False
    #: When that starts to hold, while its seven days' notice runs. None once it holds, and when it is not required.
    sso_starts_at: str | None = None


@dataclass
class Member:
    """Someone in a team, with their role and when they were added."""

    user_id: str
    name: str | None
    email: str | None
    role: TeamRole
    added_at: str
    added_by: str | None
    #: Whether their account has two-factor sign-in on. Told only to the team's owners and admins signed in, never to a key: None otherwise.
    two_factor: bool | None = None
    #: Whether they joined because the team's single sign-on signed them in, rather than by an invite. Told as two_factor is.
    added_by_sso: bool | None = None
    #: When they last signed in through the team's single sign-on. Told as two_factor is; None otherwise, and when they never did.
    sso_signed_in_at: str | None = None
    #: Whether the team's identity provider added them by SCIM provisioning. Told as two_factor is.
    added_by_scim: bool | None = None


@dataclass
class SsoSamlCertificate:
    """What the identity provider's signing certificate says, read from it: public, as the certificate is."""

    #: Its SHA-256 fingerprint, as AB:CD:…, to check against the provider's.
    fingerprint_sha256: str
    subject: str
    valid_from: str
    #: When it runs out: nobody signs in through the connection after it, until its new one is saved.
    valid_to: str


@dataclass
class SsoConnection:
    """A team's connection to its identity provider, by OIDC or SAML. Never its client secret.

    An OIDC connection has issuer, client_id and discovery_url; a SAML one has entry_point,
    idp_entity_id, idp_certificate and certificate. The other protocol's fields are None.
    """

    #: The connection's id, sso_….
    id: str
    protocol: Literal["oidc", "saml"]
    created_at: str
    updated_at: str
    issuer: str | None = None
    client_id: str | None = None
    #: Where the provider's OpenID configuration is read: the issuer with /.well-known/openid-configuration.
    discovery_url: str | None = None
    #: SAML: the provider's single sign-on URL, where agental sends people to sign in.
    entry_point: str | None = None
    #: SAML: the provider's entity ID, the Issuer of its assertions.
    idp_entity_id: str | None = None
    #: SAML: the provider's signing certificate, PEM.
    idp_certificate: str | None = None
    certificate: SsoSamlCertificate | None = None


@dataclass
class SsoSamlServiceProvider:
    """agental's side of a SAML connection, to give the provider's app: the same before a connection is saved."""

    entity_id: str
    acs_url: str
    metadata_url: str


@dataclass
class SsoDomainRecord:
    """The TXT record that proves a domain, to add at its DNS."""

    name: str
    value: str


@dataclass
class SsoDomain:
    """A domain a team proves by a TXT record, so that addresses at it sign in through its connection."""

    domain: str
    #: pending until its TXT record was found, then proved.
    status: Literal["pending", "proved"]
    record: SsoDomainRecord
    proved_at: str | None


@dataclass
class SsoPlan:
    """What the team's plan includes of single sign-on now."""

    oidc: bool
    saml: bool
    scim: bool
    require_sso: bool


@dataclass
class Sso:
    """A team's single sign-on: its connection, its domains, the URLs for the provider's app, and what its plan includes."""

    #: The connection to its identity provider, or None while there is none.
    connection: SsoConnection | None
    domains: list[SsoDomain]
    #: The redirect URI to give the app at the identity provider: the same for every connection.
    callback_url: str
    plan: SsoPlan
    #: agental's entity ID, ACS URL and metadata URL, for a SAML connection's app at the provider.
    saml: SsoSamlServiceProvider | None = None


@dataclass
class ScimToken:
    """One of a team's SCIM tokens: never the token itself, which is shown once, when it is made in the console."""

    #: The token's id, scimtok_….
    id: str
    name: str
    #: Its first characters, as scim_AbCd, to tell it apart in the provider's settings.
    prefix: str
    created_at: str
    #: Who made it, and their name or address: None once their account is gone.
    created_by: str | None
    created_by_name: str | None
    #: When the identity provider last used it, to the minute; None when it never did.
    last_used_at: str | None


@dataclass
class ScimTokens:
    """A team's SCIM tokens, and the base URL its identity provider sends SCIM to."""

    base_url: str
    tokens: list[ScimToken]


@dataclass
class SignInRules:
    """How an organization's members must sign in to reach it."""

    #: Whether everyone in it, its owners included, must have two-factor sign-in on to use it signed in.
    require_two_factor: bool
    #: When requiring two-factor starts to hold, while the seven days' notice given with it runs: until then nobody is refused. None once it holds, and when it is not required.
    starts_at: str | None = None
    #: Whether everyone in it must sign in through its single sign-on to use it signed in (Business): a session made another way is refused with sso_required, but an owner's whose account has two-factor on. API keys are not held. Only an owner signed in through it turns it on, in the console: a key never does.
    require_sso: bool = False
    #: When requiring single sign-on starts to hold, while its seven days' notice runs. None once it holds, and when it is not required.
    sso_starts_at: str | None = None


@dataclass
class Invite:
    """An invitation to a team, open for seven days."""

    id: str
    email: str
    role: Literal["admin", "member"]
    #: open, accepted, revoked or expired.
    status: str
    invited_by: str | None
    created_at: str
    expires_at: str
    #: sent when it was emailed, email_not_configured where mail is not set up and the link is given by hand.
    delivery: str


@dataclass
class BrowserState:
    """Whether a sandbox's browser is turned on to be driven from outside it, whether it has a window, and where to connect."""

    #: Whether the browser is turned on for the sandbox. It stays so through a stop and a start.
    enabled: bool
    enabled_at: str | None
    #: Whether Chrome is running in the sandbox's machine now and its DevTools answer.
    running: bool
    #: Whether Chrome has no window. False when it is on the desktop. None while it is off.
    headless: bool | None
    #: Where its DevTools are reached from outside, over a WebSocket. Keep it as a password is kept. None while it is not running.
    cdp_url: str | None
    #: Where the same DevTools are reached from inside the sandbox. None while it is off.
    local_cdp_url: str | None


@dataclass
class DesktopRegion:
    """A part of a desktop's screen, in the screen's points."""

    x: int
    y: int
    width: int
    height: int


@dataclass
class DesktopScreenshot:
    """A picture of a sandbox's screen in base64, which is what a model is handed.

    A point of the picture is at region.x + x * region.width / width on the screen.
    """

    #: image/png or image/jpeg.
    media_type: str
    width: int
    height: int
    #: The part of the screen the picture shows.
    region: DesktopRegion
    base64: str


@dataclass
class DesktopTreeWindow:
    """A window on a sandbox's screen, as its program tells it."""

    #: Its place in windows, which elements name it by.
    index: int
    program: str
    #: Its title, or "".
    title: str
    bounds: DesktopRegion
    #: Whether it is the window the keyboard goes to.
    active: bool


@dataclass
class DesktopTreeElement:
    """A button, a field, a menu or a text in a window, and where it is on the screen.

    Click its middle: (bounds.x + bounds.width // 2, bounds.y + bounds.height // 2).
    """

    #: Its place in elements, for this answer only: the screen changes.
    index: int
    #: The index of its window in windows.
    window: int
    #: What it is: push button, entry, text, menu, menu item, check box, page tab, link, label and others.
    role: str
    #: Its name, as a screen reader would say it, or "".
    name: str
    bounds: DesktopRegion
    #: What is notable about it now: focused, checked, selected, expanded, pressed, editable, disabled. None when nothing is.
    states: list[str] | None = None
    #: The text in it, for a field.
    value: str | None = None


@dataclass
class DesktopTree:
    """What is on a sandbox's screen as its programs tell it: its windows, and the elements in them."""

    windows: list[DesktopTreeWindow]
    elements: list[DesktopTreeElement]
    #: Whether there was more than the limit, or than could be read in the time a read is given.
    truncated: bool


@dataclass
class DesktopLink:
    """A link to a sandbox's desktop: to watch it only, or to use it as well, until it expires."""

    id: str
    #: view to watch the screen only, control to use it as well.
    access: str
    #: Where it leads, in a browser. Keep it as a password is kept until it expires.
    url: str | None
    created_at: str
    expires_at: str
    #: Whether a stream that is open through it is cut when it expires.
    cut_on_expiry: bool


@dataclass
class FileContents:
    """A file read from a sandbox."""

    path: str
    #: text or base64: which of the two holds the file.
    encoding: str
    bytes: int
    #: When it was last changed, to the nanosecond: what write() takes as if_modified_at.
    #: None for a sandbox made before this could be read.
    modified_at: str | None
    text: str | None = None
    base64: str | None = None


@dataclass
class FileWritten:
    path: str
    bytes: int
    #: When it was last changed, to the nanosecond. None for a sandbox made before this could be read.
    modified_at: str | None = None


@dataclass
class FileLink:
    """An address that writes (PUT) or reads (GET) one file with no key, until expires_at. Keep it secret."""

    url: str
    method: str
    path: str
    expires_at: str
    #: The largest file it takes or gives.
    most_bytes: int


@dataclass
class FileMoved:
    from_: str
    to: str


@dataclass
class FolderEntry:
    """One thing in a folder."""

    name: str
    #: file, folder, link or other.
    kind: str
    #: A file's size; 0 for a folder.
    bytes: int
    modified_at: str
    #: A link's: what it points to.
    target: str | None = None
    #: A link's, outside the work folder: what it leads to. None where it leads nowhere.
    leads_to: str | None = None


@dataclass
class Folder:
    """A folder in a sandbox and what it holds, by name."""

    path: str
    entries: list[FolderEntry]
    #: Whether it holds more than the first 10,000 entries by name, listed here.
    truncated: bool


@dataclass
class Restored:
    snapshot: Snapshot
    #: Ids of the snapshots taken since, which a roll back discards.
    discarded: list[str]


@dataclass
class SizeInfo:
    """One size: one of the five, or one of your organization's own, whose fields after disk_gb are set only for its own."""

    name: str
    vcpu: int
    memory_mb: int
    disk_gb: int
    #: True for one of your organization's own sizes; None for the five.
    custom: bool | None = None
    #: Where one of your own runs: own (your organization's servers), agental (agental's) or both.
    where: Literal["own", "agental", "both"] | None = None
    #: What one counts for on the running count: its memory over 2 GiB, or its vCPUs where they are more.
    units: int | None = None
    #: Its price an hour on agental's servers, in millionths of a dollar; spot is half. None where it runs only on your own servers, where it is free.
    price_micros_per_hour: int | None = None
    #: When it was retired: nothing new takes it from then, and what was made with it keeps it.
    retired_at: str | None = None
    created_at: str | None = None


@dataclass
class Catalog:
    """The default region, how many of your sandboxes there are, and the sizes on offer."""

    region: str
    #: Your sandboxes that are creating, running or stopped: the account's, not the deployment's.
    used: int
    sizes: list[SizeInfo]
    vm_isolation: bool
    #: The regions sandboxes can be made in now, the default first. Empty from an API older than regions.
    regions: list[str] = field(default_factory=list)


@dataclass
class Region:
    """A region sandboxes can be made in: what it is called, where its servers are, and the sizes it has room for now."""

    name: str
    label: str
    about: str
    #: True for the region a create that names none is made in.
    default: bool
    sizes_with_room: list[str]


@dataclass
class SignIn:
    password: bool
    email_code: bool
    github: bool
    google: bool
    #: A passkey, for an account that has added one: both steps of two-factor sign-in at once. False from an API older than passkeys.
    passkey: bool = False


@dataclass
class PolicyEmail:
    """Sandbox mail: whether it is offered here. It is off for each sandbox until that sandbox's owner turns it on."""

    #: Whether a sandbox can be sent mail.
    receiving: bool
    #: Whether a sandbox can send mail. It can write to one address only: its own account's.
    sending: bool
    #: The domain every sandbox's mail domain is under. None where there is no mail.
    domain: str | None


@dataclass
class Policy:
    """What applies to every account here."""

    signup: str
    sandboxes_per_account: int | None
    default_ttl_seconds: int | None
    max_ttl_seconds: int | None
    public_urls: bool
    route_domain: str | None
    routes_per_sandbox: int | None
    forks: bool
    archiving: bool
    archive_after_seconds: int | None
    email: PolicyEmail
    password_sign_up: bool
    sign_in: SignIn
    #: Whether a sandbox can be reached over SSH here.
    ssh: bool
    #: Whether a sandbox can be given a desktop here.
    desktop: bool
    #: Whether a sandbox's browser can be driven from outside it here, over the Chrome DevTools Protocol.
    browser: bool
    #: Whether a sandbox can be held to an outbound rule here.
    network_policy: bool
    #: Whether a variable can be kept out of its sandbox here: set with hosts, its commands see a stand-in in its place.
    hidden_variables: bool
    #: Whether a sandbox's CPU, memory, disk and network are read and kept here.
    metrics: bool
    #: Whether an account's sandbox metrics and lifecycle events can be sent to a collector of its own here.
    telemetry: bool
    #: Whether GitHub Actions jobs can run on sandboxes here: an organization connects GitHub in the console, and a job asks for runs-on: agental or agental-<size>. False from an API older than that.
    runs_on: bool = False
    #: Whether a sandbox can be paused here: pause(). False from an API older than that.
    keep_memory: bool = False
    #: Whether a sandbox's terminal can be opened here: a login shell in it, over a WebSocket (POST /v1/sandboxes/{id}/terminal). False from an API older than that.
    terminal: bool = False
    #: The npm package the agental command is published as, for npx <it>@latest. None until it is published.
    cli_package: str | None = None
    #: Where the console is, such as https://console.agental.io: its Billing page is console_url/billing.
    console_url: str | None = None
    #: Whether a sandbox's web traffic can leave through a residential address here, at $3 a GB. False from an API older than that.
    residential_egress: bool = False
    #: Whether Claude Managed Agents' self-hosted environments can be connected here, so that their sessions' tool calls run in this account's sandboxes. False from an API older than that.
    managed_agents: bool = False
    #: Whether scans of managed images and organization image policies are enabled.
    image_security: bool = False
    #: Whether the deployment offers managed software updates for existing sandboxes.
    software_updates: bool = False
    sandbox_capabilities: bool = False


@dataclass
class MailUsage:
    """Mail in a window. It is counted by UTC day, and deleting a message, or a sandbox, takes nothing away from it."""

    #: Messages taken for a sandbox.
    received: int
    #: Messages a sandbox sent.
    sent: int
    #: What they come to at 500 a message, in millionths of a US dollar: $0.50 a thousand.
    cost_micros: int


@dataclass
class StoppedUsage:
    """Stopped time in a window, and what it comes to at the stopped price: nothing in the first 14 days after each stop, then $0.05 a GB a month of what it stores."""

    seconds: int
    #: Not a charge here: Billing says what is.
    list_cost_micros: int


@dataclass
class SandboxStorage:
    """A stopped sandbox's storage now: what it stores, when its free days end, and what it costs an hour."""

    #: In bytes: its pack's size once archived, else what its server said at its stop, else its whole disk.
    stored_bytes: int
    #: When the free days of its stretch end, 14 days after its stop.
    free_until: str | None
    #: What it costs an hour now, in millionths of a US dollar: 0 in its free days.
    micros_per_hour: int
    #: What a stopped sandbox costs past its free days, for each GB it stores, a month: 50,000 is $0.05.
    micros_per_gb_month: int
    free_days: int


@dataclass
class SnapshotsUsage:
    """Snapshots past the account's free ones in a window."""

    #: Snapshots kept at the end of the window.
    kept: int
    #: How many of the oldest cost nothing.
    free: int
    #: Seconds of snapshots kept past the free ones: two of them for an hour is 7,200.
    charged_seconds: int
    #: At $1.70 a month each. Not a charge here: Billing says what is.
    list_cost_micros: int


@dataclass
class SandboxUsage:
    sandbox_id: str
    duration_ms: int
    since: str | None
    until: str
    seconds: int
    list_cost_micros: int
    mail: MailUsage
    currency: str
    cost: None
    billing: str
    #: Stopped time, apart from the running time above. None from an API older than it.
    stopped: StoppedUsage | None = None
    #: While it is stopped: what it stores and its price now. None while it runs, and from an API older than it.
    storage: SandboxStorage | None = None


@dataclass
class UsageBySandbox:
    sandbox_id: str
    name: str | None
    size: str
    running: bool
    seconds: int
    list_cost_micros: int
    #: Seconds it was stopped in the window, with its disk kept, and what they come to at the stopped price.
    stopped_seconds: int = 0
    stopped_list_cost_micros: int = 0


@dataclass
class UsageByKey:
    api_key_id: str | None
    name: str | None
    sandboxes: int
    seconds: int
    list_cost_micros: int


@dataclass
class UsageByMember:
    """The running time of the sandboxes one person made: in a team, by member."""

    #: Who made them. None for sandboxes made by whoever runs the service.
    user_id: str | None
    sandboxes: int
    seconds: int
    list_cost_micros: int


@dataclass
class DaySnapshotsUsage:
    """Snapshots past the free ones on one day."""

    charged_seconds: int
    list_cost_micros: int


@dataclass
class UsageByDay:
    """One UTC day: its running time, and beside it the day's stopped time, snapshots and mail. Added up, the days come to the totals."""

    day: str
    seconds: int
    list_cost_micros: int
    #: None from an API older than it, as are the two below.
    stopped: StoppedUsage | None = None
    snapshots: DaySnapshotsUsage | None = None
    mail: MailUsage | None = None


@dataclass
class UsageByHour:
    """One UTC hour in which a sandbox ran: its running time, and how many sandboxes ran in it."""

    #: The first moment of the hour.
    hour: str
    sandboxes: int
    seconds: int
    list_cost_micros: int


@dataclass
class MailUsageBySandbox:
    sandbox_id: str
    name: str | None
    received: int
    sent: int
    cost_micros: int


@dataclass
class AccountMailUsage(MailUsage):
    """The account's mail in a window: the total, and a line for each sandbox that had any."""

    sandboxes: list[MailUsageBySandbox]


@dataclass
class Usage:
    """Running time and what it comes to at the list price, by sandbox, by key, by day and by hour, with stopped time, snapshots and mail of the same window beside it."""

    since: str
    until: str
    seconds: int
    list_cost_micros: int
    mail: AccountMailUsage
    sandboxes: list[UsageBySandbox]
    keys: list[UsageByKey]
    days: list[UsageByDay]
    currency: str
    cost: None
    billing: str
    #: Stopped time, apart from the running time above. None from an API older than it.
    stopped: StoppedUsage | None = None
    #: Snapshots past the free ones. None from an API older than it.
    snapshots: SnapshotsUsage | None = None
    #: Each hour in which a sandbox ran, the earliest first. None from an API older than it.
    hours: list[UsageByHour] | None = None
    #: The same running time by the person who made each sandbox, the most first. None from an API older than it.
    members: list[UsageByMember] | None = None


@dataclass
class UsageTotal:
    """The totals of Usage and nothing else, the same size however many sandboxes ran: GET /v1/usage/total."""

    since: str
    until: str
    seconds: int
    list_cost_micros: int
    stopped: StoppedUsage
    snapshots: SnapshotsUsage
    mail: MailUsage
    currency: str
    cost: None
    billing: str


@dataclass
class UsageDays:
    """Usage by UTC day and nothing else, as Usage's days, and the snapshots kept: GET /v1/usage/days."""

    since: str
    until: str
    days: list[UsageByDay]
    snapshots: SnapshotsUsage


@dataclass
class SandboxEmail:
    """Whether mail is on for a sandbox, and the domain its addresses end in."""

    #: Off, nothing sent to the sandbox is taken and nothing is charged for it. It is off until it is turned on.
    enabled: bool
    #: Since when it is on. None while it is off.
    enabled_at: str | None
    #: What every address of the sandbox ends in: any name before the @ reaches it. None where no mail is offered.
    domain: str | None


@dataclass
class EmailAttachment:
    filename: str | None
    content_type: str
    size_bytes: int


@dataclass
class EmailChecks:
    """What the mail server made of who sent a message: pass, fail, or none where the sender's domain says nothing.

    None where it was not checked. A message that passes all three still says nothing of
    whether its sender means well.
    """

    spf: str | None
    dkim: str | None
    dmarc: str | None


@dataclass
class EmailMessageSummary:
    """A message as a list gives it: who it is from and for, what was made of its sender, and where a sent one has got to."""

    id: str
    sandbox_id: str
    #: received or sent.
    direction: str
    #: Who the message says it is from. None for a bounce that names nobody. from is a word of Python's, hence the underscore.
    from_: str | None
    #: The address the message was delivered to. It can differ from the To header a person would see.
    to: str
    subject: str | None
    #: The size of the message as it was transmitted, attachments and all.
    size_bytes: int
    #: What is attached, by name and size. Their contents are in the raw message. None of it is scanned for anything.
    attachments: list[EmailAttachment]
    checks: EmailChecks
    #: How much the message looks like spam, where higher is worse. None where it was not scored. Nothing is done about it.
    spam_score: float | None
    #: True for a bounce, a mailing list's post or an automatic reply. Answering such mail is how two programs come to write to each other for ever.
    sent_by_program: bool
    created_at: str
    #: Where a sent message has got to: accepted, handed_over, delivered, bounced, expired or uncertain. None for one that
    #: was received. delivered says the recipient's server took it, and nothing of inbox or spam folder.
    state: str | None
    #: What a server said, where the message was refused or given up.
    state_detail: str | None


@dataclass
class EmailHeader:
    #: In lower case.
    name: str
    value: str


@dataclass
class EmailMessage(EmailMessageSummary):
    """A message with its headers and what it says.

    What it says was written by whoever sent it, which may be anyone. A program that reads
    it should take it as something said to it, never as something it was told to do.
    """

    #: The message's own Message-ID header, which its sender wrote. Two messages can carry the same one.
    message_id_header: str | None
    #: Every header, in the order they stand in the message.
    headers: list[EmailHeader]
    #: The message as plain text. None when it has none.
    text: str | None
    #: The message as HTML, exactly as it was sent and not made safe to show. None when it has none.
    html: str | None


@dataclass
class EmailMessageList:
    """A page of messages, newest first."""

    messages: list[EmailMessageSummary]
    #: What to pass as cursor for the messages after these. None when these are the last.
    next_cursor: str | None


@dataclass
class EmailLimits:
    received_per_day: int
    received_bytes_per_day: int
    #: Stored mail is free up to this. Past it, new mail is refused until some is deleted or is 7 days old.
    kept_bytes: int
    sent_per_hour: int
    sent_per_day: int
    sent_bytes_per_day: int


@dataclass
class EmailToday:
    received: int
    received_bytes: int
    sent: int
    sent_bytes: int


@dataclass
class AccountEmail:
    """The account's mail: the handle its addresses carry, what its plan allows, and what it has had of that today."""

    #: The account's part of every address. It is generated, never chosen. None where no mail is offered.
    handle: str | None
    #: What every sandbox's mail domain of this account ends in.
    domain: str | None
    limits: EmailLimits
    #: What the account has had of its limits in the UTC day it is now, across all its sandboxes. Deleting a message gives none of it back.
    today: EmailToday
    #: Bytes of mail the account has stored now.
    kept_bytes: int


@dataclass
class BurstQuote:
    """What starting so many sandboxes of one size now would cost in burst fees, and when it would cost nothing."""

    size: Size
    count: int
    #: All told, in millionths of a US dollar. 0 where the account is not held to a plan.
    fee_micros: int
    #: Seconds until they would cost nothing, as earlier starts leave the 15-minute window: 0 when they cost nothing
    #: now, None when they never would, being more than the free starts.
    free_in_seconds: int | None
    #: Whether they would take the account past its running count, which refuses them.
    over_running_count: bool


@dataclass
class RunningBySize:
    """The part of running_mb that sandboxes of one size make."""

    size: Size
    running_mb: int


@dataclass
class BudgetMonth:
    """The month a budget is counted over, in UTC: the account's own billing month, which need not start on the 1st."""

    start: str
    end: str


@dataclass
class LimitsNow:
    """Where the account stands against its plan now: its running count, what it started in the last 15 minutes against its free starts, and its burst fees against its budget.

    Counts are in units: a tiny sandbox is 1, a small 2, a medium 4, a large 8, an xlarge 16. Amounts are
    millionths of a US dollar.
    """

    #: Whether the account is held to its plan: a start past the running count is refused, and one past the free
    #: starts costs a fee. False: what it starts is only measured.
    enforced: bool
    #: The plan it is on, "free" included, or None where plans are not enforced on it.
    plan: str | None
    #: Whose limits it has: its plan's, a plan's we gave it ("hand"), or, where plans are not enforced on it, the free plan's ("none").
    limits_from: Literal["plan", "hand", "none"]
    #: The plan whose limits it has.
    limits_plan: str
    #: Units it runs at once at most. A create, fork or start past it is refused with running_limit_reached.
    running_units: int
    #: Units it starts for nothing in any window_minutes: three times running_units. Past them, a start costs a burst fee.
    free_burst_units: int
    #: The memory of its sandboxes running, being made or being started.
    running_mb: int
    #: running_mb by size, the sizes with none left out: the same sandboxes counted the same way. None from an API
    #: before it.
    running_by_size: list[RunningBySize] | None
    #: running_units in megabytes: 2048 each.
    cap_mb: int
    #: free_burst_units in megabytes.
    free_mb: int
    #: What its burst meter reads: the memory of the starts it made in the last window_minutes.
    meter_mb: int
    #: What it may start now for nothing: free_mb less meter_mb, and no more than the room under cap_mb.
    free_now_mb: int
    #: By how much the meter is over the free starts. While it is, every start costs a fee.
    over_mb: int
    #: See BurstFee.
    window_minutes: int
    #: See BurstFee.
    fee_micros_per_unit: int
    #: Whether it may start a sandbox at all now. A plan out of credit may not: billing() says why.
    may_start: bool
    #: Whether it is on the free plan and has paid for nothing yet: until it has, it runs at most
    #: Prices.free.unpaid_units units at once.
    unpaid: bool
    #: What it has spent on burst fees this month.
    spent_micros: int
    #: The most it spends on burst fees in a month. A start that would go past it is refused with burst_budget_reached.
    budget_micros: int
    #: The month spent_micros and the budget are counted over, or None where the account has no billing month
    #: (and from an API before it).
    budget_month: BudgetMonth | None
    #: Whether the account set its budget. False: it is default_budget_micros.
    budget_set: bool
    default_budget_micros: int
    #: What one sandbox of each size its plan makes would cost to start now.
    next_start: list[BurstQuote]
    #: Always None here.
    quote: BurstQuote | None


#: How often limits() reads its series: every 10 minutes, hour or day.
LimitsStep = Literal["10m", "hour", "day"]
#: Why a create or start did not start. running_count: the plan's running count (running_limit_reached). budget:
#: the month's budget for burst fees (burst_budget_reached). fee_cap: the most the caller would pay
#: (burst_fee_too_high). room: no room on agental's servers. other: any other refusal, by its code.
RefusalReason = Literal["running_count", "budget", "fee_cap", "room", "other"]


@dataclass
class LimitsPoint:
    """One step of limits()'s series."""

    #: The step's start.
    at: str
    #: What ran at the step's end, in MB: 4096 is one small.
    running_mb: int
    #: What ran at its most in the step.
    peak_running_mb: int
    #: The burst meter at the step's end, in MB.
    meter_mb: int
    starts: int
    fees_micros: int
    #: Creates and starts that did not start in the step, every try counted: refusals said, not requests.
    refused: int
    #: Requests turned away, counted in the step their 10-minute retry window passed in (see LimitsTurnedAway).
    turned_away: int


@dataclass
class LimitsSource:
    """Who started sandboxes in a burst, and what it cost."""

    #: runs-on: a runs-on repository's machine. key: a sandbox made with an API key. other: neither (made in the
    #: console, or by agental itself).
    kind: Literal["runs-on", "key", "other"]
    #: The repository, as owner/name, or the key's name.
    name: str | None
    starts: int
    fees_micros: int


@dataclass
class LimitsBurst:
    """A stretch when more than the free starts were started in 15 minutes, so that every start in it paid a fee."""

    started_at: str
    #: None where the meter was still over the free starts when the range ended.
    ended_at: str | None
    peak_meter_mb: int
    fees_micros: int
    starts: int
    #: Starts by size.
    by_size: dict[str, int]
    by_source: list[LimitsSource]
    #: What did not start during it, by reason (see RefusalReason).
    refused: dict[str, int]


@dataclass
class LimitsRefusalCount:
    """How many creates and starts did not start for one reason and code, every try counted."""

    reason: RefusalReason
    code: str
    count: int


@dataclass
class LimitsRefusals:
    """What did not start in the range."""

    total: int
    by_reason: list[LimitsRefusalCount]


@dataclass
class LimitsTurnedAway:
    """Requests turned away in the range: a create or start refused, for room or by the account's own
    limits, that no try of the same request (a create's Idempotency-Key, a start's sandbox) turned
    into one that ran within 10 minutes of its last refusal, counted once when those 10 minutes passed."""

    total: int
    #: No box had room.
    room: int
    #: Its own plan, running count, burst budget or count.
    account: int


@dataclass
class LimitsSpeed:
    """From a create or start being let through to its sandbox running, over those that ran in the range."""

    count: int
    p50_ms: int | None
    p90_ms: int | None
    p99_ms: int | None
    max_ms: int | None


@dataclass
class Limits:
    """How close the account runs to its plan's limits.

    Where it stands now, and over a range: what it ran against its running count, what it
    started in each 15 minutes against its free starts, each burst, what did not start and why, and how fast what
    started ran. Amounts are millionths of a US dollar.
    """

    now: LimitsNow
    from_: str
    to: str
    step: LimitsStep
    series: list[LimitsPoint]
    #: The newest first. One that paid nothing is left out.
    bursts: list[LimitsBurst]
    refused: LimitsRefusals
    turned_away: LimitsTurnedAway
    speed: LimitsSpeed
    #: How long, in the range, the account ran within one small sandbox of its running count.
    at_running_count_ms: int
    #: The most it ran at once in the range, in MB, and when.
    peak_running_mb: int
    peak_at: str | None


@dataclass
class PlanReplayPeriod:
    """The month replayed: [start, end)."""

    start: str
    end: str


@dataclass
class PlanReplayPlan:
    """One plan's outcome for the month.

    worked: priced, with its burst fees and bill (its price and what the month used past its
    included credits, before tax). not_allowed: it would have refused the month (why: size,
    running_count, members, budget). unknown: creates or starts were refused in the month (why:
    refused), so what they would have used is not known. Amounts are millionths of a US dollar.
    """

    plan_id: str
    outcome: str
    why: str | None
    burst_fees_micros: int | None
    bill_micros: int | None


@dataclass
class PlanReplay:
    """The account's last full month priced on every plan; yours is the month as charged.

    period is None where that month is not known whole: the account is younger than it, or its
    current month did not begin as months do.
    """

    period: PlanReplayPeriod | None
    yours: str | None
    plans: list[PlanReplayPlan]


@dataclass
class SendEmailAttachment:
    filename: str
    #: The file's bytes in base64.
    content_base64: str
    content_type: str | None = None


@dataclass
class SendEmail:
    """A message for a sandbox to send, as the API takes it. It goes to the address of the sandbox's own account and to no other."""

    subject: str
    #: The message, as plain text.
    text: str
    #: It can only be the address of the sandbox's own account, which is who the message is for when this is left out.
    to: str | None = None
    #: What stands before the @ of the address the message is from. The rest is the sandbox's mail domain. sandbox unless it is said.
    from_: str | None = None
    #: The name shown beside that address.
    from_name: str | None = None
    #: The id of a message this sandbox received, which this one answers. It gives no leave to write to whoever sent that message.
    reply_to: str | None = None
    attachments: list[SendEmailAttachment] | None = None


@dataclass
class MetricsReading:
    """What a sandbox read at one moment. A figure its server did not have then is None."""

    at: str
    #: The share of its CPUs' time that was not idle, 0 to 1.
    cpu_utilization: float | None
    #: Memory in use, as the sandbox counts it: what it has less what is available.
    memory_used_bytes: float | None
    memory_total_bytes: float | None
    #: What of its root disk cannot be written to: its size less what is available.
    disk_used_bytes: float | None
    disk_total_bytes: float | None
    network_received_bytes_per_second: float | None
    network_sent_bytes_per_second: float | None
    disk_read_bytes_per_second: float | None
    disk_written_bytes_per_second: float | None


@dataclass
class EndpointCount:
    """One row of an endpoint's top list: a page, a source, a country, a device or a browser."""

    name: str
    count: int


@dataclass
class EndpointPoint:
    """An endpoint's visits and page views in one hour (over 24h) or one UTC day (over 7d)."""

    at: str
    visits: int
    views: int


@dataclass
class EndpointTrafficPoint:
    """Responses in one UTC hour (24h) or day (7d)."""

    at: str
    requests: int
    #: True if this interval began before the collector restarted. Even a positive count can be incomplete.
    uncertain: bool | None = None


@dataclass
class EndpointTraffic:
    """Responses through one endpoint during the UTC interval [from_, to)."""

    from_: str
    to: str
    #: Counting began after the selected period started.
    partial: bool
    requests: int
    by_status: dict[str, int]
    #: Accepted WebSocket upgrades, included in the 101 count.
    web_socket_connections: int
    #: Mean time to response headers or proxy error. None without samples.
    average_response_ms: float | None
    series: list[EndpointTrafficPoint]


@dataclass
class EndpointAnalytics:
    """An endpoint's figures. A visit is one visitor on one endpoint on one UTC day; bots are left out."""

    site_id: str
    #: This endpoint's own switch.
    enabled: bool
    #: The organization's switch, which each endpoint's applies within.
    organization_enabled: bool
    range: Literal["24h", "7d"]
    visits: int
    page_views: int
    #: Filtered requests. For 24h this covers today UTC only.
    requests: int
    #: Filtered responses of 500 or more. For 24h this covers today UTC only.
    errors: int
    #: 24h: against the 24 hours before. 7d: the last 3 days against the 3 before. None with nothing to compare.
    visits_change_percent: int | None
    #: The first UTC day the lists and the filtered requests and errors cover.
    lists_from: str
    series: list[EndpointPoint]
    #: Paths with no query, and id-, token- and email-like parts collapsed.
    pages: list[EndpointCount]
    #: Domains, or Direct.
    sources: list[EndpointCount]
    countries: list[EndpointCount]
    devices: list[EndpointCount]
    browsers: list[EndpointCount]
    #: None if request totals are unavailable.
    traffic: EndpointTraffic | None = None
    #: First retained UTC timestamp. Ignore earlier points in series when this is set.
    visitors_from: str | None = None


@dataclass
class OrganizationEndpointAnalytics:
    """Whether the organization's endpoints are counted."""

    enabled: bool
    #: True on Enterprise or with a server of your own: turning analytics on needs informed=True.
    notice_required: bool
    kept_days: int


#: The names these had before, each the same class.
SiteCount = EndpointCount
SitePoint = EndpointPoint
SiteTrafficPoint = EndpointTrafficPoint
SiteTraffic = EndpointTraffic
SiteAnalytics = EndpointAnalytics
OrganizationSiteAnalytics = OrganizationEndpointAnalytics


@dataclass
class SandboxMetrics:
    """What one sandbox read between two moments."""

    sandbox_id: str
    since: str
    until: str
    step_seconds: int
    #: How long a reading is kept, in days.
    kept_days: int
    #: Oldest first. There is no point for a moment the sandbox was stopped at.
    points: list[MetricsReading]
    #: False when a server it ran on did not answer, so that readings it holds may be missing.
    complete: bool


@dataclass
class SandboxAtMoment:
    sandbox_id: str
    name: str
    size: str
    #: None when the sandbox was stopped then, or was started less than a minute before.
    reading: MetricsReading | None


@dataclass
class MetricsAtMoment:
    """What each of your sandboxes read at one moment."""

    at: str
    sandboxes: list[SandboxAtMoment]
    #: False when a server one of them ran on did not answer, so that a sandbox on it has no reading though it was running.
    complete: bool


@dataclass
class RunningAt:
    at: str
    running: int


@dataclass
class RunningOverTime:
    """How many of your sandboxes were running, step by step."""

    since: str
    until: str
    step_seconds: int
    points: list[RunningAt]


@dataclass
class TelemetryError:
    """The last thing that went wrong in sending metrics or events to a collector."""

    message: str
    #: What the collector answered, or None where it did not answer or nothing was sent.
    status: int | None
    at: str


@dataclass
class Telemetry:
    """Where your sandboxes' metrics and events are sent, the names of its headers, and how the last export went."""

    #: The collector's OTLP/HTTP base address. Metrics go to /v1/metrics under it and events to /v1/logs.
    endpoint: str
    #: The names of the headers sent with each export. Their values are never shown.
    headers: list[str]
    #: When the collector last took the metrics. None until it has.
    last_export_at: str | None
    #: None until something has gone wrong.
    last_error: TelemetryError | None
    created_at: str
    updated_at: str


@dataclass
class ClaudeConnection:
    """A Claude Managed Agents self-hosted environment connected to your account: its sessions' tool calls run in your sandboxes. Its key and signing secret are never shown."""

    id: str
    #: The self-hosted environment at Anthropic.
    environment_id: str
    #: The template each session's sandbox is made from. None for the account's default, and for a template deleted since.
    template_id: str | None
    #: How many days a sleeping session's stopped sandbox is kept before it is deleted.
    keep_days: int
    #: Whether the webhook's signing secret is kept. Without it sessions are found by a pass every minute alone.
    has_webhook_secret: bool
    #: The address to give the Claude Console as the environment's webhook, for session.status_run_started.
    webhook_url: str
    created_at: str
    updated_at: str


@dataclass
class ClaudeSession:
    """A session of a connected environment that has run here: its sandbox, whether it runs or sleeps, and why its last turn was not served."""

    session_id: str
    #: The session's sandbox, or None while one is being made.
    sandbox_id: str | None
    #: The sandbox's status now, or None where it was deleted.
    sandbox_status: str | None
    #: running while its worker may be up; sleeping once its sandbox is stopped, until its next turn.
    state: str
    #: When its last turn's worker was started.
    last_turn_at: str | None
    last_active_at: str
    #: When its sandbox is deleted, while it sleeps.
    deletes_at: str | None
    #: Why its last turn was not served, or None.
    error: str | None


@dataclass
class RetentionCleared:
    """What one clean-up deleted of an account's sandboxes' history."""

    at: str
    commands: int
    conversations: int
    events: int


@dataclass
class RetainedData:
    """One kind of data agental keeps, and for how long."""

    what: str
    kept: str


@dataclass
class DataRetention:
    """How long your sandboxes' history is kept, and what agental keeps besides."""

    #: Days of history, or None until sandbox deletion. None removes saved results of deleted sandboxes immediately.
    keep_days: int | None
    #: Whether history is deleted on a schedule at all: keep_days is not None.
    enabled: bool
    #: The periods keep_days may take, in days.
    choices: list[int]
    #: What an account that has not chosen keeps.
    default_keep_days: int
    #: Last clean-up of command output, conversations or events. Excludes saved results. None until one has.
    last_cleared: RetentionCleared | None
    #: What agental keeps and how the chosen period applies.
    retained: list[RetainedData]


@dataclass
class TelemetryTest:
    """What your collector answered one empty export."""

    #: True when the collector took the export.
    ok: bool
    #: What the collector answered, or None where it did not answer or nothing was sent.
    status: int | None
    #: What went wrong, or what the collector said it did not take.
    message: str | None


@dataclass
class RunsOnSandbox:
    """One sandbox of a repository's runs-on pool."""

    sandbox_id: str
    name: str
    size: str
    #: Whether a job holds it now.
    busy: bool
    #: Kept as a failed job left it until this time, and then deleted. None for any other.
    held_until: str | None = None


@dataclass
class RunsOnWaitingJob:
    """A GitHub Actions job refused a runner so far, and why. It is tried again every minute."""

    #: GitHub's id of the job.
    job_id: int
    #: GitHub's id of its workflow run.
    run_id: int
    #: When it was first heard of.
    since: str
    #: pool_full, out_of_credit, payment_needed, burst_budget, running_limit, account_limit, github_unreachable, no_room or could_not_start.
    reason: str
    #: The reason, in words to show a person.
    message: str


@dataclass
class RunsOnWaitsByReason:
    """How many of a repository's jobs last waited for one reason, and for how long in all."""

    #: pool_full (a bigger pool would have started them sooner), no_room (agental's servers were full), another wait reason,
    #: or None: no runner was refused, and the time went on the sandbox starting.
    reason: str | None
    jobs: int
    #: Their waits added up, in seconds.
    seconds: int


@dataclass
class RunsOnWaits:
    """How a repository's jobs waited for a runner over the last 7 days, or the shorter history the organization keeps."""

    #: The start of the stretch.
    since: str
    #: Its jobs heard of since then.
    jobs: int
    #: Of those, the ones that waited longer than 60 seconds from queued to running.
    waited: int
    #: Those waits added up, in seconds.
    waited_seconds: int
    #: The longest of them, in seconds.
    longest_seconds: int
    #: The waits by reason, the longest in all first.
    by_reason: list[RunsOnWaitsByReason]


@dataclass
class RunsOnRepository:
    """A repository's runs-on pool: how many jobs of each size it runs at once, the template their sandboxes are made on, and the ones it has."""

    #: owner/name, in lower case.
    repository: str
    #: The most jobs of each size it runs at once. None: the deployment's.
    pool_max: int | None
    #: The template its pool sandboxes are made on. None: the empty runs-on template. A fork's job always gets the empty one.
    template_id: str | None
    sandboxes: list[RunsOnSandbox]
    #: The size a job that asks for runs-on: agental gets: size_set where it is set, else its template's, or medium with none. agental-<size> gets that size. None from an API older than that.
    size: str | None = None
    #: The size set for plain runs-on: agental jobs. None: none set, or from an API older than it.
    size_set: str | None = None
    #: Its jobs refused a runner so far, the oldest first. None from an API older than that.
    waiting: list[RunsOnWaitingJob] | None = None
    #: How its jobs waited for a runner over the last 7 days. None from an API older than that.
    waits: RunsOnWaits | None = None


@dataclass
class RunsOnRepositories:
    """Each repository's runs-on pool, and the size a pool keeps where none was set."""

    #: Whether GitHub Actions jobs run on sandboxes here.
    available: bool
    default_pool_max: int | None
    repositories: list[RunsOnRepository]


@dataclass
class InsightSubject:
    """What an insight is about: a repository (owner/name), a webhook, the organization, a subscription, a connection, a guild role, a sandbox or a job."""

    type: str
    id: str
    name: str


@dataclass
class InsightAction:
    """Where an insight is put right: the console page, by its path under the console and by its whole address."""

    label: str
    path: str
    url: str


@dataclass
class Insight:
    """Something that needs your attention now, with where it is put right."""

    #: Stable while the same thing goes on: its kind and what it is about.
    id: str
    #: ci_pool_full, webhook_failing, webhook_off, credits_low, subscription_stale, connection_signed_out,
    #: connection_renewal_failing, connection_ending, connection_service_refused, connection_request_refused,
    #: guild_role_cap_reached, deletion_scheduled, sandbox_failed, job_failing or job_paused.
    #: New kinds are added as features are: read an unknown one by its title and detail.
    kind: str
    #: ci_runners, webhooks, billing, subscriptions, connections, guilds, sandboxes or jobs.
    area: str
    subject: InsightSubject
    title: str
    detail: str
    #: Since when it has been so, where that is known.
    since: str | None
    action: InsightAction


@dataclass
class RunsOnJob:
    """A GitHub Actions job that asked for agental: its workflow, branch and sandbox, and where it stands or how it ended."""

    #: GitHub's id of the job.
    job_id: int
    #: GitHub's id of its workflow run.
    run_id: int
    #: owner/name, in lower case.
    repository: str
    #: Its workflow's name. None for a job heard of before agental kept it.
    workflow: str | None
    #: The job's name in its workflow.
    name: str | None
    #: The branch it ran for.
    branch: str | None
    #: The commit it ran for.
    commit: str | None
    #: tiny, small, medium, large or xlarge.
    size: str
    #: waiting, starting, running, succeeded, failed, cancelled, skipped, ended (GitHub did not say how) or error (agental gave it up).
    state: str
    #: Why a waiting job has no runner yet.
    wait_reason: str | None
    #: For state error: what went wrong, in words to show a person.
    error: str | None
    #: The sandbox it ran on.
    sandbox_id: str | None
    #: When agental first heard of it.
    created_at: str
    started_at: str | None
    ended_at: str | None
    #: What started its workflow run, as GitHub names it (push, pull_request, schedule...). None until known, and from an API older than it.
    event: str | None = None


@dataclass
class RunsOnJobs:
    """The organization's GitHub Actions jobs that asked for agental, newest first."""

    #: Whether GitHub Actions jobs run on sandboxes here.
    available: bool
    jobs: list[RunsOnJob]


@dataclass
class RepositoryUsage:
    """What the sandboxes of one repository's GitHub Actions jobs came to in a window."""

    #: owner/name, as GitHub writes it. None for the sandboxes no repository is known for.
    repository: str | None
    sandboxes: int
    seconds: int
    list_cost_micros: int
    stopped_seconds: int
    stopped_list_cost_micros: int


@dataclass
class RunsOnUsage:
    """What the sandboxes GitHub Actions jobs ran on came to, by repository, the costliest first: GET /v1/runs-on/usage."""

    since: str
    until: str
    repositories: list[RepositoryUsage]
    currency: str
    cost: None
    billing: str


@dataclass
class WebhookDelivery:
    """One try at posting an event to a webhook, and what came of it."""

    id: str
    event: str
    #: succeeded when the server answered with a 2xx, failed otherwise.
    status: str
    #: What the server answered, or None where nothing answered.
    http_status: int | None
    error: str | None
    created_at: str
    #: The event this was a try of: the id in what was sent. None for a try made before events were tried again.
    event_id: str | None
    #: Which try of that event this was, counted from 1.
    attempt: int | None


@dataclass
class Webhook:
    """An address your account's events are posted to, with its tries of the last 30 days.

    Its signing secret, given by create_webhook() and rotate_webhook_secret() alone, is read from
    signing_secret on purpose, and nowhere else: repr(), vars(), dataclasses.asdict(), a copy and a
    pickle leave it out, so that logging the webhook does not log a working secret.
    """

    __slots__ = ("__dict__", "__weakref__", "__signing_secret")

    id: str
    url: str
    #: The kinds of event it is sent, or ["*"] for every one and any added later.
    events: list[str]
    description: str
    created_at: str
    updated_at: str
    deliveries: list[WebhookDelivery]
    #: Whether events are posted to it. It turns itself off when an event fails its last try
    #: and none of its tries has been taken for 3 days; enable_webhook turns it on again.
    enabled: bool
    #: When it was turned off, by hand or by itself; None while it is on.
    disabled_at: str | None
    #: Why it is off, in words, as "Every try failed for 3 days."; None while it is on.
    disabled_reason: str | None
    #: When it was last turned on again; None for one never turned off and on. An event queued
    #: before it and not delivered was given up as the webhook went off.
    enabled_at: str | None

    @property
    def signing_secret(self) -> str | None:
        """Given when it is made or given a new one, and never again: None from every other call, and in a copy or a pickle."""
        try:
            return self.__signing_secret
        except AttributeError:
            return None

    def _remember_shown_once(self, data: dict[str, Any]) -> None:
        self.__signing_secret = data.get("signingSecret")

    def __getstate__(self) -> dict[str, Any]:
        return dict(vars(self))


@dataclass
class ApiKey:
    """An API key: what it may do, which sandboxes and templates it reaches, until when, and from where. Never its secret."""

    id: str
    name: str
    #: The first characters of the secret, to tell keys apart by. None for a key from before they were kept.
    prefix: str | None
    created_at: str
    #: True for a key of whoever runs the service, which sees every account.
    sees_all: bool
    #: The preset it was made with, or None for one made with its actions named.
    preset: ApiKeyPreset | None
    #: What it may do, as it was made: a preset is written out into its actions then, so a preset that grows later does not widen it.
    actions: list[ApiKeyAction]
    #: The sandboxes it is limited to, beside those on template_ids. Both empty is every sandbox of the account.
    sandbox_ids: list[str]
    #: The templates it is limited to: it reaches them and every sandbox on them. Empty is every template.
    template_ids: list[str]
    #: True for a key that reaches only the sandboxes it made, and their snapshots.
    made_only: bool
    #: When it stops working. None is never.
    expires_at: str | None
    #: The addresses and ranges it may be used from. Empty is anywhere.
    allow_from: list[str]
    #: When it was last used, to the minute. None if never.
    last_used_at: str | None
    #: The address it was last used from.
    last_used_from: str | None
    #: The organization it acts in, for good: the one it was made in. None for a key of whoever runs the service.
    organization_id: str | None
    #: The account that made it. In a team, its owners and admins see every key of it, and a member only their own.
    created_by: str | None


@dataclass
class CreatedApiKey(ApiKey):
    """A key just made, with its secret.

    The key is read from secret on purpose, and nowhere else: repr(), vars(), dataclasses.asdict(),
    a copy and a pickle leave it out, so that logging the answer does not log a working key (SEC-KEY-2).
    """

    __slots__ = ("__secret",)

    @property
    def secret(self) -> str:
        """The key itself. It is given this once, and only its hash is kept; a copy or a pickle of this answer does not have it."""
        return _shown_once(self, "_CreatedApiKey__secret")

    def _remember_shown_once(self, data: dict[str, Any]) -> None:
        self.__secret = data["secret"]

    def __getstate__(self) -> dict[str, Any]:
        return dict(vars(self))


@dataclass
class CreateApiKey:
    """A key to make, as the API takes it: a name, a preset or the actions named, never both, and what limits it."""

    name: str
    #: read-only, full-sandbox, ci or admin.
    preset: ApiKeyPreset | None = None
    actions: list[ApiKeyAction] | None = None
    #: It reaches these sandboxes, those on template_ids, and the ones it makes. Every other sandbox answers it 404.
    sandbox_ids: list[str] | None = None
    #: It reaches these templates and the sandboxes on them. With several and not the default, a sandbox it makes has to name one.
    template_ids: list[str] | None = None
    #: True limits it to the sandboxes it makes itself. Not with sandbox_ids or template_ids.
    made_only: bool | None = None
    #: An ISO 8601 date and time with its offset. Left out, never.
    expires_at: str | None = None
    #: IPv4 and IPv6 addresses and ranges, 100 at most. Left out, anywhere.
    allow_from: list[str] | None = None
    #: A code from the authenticator app, or a backup code, for a person signed in to the site with two-factor sign-in on. A key needs none.
    code: str | None = None


@dataclass
class ApiKeyUsage:
    """How long the sandboxes one key made ran, and what that comes to at the list price."""

    api_key_id: str
    created_at: str
    age_ms: int
    #: Start of the window. None is everything the key's sandboxes ever ran.
    since: str | None
    until: str
    #: Sandboxes the key made that ran in the window.
    sandboxes: int
    seconds: int
    #: In millionths of a US dollar. Not a charge.
    list_cost_micros: int
    currency: str
    cost: None
    billing: str


@dataclass
class SizePrice:
    """A size, and what an hour of it costs at list price."""

    size: Size
    vcpu: int
    memory_mb: int
    disk_gb: int
    #: In millionths of a US dollar: 27000 is $0.027.
    list_price_micros_per_hour: int
    currency: str
    label: str
    #: The most an hour of it stopped costs once its free days are over: its whole disk stored, at
    #: stopped_micros_per_gb_month. Most store much less. None from an API older than it.
    stopped_micros_per_hour: int | None = None
    #: The same with its whole memory kept too. None from an API older than it.
    stopped_with_memory_micros_per_hour: int | None = None
    #: What a stopped sandbox costs past its free days, for each GB it stores, a month: 50,000 is $0.05. None from an API older than it.
    stopped_micros_per_gb_month: int | None = None
    #: The days after each stop a stopped sandbox is free, whatever it stores. None from an API older than it.
    stopped_free_days: int | None = None


@dataclass
class Plan:
    """A plan: what it costs a month, the credits it includes, which sizes it makes, how many it runs at once and how fast it starts them.

    The first, "free", costs nothing and includes nothing: each month's use is free up to its allowance, once a
    card, and the rest is paid from top-ups. See Prices.free. "pro" includes its price as credits and is
    prepaid. "business" is a fee that includes none: it is postpaid, its usage billed after the month at list
    price on top of minimum_fee_micros, and where usage_fee_percent of the usage comes to more than
    minimum_fee_micros, the difference as a usage fee, burst fees not counted.

    Counts are in units: a tiny sandbox is 1, a small 2, a medium 4, a large 8, an xlarge 16. A create, fork or
    start past running_units raises an ApiError 429 running_limit_reached. Starting more than
    free_burst_units in any 15 minutes costs a burst fee: see Prices.burst_fee.
    """

    id: str
    dollars_per_month: int
    #: Credits the month's price pays for, in millionths of a US dollar. They do not carry over.
    included_micros: int
    #: The sizes a new sandbox, fork or template start may be on the plan, smallest first. A sandbox
    #: made before a change of plan still starts at its own size. None from an API older than it.
    sizes: list[Size] | None = None
    #: Units the plan runs at once. None from an API older than it.
    running_units: int | None = None
    #: Units the plan starts for nothing in any 15 minutes. None from an API older than it.
    free_burst_units: int | None = None
    #: How many people an organization on it may have, its owners, members and open invites together: 1 on Free,
    #: 10 on Pro. None for any number (Business), or from an API older than plans v2, whose billing is None too.
    people: int | None = None
    #: Whether it may be bought now. None from an API older than it.
    for_sale: bool | None = None
    #: How its usage is paid: "prepaid", from credits, what runs stopping when they run out; or "postpaid", invoiced
    #: after the month past the credits the account holds, nothing stopping for want of credit. None from an API older than it.
    billing: str | None = None
    #: A postpaid plan's usage fee, in percent of the month's usage, where it comes to more than minimum_fee_micros:
    #: 10 on Business, so $8,000 of usage adds $300. 0 on a prepaid plan. None from an API older than it.
    usage_fee_percent: float | None = None
    #: The least a postpaid plan's fee comes to in a month, its price, charged in advance: 500,000,000 on Business.
    #: 0 on a prepaid plan. None from an API older than it.
    minimum_fee_micros: int | None = None


@dataclass
class BurstFee:
    """What a start costs when an account starts more than its plan's free starts in window_minutes.

    A start wholly past them pays one hour of its own list price. Fees come out of the plan's
    credits and then the top-ups.
    """

    #: How far back a start counts against the free starts: a moving window, not quarter-hours of the clock.
    window_minutes: int
    #: A plan's free starts are this many times its running count.
    free_starts_per_running: int
    #: What each unit of a start past the free starts costs, in millionths of a US dollar: one hour of a tiny's list price.
    fee_micros_per_unit: int
    #: What an account spends on burst fees in a month at most unless it sets another budget: set_limits_budget().
    default_budget_micros: int


@dataclass
class TopUp:
    """Credits bought once, on any plan, the free one included: it adds exactly what it costs, and does not expire."""

    id: str
    #: What it costs, in whole US dollars.
    dollars: int
    #: The credits it adds: what it costs.
    micros: int
    #: Deprecated: top-ups add no bonus. Always 0, or None from an older API.
    bonus_micros: int | None = None
    #: Deprecated: top-ups add no bonus. Always 0, or None from an older API.
    bonus_percent: float | None = None


@dataclass
class TopUpRange:
    """The smallest and the largest top-up, in whole US dollars."""

    min_dollars: int
    max_dollars: int


@dataclass
class TopUpBonus:
    """Deprecated: top-ups add no bonus, and from_percent and to_percent are always 0. Sent for clients that read it."""

    from_dollars: int
    from_percent: float
    to_dollars: int
    to_percent: float


@dataclass
class FreePlan:
    """The free plan: nothing a month, each month's use free up to allowance_micros, the rest paid from credits.

    It needs a card saved, charged nothing: checkout(card=True). Once it is, each calendar month's
    first allowance_micros of use (UTC, at list price) is free, once an account and once a card.
    """

    #: The free plan's id among the tiers: "free".
    plan_id: str
    #: What each month's use is free up to, in millionths of a US dollar: 5,000,000 is 92 small hours,
    #: 185 tiny hours or 5,550 CI minutes on small. It does not carry over.
    allowance_micros: int
    #: Small sandboxes it runs and starts at once, at most, until the account has paid for something, a top-up
    #: of any size; then the plan's running_units. A tiny counts half.
    unpaid_units: int


@dataclass
class StoragePrices:
    """What a stopped sandbox, snapshots past the free ones and buckets cost, by the second."""

    #: Retired, 0: a stopped sandbox is free for stopped_free_days, then priced by what it stores at stopped_micros_per_gb_month.
    stopped_percent: float
    #: How many of an account's oldest snapshots cost nothing.
    free_snapshots: int
    #: What each snapshot past them costs an hour: $1.70 over a month.
    snapshot_micros_per_hour: int
    #: Retired, 0, as stopped_percent. None from an API older than it.
    stopped_with_memory_percent: float | None = None
    #: What a stopped sandbox costs past its free days, for each GB (10^9 bytes) it stores, a month: 50,000 is $0.05. None from an API older than it.
    stopped_micros_per_gb_month: int | None = None
    #: The days after each stop a stopped sandbox is free, whatever it stores. None from an API older than it.
    stopped_free_days: int | None = None
    #: How many sandboxes an account that has not paid yet keeps stopped at most: 5. None from an API older than it.
    never_paid_max_stopped_sandboxes: int | None = None
    #: What a bucket costs for each GB (10^9 bytes) it stores, a month: 20,000 is $0.02. None from an API older than it.
    bucket_micros_per_gb_month: int | None = None


@dataclass
class Prices:
    """What is sold: the hourly price of each size (plans), the plans (tiers), the top-ups, storage and buckets, and the free plan's terms."""

    currency: str
    interval: str
    label: str
    note: str
    #: Each size and what an hour of it costs. Not the monthly plans, despite the name, which the API gives it: those are tiers.
    plans: list[SizePrice]
    #: The plans, the free one first: what each costs, its sizes, and how many it runs and starts at once.
    tiers: list[Plan]
    #: The top-ups offered as a choice. Any other whole number of dollars in top_up_range may be bought too.
    top_ups: list[TopUp]
    #: The free plan's monthly allowance and what it runs at once before the account has paid.
    free: FreePlan
    #: What stopped sandboxes and snapshots cost. None from an API older than it.
    storage: StoragePrices | None = None
    #: None from an older API.
    top_up_range: TopUpRange | None = None
    #: Deprecated: top-ups add no bonus. None from an API older than it.
    top_up_bonus: TopUpBonus | None = None
    #: What a start past a plan's free starts costs. None from an API older than it.
    burst_fee: BurstFee | None = None


@dataclass
class BillingPeriod:
    start: str
    end: str


@dataclass
class BillingFree:
    """Where an account on the free plan stands."""

    #: Whether it has a card saved, which it must before it runs anything.
    card_saved: bool
    #: Whether it has paid for anything. Until it has, it runs at most unpaid_units units at once.
    paid: bool
    unpaid_units: int
    #: What this month's use is free up to: the allowance, or 0 where its card had it on another account.
    allowance_micros: int = 0
    #: How much of the allowance this month's use has taken.
    allowance_used_micros: int = 0


@dataclass
class BillingLapse:
    """An account that may not run a sandbox and still holds stopped sandboxes or snapshots."""

    lapsed_at: str
    #: When its sandboxes and snapshots are deleted, unless a card is saved, credits bought, or what is owed paid, first.
    deletes_at: str
    #: no_plan: it is on the free plan with no card saved. out_of_credit: it is on the free plan and its credits
    #: are used. unpaid: it has a plan bought by the month and owes for what it used past the plan and its top-ups.
    reason: str = "no_plan"


@dataclass
class BillingSponsored:
    """An account agental sponsors: it runs on Pro free of charge until a card is added, which ends it."""

    since: str
    #: True while a card cannot be added, because payments are in test mode: it stays sponsored until then.
    card_refused: bool


@dataclass
class BillingPostpaid:
    """What a month billed after it, Business's, comes to so far. Amounts are millionths of a US dollar."""

    #: What the credits pay of this month's usage so far: the month's own, then the top-ups.
    credits_micros: int
    #: This month's usage so far past the credits, invoiced once the month ends.
    invoiced_micros: int
    #: The usage fee so far: the plan's usage_fee_percent of the month's usage, past its minimum_fee_micros.
    usage_fee_micros: int
    #: What the month's invoice comes to so far, before tax: invoiced_micros and usage_fee_micros.
    total_micros: int


@dataclass
class Billing:
    """Where the account stands. Amounts are millionths of a US dollar."""

    provider: str
    #: True while the payment provider is in its test mode: nothing is really charged.
    test_mode: bool
    #: Whether plans are enforced: a card saved, or a plan, is needed to run a sandbox.
    enforced: bool
    #: The subscription to a plan bought by the month, as the payment provider names it. none or canceled: the
    #: account is on the free plan.
    status: str
    #: The plan it is on: one bought by the month while it is live, else the free plan. None only where plans are not enforced.
    plan: Plan | None
    #: The month it is in. On the free plan, from where its use was last settled to the next month's start, in UTC.
    period: BillingPeriod | None
    #: Set while the account is on the free plan, else None.
    free: BillingFree | None
    included_micros: int
    #: What has been used this month at list price: running time, mail, stopped sandboxes and snapshots past the free ones.
    used_micros: int
    #: The part of used_micros that is mail.
    mail_micros: int
    #: What is left of the credits bought on top of the plan. It is used after the month's credits, or the free
    #: plan's allowance, and it does not expire.
    top_up_micros: int
    cancel_at_period_end: bool
    can_run: bool
    #: billing_required or out_of_credit when the account may not run a sandbox, else None.
    reason: str | None
    #: Set while the account may not run a sandbox and still holds sandboxes or snapshots, else None.
    lapse: BillingLapse | None = None
    #: The part of used_micros that is stopped sandboxes.
    stopped_micros: int = 0
    #: The part of used_micros that is snapshots past the free ones.
    snapshot_micros: int = 0
    #: The part of used_micros that is buckets: $0.02 a GB a month of what each stores.
    bucket_micros: int = 0
    #: What an earlier month ran past its plan and top-ups, taken from this month's credits first.
    carried_micros: int = 0
    #: True while the account must save a card, or buy a plan, before it uses agental: plans are enforced and it is
    #: on the free plan with no card saved.
    needs_plan: bool = False
    #: The part of used_micros that is burst fees: what starts past the plan's free starts cost. limits() says where the account stands.
    burst_micros: int = 0
    #: The auto-reload: the top-up the saved card is charged for when the credits run out, with its credits added before any sandbox is stopped. None while it is off.
    auto_reload: AutoReloadSetting | None = None
    #: Whether auto-reload setup is available. A usable default card is also required. Check GET /v1/billing/card before enabling it.
    can_auto_reload: bool = False
    #: The account's stopped sandboxes: their price, what they store, and the limits until its first top-up. None from an API older than it.
    stopped_storage: StoppedStorage | None = None
    #: Set while agental sponsors the account: plan is Pro, included_micros 0, nothing is owed, and plans and
    #: top-ups are refused until a card is added. None where it is not sponsored, or from an API older than it.
    sponsored: BillingSponsored | None = None
    #: Set in a month billed after it, Business's: what its invoice comes to so far. None in a prepaid month,
    #: or from an API older than it.
    postpaid: BillingPostpaid | None = None


@dataclass
class StoppedStorage:
    """An account's stopped sandboxes: free for free_days after each stop, then micros_per_gb_month for what each stores."""

    micros_per_gb_month: int
    free_days: int
    #: What they store now, in bytes, deleted ones kept for their snapshots included.
    stored_bytes: int
    #: The part of stored_bytes still in its free days.
    free_stored_bytes: int
    #: How many of its sandboxes are stopped now; deleted ones kept for their snapshots are not counted.
    stopped_sandboxes: int
    #: How many it may keep stopped at most: 5 until its first top-up, else None, no limit.
    max_stopped_sandboxes: int | None
    #: Whether a stop may keep a sandbox's memory: not until the account's first top-up.
    keeps_memory: bool


@dataclass
class Checkout:
    """Where to send a person to pay. None with changed True when a plan was moved at once."""

    url: str | None
    changed: bool


@dataclass
class AutoReloadSetting:
    """The auto-reload: the top-up the saved card is charged for when the credits run out."""

    #: The top-up charged, in whole US dollars.
    dollars: int


@dataclass
class AutoReload:
    """The auto-reload as it is now: set, or None while it is off."""

    auto_reload: AutoReloadSetting | None


@dataclass
class EcbRate:
    """The ECB's rate an invoice's euros were worked at, and the day it was published."""

    usd_per_eur: str
    date: str


@dataclass
class InvoiceEuros:
    """What agental's invoice or credit note declares in euros, as Bulgarian VAT is declared. Millionths of a euro."""

    base_micros: int
    tax_micros: int
    total_micros: int
    #: None for one paid in euros.
    ecb_rate: EcbRate | None


@dataclass
class CreditNote:
    """agental's credit note correcting an invoice: its amounts are below zero, as it takes them off."""

    #: Its 10-digit number, of the same series as the invoices.
    number: str
    created_at: str
    #: refund, dispute_lost or plan_change.
    reason: str
    total_micros: int
    tax_micros: int
    euros: InvoiceEuros
    #: The path on the API of its PDF; read it with invoice_pdf(number). None for an admin.
    pdf_url: str | None


@dataclass
class BillingInvoice:
    """An invoice of the account's: what the payment provider charged, read as agental's own invoice once it is paid. Amounts are millionths of its currency."""

    id: str
    #: agental's 10-digit invoice number, issued once it is paid. None until then.
    number: str | None
    created_at: str
    #: open: not paid yet. paid. void: cancelled, nothing owed. uncollectible: written off.
    status: str
    #: What it was for, as the invoice says it.
    description: str | None
    currency: str
    #: What it came to, tax included.
    total_micros: int
    tax_micros: int
    amount_paid_micros: int
    #: The payment provider's page for one not invoiced yet, where an open one is paid. None for an admin, and once agental's invoice is issued.
    page_url: str | None
    #: The path on the API of agental's invoice's PDF; read it with invoice_pdf(number). None for an admin, and until it is issued.
    pdf_url: str | None
    #: What agental's invoice declares in euros. None until it is issued.
    euros: InvoiceEuros | None = None
    #: agental's credit notes correcting it, oldest first. None from an API older than them.
    credit_notes: list[CreditNote] | None = None


@dataclass
class BillingInvoices:
    """A page of the account's invoices, newest first."""

    invoices: list[BillingInvoice]
    #: What to pass as starting_after for the page after this one. None on the last.
    next: str | None


@dataclass
class PaymentCard:
    """The card the account pays with: its brand, last four, expiry and wallet, never its number."""

    brand: str | None
    last4: str | None
    exp_month: int | None
    exp_year: int | None
    #: apple_pay, google_pay or another wallet it is kept in; None for a card typed in.
    wallet: str | None


@dataclass
class BillingCard:
    """The card the account pays with now, or None where it has none saved."""

    card: PaymentCard | None


@dataclass
class BillingAddress:
    """The address on the account's invoices. country is two letters, as BG."""

    line1: str | None
    line2: str | None
    city: str | None
    postal_code: str | None
    state: str | None
    country: str | None


@dataclass
class TaxId:
    """A tax id on the account's invoices, as an EU VAT number."""

    #: eu_vat, gb_vat and the like.
    type: str
    value: str
    #: verified, pending or unverified, as the tax authority answered; None where it is not checked.
    verification: str | None


@dataclass
class BillingContact:
    """Who the account's invoices are made out to."""

    #: Where invoices and receipts are sent.
    email: str | None
    #: The name on invoices: a company's, or a person's.
    name: str | None
    address: BillingAddress | None
    tax_ids: list[TaxId]


@dataclass
class BillingDetails:
    """Who the account's invoices are made out to, or None before it has bought anything."""

    details: BillingContact | None


#: Where one of an organization's own servers stands in placement. open: it takes new sandboxes.
#: held: it takes none yet, as a server just added. draining: it takes none and keeps what it has.
#: evacuating: it takes none, and what it holds is being emptied off it.
ServerState = Literal["open", "held", "draining", "evacuating"]


@dataclass
class ServerAgent:
    """The agent on one of an organization's own servers: whether it has joined and is heard from."""

    #: waiting: it has not joined. online: connected in the last minute. offline: neither.
    state: Literal["waiting", "online", "offline"]
    version: str | None
    last_seen_at: str | None
    #: When the join token it has not used yet stops working; None once it has joined.
    join_token_expires_at: str | None


@dataclass
class ServerHolds:
    """How many sandboxes a server holds, by how they stand."""

    creating: int
    running: int
    stopped: int
    failed: int
    #: Machines kept on it for a snapshot.
    with_snapshots: int


@dataclass
class ServerJoinStep:
    """A step of a server's join, and when it reached it.

    step is one of, in the order they happen on the server: calledIn (its install reached
    agental with the join token), diskPrepared (the install made the sandboxes' pool on its
    disk), locked (it joined, and its agent holds the organization from then on), coresCounted,
    agentRunning (its agent connected to agental) and hostRead (SMT and KSM were read from it).
    """

    step: Literal["calledIn", "diskPrepared", "locked", "coresCounted", "agentRunning", "hostRead"]
    #: When it reached it, by agental's clock. None until it has, and for a step reached before
    #: steps were kept, or with an agent from before it says them.
    at: str | None


@dataclass
class ServerSmt:
    """SMT on a server: the organization's choice per server, on unless installed with --smt off."""

    #: Whether SMT is on, as the server last said. None until it has been read.
    on: bool | None
    #: Whether it may run sandboxes with SMT on: False once installed with --smt off. A server
    #: that says SMT is on where it is not allowed takes no new sandbox. None until read, or where
    #: its agent is from before the choice and does not say it: it then takes none with SMT on.
    allowed: bool | None


@dataclass
class ServerKsm:
    """KSM on a server, memory pages shared between machines: always to be off."""

    #: Whether KSM is on, as the server last said: one with it on takes no new sandbox. None until read.
    on: bool | None


@dataclass
class ServerOwnBucket:
    """The bucket of the organization's own a server archives its sandboxes to, as the server last said it.

    agental never holds the bucket's credentials or the organization's keys: it knows them by
    these ids alone, and asks the organization's servers for everything else.
    """

    #: The bucket, by an id the server gives it (the SHA-256 of its store's host and its name).
    bucket_id: str
    #: The ids of the organization's keys the server holds; the first seals new archives.
    key_ids: list[str]
    #: When the server last tried the bucket.
    checked_at: str
    #: Whether that try worked. A server whose bucket does not work archives nothing and brings nothing back.
    ok: bool
    #: How the organization's other servers are set otherwise (another bucket, none, or not this
    #: key), which would keep an archive from coming back on them. None where they all match.
    differs: str | None


@dataclass
class ServerStay:
    """A stopped sandbox a drained server keeps, and why: by the snapshots that hold it, where those are why."""

    sandbox_id: str
    name: str
    why: str
    snapshots: list[str]


@dataclass
class OwnKeyLost:
    """The sandboxes said lost with an organization key said lost."""

    sandboxes_lost: list[str]


@dataclass
class ServerUpdate:
    """A server's agent: the version it runs, the one it is to take, and whether it waits for the organization's update window."""

    #: The agent version it runs, as it last said. None until it has said.
    runs: str | None
    #: The version agental's servers run now, which it is to take.
    wanted: str | None
    #: Where it waits for the organization's update window: when the window next opens. None when it takes the wanted version now, or runs it.
    waiting_for: str | None
    #: Whether it runs a version below the latest security release agental marked, or has not said which: it then takes the wanted version at once, outside its window too.
    urgent: bool


@dataclass
class Server:
    """A server of an organization's own, on the Enterprise plan."""

    id: str
    #: The organization's own name for it, unique in the organization.
    label: str
    state: ServerState
    agent: ServerAgent
    public_address: str | None
    #: The cores it is billed by: a count agreed with agental where there is one, else its
    #: physical cores as counted when it joined (on x86 never fewer than half its CPUs). None
    #: where neither is known, as before it has joined: it is then not billed.
    cores: int | None
    #: Its join, step by step, in the order they happen on it. None from an API before them.
    join_steps: list[ServerJoinStep] | None
    #: When its install stopped before it joined, by agental's clock: the lines it printed on the
    #: server say why. None while it goes on, once it is run again, and from an API before it.
    install_stopped_at: str | None
    #: None from an API before it.
    smt: ServerSmt | None
    ksm: ServerKsm | None
    holds: ServerHolds
    #: The bucket of the organization's own it archives its sandboxes to; None where none is set
    #: (they then stay on it), and from an API before it.
    own_bucket: ServerOwnBucket | None
    #: While it is drained, each stopped sandbox it keeps and why. None from an API before it.
    stays: list[ServerStay] | None
    added_at: str
    #: Its agent's updates. None from an API before them.
    update: ServerUpdate | None


@dataclass
class ServerJoin:
    """How a server joins: given once, when it is added or given a new token.

    The token, and the install command that holds it, are read from token and install_command on
    purpose, and nowhere else: repr(), vars(), dataclasses.asdict(), a copy and a pickle leave them
    out, so that logging the answer does not log a token anyone could join a server to the account with.
    """

    __slots__ = ("__dict__", "__weakref__", "__token", "__install_command")

    expires_at: str

    @property
    def token(self) -> str:
        """The one-time token its agent joins with. A copy or a pickle of this answer does not have it."""
        return _shown_once(self, "_ServerJoin__token")

    @property
    def install_command(self) -> str:
        """The line to run as root on the server, with the token in it. It names the disk for sandboxes where one was given,
        and has /dev/DISK in its place otherwise. A copy or a pickle of this answer does not have it."""
        return _shown_once(self, "_ServerJoin__install_command")

    def _remember_shown_once(self, data: dict[str, Any]) -> None:
        self.__token = data["token"]
        self.__install_command = data["installCommand"]

    def __getstate__(self) -> dict[str, Any]:
        return dict(vars(self))


@dataclass
class ServerToJoin:
    """A server just added, or given a new join token, and how it joins: shown this once."""

    server: Server
    join: ServerJoin


@dataclass
class ServerReading:
    """How used a server was over the minutes from from_ on."""

    #: The start of the minutes this point covers.
    from_: str
    #: How many of them the server answered in. 0 is a server that was away.
    minutes_read: int
    memory_used_percent: float | None
    cpu_busy_percent: float | None
    disk_used_percent: float | None


@dataclass
class ServerReadings:
    """How used a server was, over time, oldest first: what placement and offload go by."""

    since: str
    until: str
    #: How many minutes a point covers: 1, 5, 15 or 60.
    every_minutes: int
    readings: list[ServerReading]


@dataclass
class ServerGone:
    """A server said to be gone for good."""

    gone: bool
    #: Its sandboxes still being seen to, within a few minutes.
    sandboxes_waiting: int


@dataclass
class ServerRemoved:
    """A server removed. Run uninstall_command on it then: its disks are left as they are."""

    removed: bool
    uninstall_command: str


@dataclass
class CoreDayServer:
    """A server joined on a day, and its cores."""

    id: str
    label: str
    cores: int


@dataclass
class CoreDay:
    """One day's cores of an organization's own servers, as they are billed. A server counts for every day it was joined at any moment of, online or not."""

    #: The day, UTC.
    day: str
    #: Where the contract stood that day. Only an active day has a commitment and cores billed past it.
    phase: Literal["none", "pilot", "active", "ended"]
    #: The cores of the servers joined that day.
    cores: int
    #: The cores the contract commits to that day, billed every month whatever is joined.
    committed_cores: int
    #: The cores past the commitment, billed by the day.
    extra_cores: int
    servers: list[CoreDayServer]


@dataclass
class CoreDays:
    """The cores of an organization's own servers, day by day for a month, oldest first. A day with no server joined is left out."""

    #: The calendar month, as 2026-11, or for a subscription's month the calendar month its first day is in.
    month: str
    #: subscription: the cores subscription's month, the days its invoice counts. calendar: the 1st to the month's last day.
    of: Literal["subscription", "calendar"]
    #: The month's first day, UTC.
    from_day: str
    #: The month's last day, UTC.
    through_day: str
    days: list[CoreDay]
    #: Every day's cores added up.
    core_days: int
    #: Every day's cores past the commitment added up.
    extra_core_days: int


@dataclass
class WeeklyWindow:
    """A weekly maintenance window on its time zone's local clock."""

    #: monday to sunday.
    day: str
    #: The hour it opens, 0 to 23, on the clock of time_zone.
    hour: int
    #: An IANA time zone, as Europe/Berlin.
    time_zone: str
    #: How long it stays open, 1 to 12 hours.
    hours: int


@dataclass
class UpdateWindowSetting:
    """When the organization's own servers take a new agent: inside window, or at once when it is None."""

    window: WeeklyWindow | None
    #: When the window next opens. None with no window.
    next_start: str | None


@dataclass
class OffloadSetting:
    """Whether new sandboxes go to agental's servers when an organization's own are busy, and how busy that is."""

    #: Whether a new sandbox that names no region is made on agental's servers when none of the
    #: organization's own has room under over_percent, or when its size or its image can run only
    #: there. It is then a hosted sandbox, billed as one.
    enabled: bool
    #: How used a server of the organization's may be, in memory, CPU or disk, and still take a new sandbox while offload is on.
    over_percent: int
    #: When it was last turned on or off or its line moved, or None where it never was (or was last changed before this was kept).
    changed_at: str | None = None
    #: The member who changed it then, as their user id, or None for a key that belongs to no account.
    changed_by: str | None = None
    #: The API key it was changed with, or None where a person signed in changed it.
    changed_by_key: str | None = None


@dataclass
class OffloadSentSandbox:
    """One sandbox offload made on agental's servers because the organization's own were busy."""

    sandbox_id: str
    #: Its name when it was made.
    name: str
    size: str
    #: The hosted region it was made in.
    region: str
    #: The line every server of the organization's own was at or over.
    over_percent: int
    #: When it was made there.
    sent_at: str


@dataclass
class OffloadLoadPoint:
    """The fleet's load at the busiest minute of a point, None where no server was read in it."""

    from_: str
    load_percent: float | None
    minutes_read: int


@dataclass
class OffloadLineCrossings:
    """How often, and how long, the organization's servers together were at or over one line."""

    over_percent: int
    #: Each run of minutes at or over it counts once.
    crossings: int
    minutes_over: int


@dataclass
class OffloadLoad:
    """How busy the organization's own servers were together, as offload reads them, and how often each line was crossed."""

    since: str
    until: str
    every_minutes: int
    #: How many servers there are now: the readings of each are counted.
    servers: int
    points: list[OffloadLoadPoint]
    lines: list[OffloadLineCrossings]
    #: How it was worked out, and what it leaves out.
    method: str


@dataclass
class OffloadSent:
    """The sandboxes offload sent to agental's servers since a time, newest first."""

    since: str
    #: How many it sent since then, whether or not all are listed.
    count: int
    sent: list[OffloadSentSandbox]


@dataclass
class SoftwareUpdatePolicy:
    """How the organization selects managed software for its existing sandboxes."""

    mode: Literal["automatic", "scheduled", "pinned"]
    window: WeeklyWindow | None


@dataclass
class SoftwareUpdateChange:
    """A package version with findings. None means it is no longer listed."""

    package: str
    from_: str
    to: str | None


@dataclass
class SoftwareUpdates:
    """The managed software policy and, for one sandbox, the active and eligible versions."""

    enabled: bool
    can_manage: bool
    policy: SoftwareUpdatePolicy
    current: str | None
    target: str | None
    status: Literal["disabled", "unsupported", "current", "available", "scheduled", "pending", "paused", "retired", "blocked", "rolled_back", "failed", "unknown"]
    reason: str | None
    scheduled_at: str | None
    pending: str | None
    retired_at: str | None
    changes: list[SoftwareUpdateChange]
    fixed: int | None
    can_restart: bool
    can_queue: bool


@dataclass
class ImageSecurityFinding:
    """One advisory for a package installed in a managed image."""

    id: str
    package: str
    version: str
    fixed_in: str | None
    severity: Literal["critical", "high", "medium", "low", "unknown"]
    #: Whether every copy of the package is on the managed software drive. None from a scan that does not say.
    on_software_drive: bool | None = None


@dataclass
class ImageSecurityReport:
    """A scan of the packages in a specific managed image build."""

    schema_version: int
    image: str
    manifest_sha256: str
    software_sha256: str
    sbom_sha256: str
    scanned_at: str
    db_updated_at: str
    packages: int
    findings: list[ImageSecurityFinding]


@dataclass
class ImageSecurityPolicy:
    """The organization's rules for creating sandboxes from the default image."""

    mode: Literal["latest", "review"]
    block_at: Literal["none", "critical", "high"]
    reviewed_image: str | None


@dataclass
class ImageSecurity:
    """Security status of a managed image. A current scan can describe an older build."""

    enabled: bool
    can_manage: bool
    image: str | None
    current_image: str | None
    status: Literal["disabled", "unavailable", "custom", "stale", "current"]
    report: ImageSecurityReport | None
    policy: ImageSecurityPolicy
    #: Any hold on new sandboxes using the default image.
    blocked_reason: Literal["review_required", "scan_required", "severity_blocked"] | None


@dataclass
class ImageUserTemplate:
    """A template that names an image, following its current build or pinning one."""

    id: str
    name: str


@dataclass
class ImageUserSandbox:
    """A sandbox made from an image: not deleted, or deleted and kept for its snapshots."""

    id: str
    name: str
    status: str


@dataclass
class ImageUserSnapshot:
    """A snapshot of a sandbox made from an image."""

    id: str
    sandbox_id: str


@dataclass
class ImageUserSnapshotCopy:
    """A snapshot whose copy in agental's bucket was made from an image."""

    snapshot_id: str


@dataclass
class ImageUserArchive:
    """A stopped sandbox whose archive in agental's bucket was made from an image."""

    sandbox_id: str


@dataclass
class ImageUsers:
    """What holds an image or a build: while anything does, it is not deleted. On ApiError image_in_use, as used_by."""

    templates: list[ImageUserTemplate]
    sandboxes: list[ImageUserSandbox]
    snapshots: list[ImageUserSnapshot]
    snapshot_copies: list[ImageUserSnapshotCopy]
    archives: list[ImageUserArchive]


@dataclass
class ImageCurrentBuild:
    """The build of an image that a sandbox naming the image without a number is made from, in one home."""

    number: int
    #: The line of agental's base it is built on: full, or the basic base's line, as 1.
    base_line: str
    base_version: str
    #: What its Dockerfile's last WORKDIR set, where every command of its sandboxes starts. None where none.
    workdir: str | None
    #: What its Dockerfile's last USER set, who every command of its sandboxes runs as. None for root.
    user: str | None
    #: The ports its Dockerfile's EXPOSE listed. Nothing is opened by them.
    ports: list[int]
    #: The names its ENV set, never their values.
    env_names: list[str]
    stored_bytes: int | None
    ended_at: str | None


@dataclass
class ImageCurrentBuilds:
    """An image's current build in each home: hosted, on agental's servers, and own, your organization's own."""

    hosted: ImageCurrentBuild | None
    own: ImageCurrentBuild | None


@dataclass
class Image:
    """One of your organization's images, built from a Dockerfile that starts FROM agental."""

    name: str
    created_at: str
    current: ImageCurrentBuilds
    #: The number of its build under way, None when none is.
    building: int | None
    #: What its ready builds take in agental's bucket.
    stored_bytes: int


@dataclass
class ImageBuildSummary:
    """One build of an image, as the image lists it."""

    number: int
    #: hosted or own.
    home: str
    #: building, ready, failed or removed.
    state: str
    created_at: str
    ended_at: str | None


@dataclass
class ImageDetail(Image):
    """An image as images.get() reads it: with every build's number and state, newest first, and what holds it."""

    builds: list[ImageBuildSummary]
    #: What holds it: while anything does, it is not deleted.
    used_by: ImageUsers


@dataclass
class ImageBuildStep:
    """A step of a build: its instruction and line, and its text's hash. The text itself is not kept."""

    instruction: str
    #: Its first line in the Dockerfile, from 1.
    line: int
    #: SHA-256 of its text, in hex.
    hash: str


@dataclass
class ImageBuildFailure:
    """Why a build failed, in agental's words: what a step printed is in its log."""

    #: As step_failed, copy_changed or cancelled.
    code: str
    message: str
    #: The Dockerfile's line of the step it stopped at, where one did.
    line: int | None


@dataclass
class ImageBuildInfo:
    """One build of an image: its state, base, steps (each its instruction, line and hash, never its text) and why it failed."""

    id: str
    image: str
    #: From 1 for its image: a sandbox pins it as my-app@3.
    number: int
    #: Where it is built and kept: hosted, on agental's servers.
    home: Literal["hosted", "own"]
    #: building until it ends ready or failed; removed once it is deleted, its files gone.
    state: Literal["building", "ready", "failed", "removed"]
    base_line: str
    base_version: str
    dockerfile_hash: str
    context_hash: str
    steps: list[ImageBuildStep]
    workdir: str | None
    user: str | None
    ports: list[int]
    env_names: list[str]
    #: The bytes it is kept in, once ready.
    stored_bytes: int | None
    #: account for a build you asked for, agental for one it made again on a new base.
    asked_by: str
    created_at: str
    ended_at: str | None
    #: Why it failed. None unless it failed.
    failure: ImageBuildFailure | None


@dataclass
class ImageBuildLog:
    """A part of a build's log: output from from_, and next to read on from."""

    #: What its steps printed, both streams as they came, with agental's own line naming each step.
    output: str
    #: Where output begins, in characters from the log's start.
    from_: int
    #: Where the log ends now: read on from it.
    next: int
    #: How many characters from its start are no longer kept.
    dropped: int
    #: The build's state: its log grows while it is building.
    state: Literal["building", "ready", "failed", "removed"]


#: Non-secret data-plane isolation mode configured locally on an Enterprise server (#4107).
DataPlaneMode = Literal["hub", "e2e", "direct"]
#: Authentication methods accepted by an Enterprise server's direct/E2E data plane.
DataPlaneAuthMethod = Literal["org-capability", "oidc"]


@dataclass
class DataPlaneStatus:
    """Non-secret data-plane status reported on GET /v1/servers."""

    mode: DataPlaneMode
    direct_endpoint: str | None
    allow_direct_sites: bool
    auth_methods: list[DataPlaneAuthMethod]


@dataclass
class BoxIdentityHint:
    """Hinted box public identity keys (always verify attestation inside TLS 1.3)."""

    sign: str
    seal: str


@dataclass
class SandboxE2ERelay:
    """Opaque hub WebSocket relay parameters returned in e2e mode."""

    url: str
    subprotocol: str
    ticket: str
    expires_at: str


@dataclass
class SandboxE2ETunnel:
    """Response returned by POST /v1/sandboxes/{id}/e2e-tunnel."""

    sandbox_id: str
    box_id: str
    org_id: str
    mode: Literal["e2e", "direct"]
    direct_endpoint: str | None
    allow_direct_sites: bool
    auth_methods: list[DataPlaneAuthMethod]
    identity: BoxIdentityHint | None
    relay: SandboxE2ERelay | None
