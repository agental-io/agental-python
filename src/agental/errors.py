"""Every error this SDK raises is an AgentalError."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .models import ImageUsers


class AgentalError(Exception):
    """Every error this SDK raises is one of these."""


class GuildFileTransferError(AgentalError):
    """A private Guild file request failed at the gateway."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class GuildDeliveryError(AgentalError):
    """Delivery failed after a transfer attempt started."""

    def __init__(self, uploaded_paths: tuple[str, ...], cause: AgentalError) -> None:
        super().__init__(f"Guild delivery did not finish. Confirmed uploads: {len(uploaded_paths)}. {cause}")
        self.uploaded_paths = uploaded_paths


class ApiError(AgentalError):
    """The API refused the request and said why.

    Decide what to do from ``code``, such as ``sandbox_not_running`` or ``name_taken``.
    ``message`` says why in words.
    """

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        regions_with_room: list[str] | None = None,
        *,
        fee_micros: int | None = None,
        retry_after_seconds: int | None = None,
        refused_last_hour: int | None = None,
        limits_url: str | None = None,
        offset: int | None = None,
        line: int | None = None,
        instruction: str | None = None,
        used_by: ImageUsers | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        #: On a create refused with capacity_exceeded: the other regions that have room for its size now, to send it
        #: again to with a new key. Empty when none has, and None on any other error.
        self.regions_with_room = regions_with_room
        #: On a start refused with 429 or 409 for its burst (see BURST_REFUSALS): the burst fee it would have cost, in
        #: millionths of a US dollar. None on any other error.
        self.fee_micros = fee_micros
        #: On a start refused with 429 or 409 for its burst: seconds until the same start would cost no burst fee. None
        #: where waiting would not help (running_limit_reached, or a start larger than the plan's whole free
        #: burst). On a large body refused with too_many_uploads or uploads_busy (which the client sends again by
        #: itself, up to max_retries): seconds to wait before sending it again. On a guild's or the mail's limit refused
        #: with 429: seconds until that limit takes another message. None on most other errors.
        self.retry_after_seconds = retry_after_seconds
        #: On a create or start refused with 429 or 409: how many of the account's creates and starts were refused with the
        #: same code in the last hour, this one with them. None on any other error.
        self.refused_last_hour = refused_last_hour
        #: On a create or start refused with 429 or 409: the console's page where the account sees every refusal, as
        #: limits() reads them. None on any other error.
        self.limits_url = limits_url
        #: On a write of a command's stdin refused with stdin_offset: the offset to send from. None on any other error.
        self.offset = offset
        #: On dockerfile_unsupported: the Dockerfile's line refused, from 1. None for the whole file, and on any other error.
        self.line = line
        #: On dockerfile_unsupported: the instruction refused, upper case. None for the whole file, and on any other error.
        self.instruction = instruction
        #: On image_in_use: what holds the image or build, which has to go first. None on any other error.
        self.used_by = used_by


#: The codes a create, fork or start is refused with, with the status 429, for its account's plan.
#: running_limit_reached: the account already runs as many sandboxes as its plan's running_units allows.
#: burst_fee_too_high: the start would cost more in burst fees than max_burst_fee_micros allows.
#: burst_budget_reached: the fee would take this month's burst fees past the account's budget.
BURST_REFUSALS = frozenset({"running_limit_reached", "burst_fee_too_high", "burst_budget_reached"})


class ProxyError(AgentalError):
    """Something in front of the API answered, not the API.

    A 502, a 504, a 52x, or any error with no code in it. The API was not reached or did
    not answer in time, so the request may still be running. Read the sandbox before
    sending anything but a create again.
    """

    def __init__(self, status: int) -> None:
        super().__init__(
            f"HTTP {status} from a proxy in front of the API, not from the API. The request may still be running."
            if status >= 500
            else f"HTTP {status} with no error of the API's in it. Check that base_url is where the API answers."
        )
        self.status = status


class AgentalConnectionError(AgentalError):
    """The API could not be reached at all. Whether the request arrived is not known."""


class AgentSilentError(AgentalConnectionError):
    """The agent in the sandbox that runs its commands is not answering.

    What goes through it (a command's output, here) cannot be read until it does, and the command
    is not ended by this. It was stopped or killed from inside the sandbox, or the machine is hung:
    a restart of the sandbox starts the agent again, and ends what runs in it. An
    AgentalConnectionError, so code that catches those catches this. ``code`` is ``agent_silent``.
    """

    code = "agent_silent"


class AgentalTimeoutError(AgentalError):
    """What was waited for did not happen in the time allowed. It may still happen."""
