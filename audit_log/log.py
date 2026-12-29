import dataclasses
import functools
import json
import uuid
from collections.abc import Callable
from contextvars import ContextVar
from datetime import UTC, datetime
from functools import singledispatch
from typing import Any

from audit_log.exceptions import AuditError, AuditValidationError
from audit_log.schema import (
    SCHEMA_VERSION,
    ActionType,
    OutcomeResult,
    Principal,
)


@singledispatch
def to_serializable(val) -> dict | list | str:
    """Default serialization"""
    return str(val)


@to_serializable.register
def serialize_sets(val: set) -> list:
    """Convert sets to lists for serialization"""
    return list(val)


@to_serializable.register
def serialize_exceptions(val: Exception) -> str:
    """Convert sets to lists for serialization"""
    return repr(val)


json_dumps = functools.partial(json.dumps, default=to_serializable)

# Example use of ContextVar, TBD if this works well
REQ_ID: ContextVar[str | uuid.UUID] = ContextVar("request_id")


def log(
    action_type: ActionType,
    resource_type: str,
    resource_id: Any,
    result: OutcomeResult,
    principal: Principal,
    request_id: str | uuid.UUID | None = None,
    outcome_reason: str | None = None,
    before: Any | None = None,
    after: Any | None = None,
    serializer: Callable[[dict], str | bytes] = json_dumps,
):
    """Emit an audit log entry.

    Expectation is that ActionType.CREATE will have an 'after' value, ActionType.UPDATE will have both 'before' and 'after' values, and ActionType.DELETE will have a 'before' value.


    Args:
        action_type (ActionType): The type of action performed (CREATE, READ, UPDATE, DELETE)
        resource_type (str): The type of resource being acted upon
        resource_id (Any): The ID of the resource being acted upon (required if result is SUCCEEDED)
        result (OutcomeResult): Wether the action was successful or not
        principal (Principal): The identity of the Principal that performs the Action on the Resource
        request_id (str | uuid.UUID | None, optional): The request ID. Useful to identify all access attempted in the same instance. Defaults to using the REQ_ID context variable if None.
        outcome_reason (str | None, optional): Human-friendly message explaining the reasons for the Result, if relevant. Defaults to None.
        before (Any | None, optional): The resource before the changes, if any. Defaults to None. See note above.
        after (Any | None, optional): The resource after the changes, if any. Defaults to None. See note above.
        serializer (Callable[[dict], str  |  bytes], optional): Function handling the serialization, generally you do not need to change this. Defaults to `json_dumps`.

    Raises:
        AuditError: May raise an AuditError implementation if the log is not properly formatted
        AuditValidationError: May raise an AuditValidationError if the inputs are not valid
    """
    now = datetime.now(tz=UTC).isoformat()
    request_id = request_id or REQ_ID.get()
    if result == OutcomeResult.SUCCEEDED:
        if resource_id is None:
            raise AuditValidationError("Missing resource ID")
        if action_type == ActionType.CREATE and after is None:
            raise AuditValidationError("Missing 'after' with CREATE action")
        if action_type == ActionType.UPDATE and (before is None or after is None):
            raise AuditValidationError(
                "Missing 'before' and 'after' with UPDATE action"
            )
        if action_type == ActionType.DELETE and before is None:
            raise AuditValidationError("Missing 'before' with DELETE action")
    try:
        print(
            serializer(
                {
                    "type": "audit-log",
                    "timestamp": now,
                    "level": "INFO",
                    "version": SCHEMA_VERSION,
                    "resource": {"type": resource_type, "id": resource_id},
                    "action": {"type": action_type},
                    "outcome": {
                        "result": result,
                        "reason": outcome_reason,
                        "before": before,
                        "after": after,
                    },
                    "context": {"request": {"id": request_id}},
                    "principal": dataclasses.asdict(principal),
                }
            )
        )
    except Exception as e:
        raise AuditError("Unexpected error emitting audit log") from e
