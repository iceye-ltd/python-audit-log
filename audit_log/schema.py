from dataclasses import dataclass
from enum import StrEnum

SCHEMA_VERSION = 1


class PrincipalType(StrEnum):
    """Principal types in audit log

    USER: Usually a human user
    SYSTEM: Another system or service
    """

    USER = "USER"
    SYSTEM = "SYSTEM"


class ActionType(StrEnum):
    """Action types in audit log (CREATE, READ, UPDATE, DELETE)"""

    CREATE = "CREATE"
    READ = "READ"
    UPDATE = "UPDATE"
    DELETE = "DELETE"


class OutcomeResult(StrEnum):
    """Outcome results in audit log

    SUCCEEDED: Action was successful
    DENIED: Action was denied (only use if handling an authorization decision)
    """

    SUCCEEDED = "SUCCEEDED"
    DENIED = "DENIED"


@dataclass
class Principal:
    """The user or service that ultimately initiates an action. Principals perform Actions on Resources."""

    type: PrincipalType
    authority: str
    id: str
