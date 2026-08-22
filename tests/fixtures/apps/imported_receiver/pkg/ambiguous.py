"""A name assigned two DIFFERENT constructor classes — must stay unresolved.

The import-following fallback types a receiver only when the defining module's
value flow shows one unambiguous constructor class for the name (FLAW-411
guardrail: never fabricate).
"""

from flask import Blueprint


class NotABlueprint:
    pass


amb = Blueprint("amb", __name__)
amb = NotABlueprint()
