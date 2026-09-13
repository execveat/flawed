"""A package-style re-export: binds the same function object, so ``plain`` stays prunable."""

from app import cached, plain

__all__ = ["cached", "plain"]
