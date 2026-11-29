"""A registrar whose app argument cannot be typed: no caller passes it."""

from flask import request


def init_orphan_hooks(target):
    @target.before_request
    def orphan_guard():
        request.headers.get("X-Orphan")
