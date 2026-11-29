from flask import request


def init_teardown(application):
    @application.teardown_request
    def release_lock(exc):
        request.cookies.get("lock_id")
