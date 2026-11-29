from flask import abort, request, session

from hookapp.teardown import init_teardown


def init_request_processors(app):
    @app.before_request
    def csrf_nonce_check():
        if request.method == "POST":
            if request.form.get("nonce") != session.get("nonce"):
                abort(403)

    def stamp_response(response):
        response.headers["X-Trace"] = request.headers.get("X-Request-Id", "")
        return response

    app.after_request(stamp_response)

    def handle_not_found(error):
        return request.args.get("fallback", "missing"), 404

    app.register_error_handler(404, handle_not_found)

    init_teardown(app)
