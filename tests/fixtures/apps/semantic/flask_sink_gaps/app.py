"""Sink reachability that the flow engine can prove or cannot decide.

- ``/preview``: request text reaches ``Markup`` through a lambda returned by a
  renderer factory. The value-flow engine cannot follow the lambda call, so
  the sink's reachability is undecided -- it must surface as a gap, not as
  "no sink".
- ``/direct``: request text reaches ``Markup`` in the handler (proven sink).
"""

from flask import Flask, request
from markupsafe import Markup

app = Flask(__name__)


def make_renderer(prefix):
    return lambda text: Markup(prefix + text)


@app.post("/preview")
def preview():
    text = request.data.decode("utf-8")
    renderer = make_renderer("<p>")
    return renderer(text)


@app.post("/direct")
def direct():
    text = request.form["text"]
    return Markup(text)
