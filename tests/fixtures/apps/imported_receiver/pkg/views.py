"""Receivers that scope-local typing cannot see (FLAW-411).

``bp`` and ``form`` are defined in ``pkg.defs`` and only *imported* here — no
constructor ASSIGN exists in this module's or the handlers' value flow, so
scope-local receiver typing alone cannot type them.  ``search_form`` is
module-level in THIS file but read from *function* scope, which the
function-scoped lookup also cannot see without the module-level fallback.
"""

from pkg.defs import SearchForm, bp, form

search_form = SearchForm()


@bp.route("/imported", methods=["POST"])
def imported_handler():
    return form.username.data


@bp.route("/local-module-form", methods=["POST"])
def local_module_form_handler():
    return search_form.q.data
