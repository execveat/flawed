"""Specs: committed attribute writes stay honest at the edges of the model.

- An object the handler adds to the session (``post = Post(); post.title = ...;
  db.session.add(post)``) is tracked: its attribute writes are persistent writes
  that the form input reaches, not "not a session-tracked entity" gaps.
- ``db.get_or_404`` (Flask-SQLAlchemy's extension method, imported through the
  package's public ``SQLAlchemy`` re-export) is an entity-loading ``DB_READ``, so
  a write on its result is a persistent write.
- A commit reached only through a helper chain deeper than the hop bound yields a
  gap naming the bound, never silence; a chain within the bound is still a write.
- An object of unknown origin still yields its gap.

Fixture: tests/fixtures/apps/semantic/flask_entity_write_bounds/.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from flawed.effects import EffectCategory, Mutation
from flawed.inputs import Form
from tests.helpers.artifact_fixtures import load_fixture

if TYPE_CHECKING:
    from flawed.repo import RepoView
    from flawed.route import Route


@pytest.fixture(scope="module")
def repo() -> RepoView:
    return load_fixture("semantic/flask_entity_write_bounds")


def _route(repo: RepoView, endpoint: str) -> Route:
    return repo.routes.where(lambda route: route.endpoint == endpoint).one()


def _entity_gaps(repo: RepoView, function: str) -> list[str]:
    return [
        gap.message
        for gap in repo.gaps
        if gap.origin_phase == "entity_attribute_writes"
        and gap.affected_function == f"app.{function}"
    ]


def _persistent(route: Route) -> set[str]:
    return {e.expression for e in route.full_stack.effects(Mutation.persistent())}


class TestEntityWriteBounds:
    def test_added_object_attribute_writes_are_persistent_writes(self, repo: RepoView) -> None:
        route = _route(repo, "create_post")
        persistent = _persistent(route)
        assert {"db.session.add(post)", "post.title", "post.body"} <= persistent
        assert _entity_gaps(repo, "create_post") == []
        # Nothing real is lost: the form input still reaches the persisted value.
        title = next(
            e
            for e in route.full_stack.effects(Mutation.persistent())
            if e.expression == "post.title"
        )
        assert title.value is not None
        assert any(read.value.flows_to(title.value) for read in route.full_stack.reads(Form()))

    def test_get_or_404_loads_a_tracked_entity(self, repo: RepoView) -> None:
        route = _route(repo, "edit_post")
        reads = route.body.effects().where(lambda e: e.category == EffectCategory.DB_READ)
        assert any(e.expression.startswith("db.get_or_404(") for e in reads)
        assert "post.title" in _persistent(route)
        assert _entity_gaps(repo, "edit_post") == []

    def test_commit_beyond_the_hop_bound_is_a_gap_not_silence(self, repo: RepoView) -> None:
        route = _route(repo, "edit_post_deep")
        assert "post.title" not in _persistent(route)
        gaps = _entity_gaps(repo, "edit_post_deep")
        assert len(gaps) == 1
        assert "post.title" in gaps[0]
        assert "reaches a commit only through more than 4 nested calls" in gaps[0]

    def test_commit_within_the_hop_bound_is_a_write(self, repo: RepoView) -> None:
        route = _route(repo, "edit_post_near")
        assert "post.title" in _persistent(route)
        assert _entity_gaps(repo, "edit_post_near") == []

    def test_unknown_object_still_yields_its_gap(self, repo: RepoView) -> None:
        gaps = _entity_gaps(repo, "create_draft")
        assert any("draft is not known to be a session-tracked entity" in g for g in gaps)
