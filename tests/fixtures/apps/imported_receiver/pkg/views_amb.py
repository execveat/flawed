"""Route on an ambiguously-constructed import — conservatively NOT typed."""

from pkg.ambiguous import amb


@amb.route("/ambiguous")
def ambiguous_handler():
    return "x"
