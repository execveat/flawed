"""Module-level receiver definitions imported by sibling modules (FLAW-411)."""

from flask import Blueprint
from flask_wtf import FlaskForm
from wtforms import StringField

bp = Blueprint("imported", __name__)


class LoginForm(FlaskForm):
    username = StringField("username")


class SearchForm(FlaskForm):
    q = StringField("q")


form = LoginForm()
