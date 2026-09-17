from flask import Flask, request
from flask_login import LoginManager, current_user, login_required
from flask_wtf.csrf import CSRFProtect

from models import Note, User, db

app = Flask(__name__)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


@app.post("/account")
@login_required
def account():
    name = request.form.get("name")
    current_user.name = name if name else None
    db.session.commit()
    return "ok"


def save():
    db.session.commit()


@app.post("/account_helper")
@login_required
def account_helper():
    current_user.name = request.form.get("name")
    save()
    return "ok"


@app.post("/note/<int:note_id>")
def edit_note(note_id):
    note = Note.query.get(note_id)
    note.text = request.form["text"]
    db.session.commit()
    return "ok"


@app.post("/unknown")
def unknown():
    thing = make_thing()
    thing.text = request.form["text"]
    db.session.commit()
    return "ok"


def make_thing():
    return object()
