from flask import Flask, request
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
db = SQLAlchemy(app)


class Post(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String)
    body = db.Column(db.String)


@app.post("/posts")
def create_post():
    post = Post()
    post.title = request.form["title"]
    post.body = request.form["body"]
    db.session.add(post)
    db.session.commit()
    return "ok"


@app.post("/posts/<int:post_id>")
def edit_post(post_id):
    post = db.get_or_404(Post, post_id)
    post.title = request.form["title"]
    db.session.commit()
    return "ok"


@app.post("/posts/<int:post_id>/deep")
def edit_post_deep(post_id):
    post = db.session.get(Post, post_id)
    post.title = request.form["title"]
    save_level_1()
    return "ok"


@app.post("/posts/<int:post_id>/near")
def edit_post_near(post_id):
    post = db.session.get(Post, post_id)
    post.title = request.form["title"]
    save_level_2()
    return "ok"


@app.post("/drafts")
def create_draft():
    draft = make_draft()
    draft.title = request.form["title"]
    db.session.commit()
    return "ok"


def make_draft():
    return object()


def save_level_1():
    save_level_2()


def save_level_2():
    save_level_3()


def save_level_3():
    save_level_4()


def save_level_4():
    save_level_5()


def save_level_5():
    db.session.commit()
