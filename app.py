from getpass import getpass

from flask.cli import with_appcontext

from solidauth.migrations import upgrade
from soliddemo.cli import cli_bp
from soliddemo.db import User
from soliddemo.extensions import db
from soliddemo.webserver import create_app, webserver_bp

app = create_app()

app.register_blueprint(webserver_bp)
app.register_blueprint(cli_bp)


@app.cli.command("create-db")
def create_database():
    """Create database tables"""
    print("Creating database tables...")
    db.create_all()
    upgrade(db.engine)
    print("Done")


@app.cli.command("solidauth-db-upgrade")
def upgrade_solidauth_database():
    """Upgrade solidauth-owned tables to the latest schema."""
    upgrade(db.engine)
    print("Solidauth database upgraded")


@app.cli.command("create-user")
@with_appcontext
def create_user():
    """Create an admin user account"""
    username = input("Username: ")
    pw = getpass("Password: ")
    pw2 = getpass("Again: ")
    if pw == pw2:
        user = User(username, pw, is_admin=True)
        db.session.add(user)
        db.session.commit()
        print(f"User {username} created")
    else:
        print("Passwords don't match")
