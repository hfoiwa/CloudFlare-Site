from flask import Flask, request, Response, Blueprint, make_response, render_template, url_for, redirect, flash
from workers import wsgi, WorkerEntrypoint
from flask_login import LoginManager, AnonymousUserMixin, login_required, login_user, logout_user, UserMixin
from pyodide import ffi
from pyodide.ffi import to_js
import hashlib
import hmac
import secrets
import random

from enum import Enum


app = Flask(__name__)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "/login"


class GameType(Enum):
    SUDOKU_EASY = 1
    SUDOKU_MEDIUM = 2
    SUDOKU_HARD = 3


game_type_seed_amounts = {GameType.SUDOKU_EASY : 40,
                        GameType.SUDOKU_MEDIUM : 0,
                        GameType.SUDOKU_HARD : 0}


def get_db():
    return request.environ["workers.env"].DB


class Account(UserMixin):
    def __init__(self, account_id, username):
        self.id = str(account_id)
        self.username = username


def js_row_to_dict(row):
    if row is None:
        return None
    if hasattr(row, "to_py"):
        return row.to_py()
    if isinstance(row, dict):
        return row
    try:
        return {
            "id": row.id,
            "username": row.username,
            "password_hash": row.password_hash,
        }
    except AttributeError:
        return None


def d1_first(query, *params):
    statement = get_db().prepare(query)
    if params:
        statement = statement.bind(*params)
    row = ffi.run_sync(statement.first())
    return js_row_to_dict(row)


def d1_run(query, *params):
    statement = get_db().prepare(query)
    if params:
        statement = statement.bind(*params)
    return ffi.run_sync(statement.run())


def pbkdf2_sha256(password, salt, iterations, dklen=32):
    try:
        from js import Object, Uint8Array, crypto  # type: ignore[import-not-found]

        password_bytes = Uint8Array.new(password.encode("utf-8"))
        salt_bytes = Uint8Array.new(salt)
        usages = to_js(["deriveBits"])
        key = ffi.run_sync(
            crypto.subtle.importKey("raw", password_bytes, "PBKDF2", False, usages)
        )
        params = to_js(
            {
                "name": "PBKDF2",
                "salt": salt_bytes,
                "iterations": iterations,
                "hash": "SHA-256",
            },
            dict_converter=Object.fromEntries,
        )
        derived_buffer = ffi.run_sync(
            crypto.subtle.deriveBits(params, key, dklen * 8)
        )
        derived_values = Uint8Array.new(derived_buffer).to_py()
        return bytes(derived_values)
    except Exception:
        password_bytes = password.encode("utf-8")
        block_count = (dklen + 31) // 32
        derived = bytearray()

        for block_index in range(1, block_count + 1):
            u = hmac.new(
                password_bytes,
                salt + block_index.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
            result = bytearray(u)

            fallback_iterations = min(iterations, 10_000)
            for _ in range(1, fallback_iterations):
                u = hmac.new(password_bytes, u, hashlib.sha256).digest()
                for byte_index in range(len(result)):
                    result[byte_index] ^= u[byte_index]

            derived.extend(result)

        return bytes(derived[:dklen])


def hash_password(password):
    salt = secrets.token_bytes(16)
    iterations = 200_000
    digest = pbkdf2_sha256(password, salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password, stored_hash):
    try:
        algorithm, iterations, salt_hex, digest_hex = stored_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        actual = pbkdf2_sha256(password, salt, int(iterations), len(expected))
        return hmac.compare_digest(actual, expected)
    except (AttributeError, TypeError, ValueError):
        return False


@app.get("/")
def index():
    page_data = {
        
    }
    return render_template("index.html", **page_data)

@app.get("/game/sudoku")
def sudoku_menu():
    page_data = {

    }
    return render_template("sudoku_menu.html", **page_data)


@app.get("/game/sudoku/<mode>")
def sudoku_randseed(mode=""):
    seed = -1

    if mode == "easy":
        seed_amount = game_type_seed_amounts[GameType.SUDOKU_EASY]
    elif mode == "medium":
        seed_amount = game_type_seed_amounts[GameType.SUDOKU_MEDIUM]
    elif mode == "hard":
        seed_amount = game_type_seed_amounts[GameType.SUDOKU_HARD]
    else:
        seed_amount = 0

    if seed_amount > 0:
        seed = random.randint(0, seed_amount - 1)

    if seed == -1:
        return redirect("/game/sudoku")

    return redirect(f"/game/sudoku/{mode}/{seed}")

@app.get("/game/sudoku/<mode>/<seed>")
def sudoku_ingame(mode="", seed=""):

    if mode != "easy" and mode != "medium" and mode != "hard":
        return redirect("/game/sudoku")
    if not seed.isdigit():
        return redirect("/game/sudoku")

    intseed = int(seed)
    
    filename = f"SUDOKU_{mode.upper()}.txt"

    assets = request.environ["workers.env"].ASSETS
    asset_response = ffi.run_sync(assets.fetch(f"https://assets.local/{filename}"))
    body = ffi.run_sync(asset_response.bytes()).decode("utf-8")

    lines = body.splitlines()

    if intseed >= len(lines):
        return redirect("/game/sudoku")

    puzzle = lines[intseed].split(" ")[0]
    board = [
        [int(puzzle[row * 9 + col]) for col in range(9)]
        for row in range(9)
    ]

    page_data = {
        "mode" : mode,
        "seed" : seed,
        "label" : mode.capitalize(),
        "board" : board,
        "puzzle_id" : intseed
    }

    return render_template("sudoku_ingame.html", **page_data)

@app.get("/game/sudoku/<mode>/<seed>/hint")
def sudoku_hint(mode="", seed=""):

    if mode != "easy" and mode != "medium" and mode != "hard":
        return {"success" : False}
    if not seed.isdigit():
        return {"success" : False}

    intseed = int(seed)
    
    filename = f"SUDOKU_{mode.upper()}.txt"

    assets = request.environ["workers.env"].ASSETS
    asset_response = ffi.run_sync(assets.fetch(f"https://assets.local/{filename}"))
    body = ffi.run_sync(asset_response.bytes()).decode("utf-8")

    lines = body.splitlines()

    if intseed >= len(lines):
        return {"success" : False}

    line = lines[intseed]
    solution = line.split(" ")[1]
    board = [
            [int(solution[row * 9 + col]) for col in range(9)]
            for row in range(9)
        ]
    steps = line.split(" ")[2:]

    return {"success" : True, "solution" : board, "steps" : steps}

@app.get("/profile")
@login_required
def profile():

    return render_template("profile.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3:
            flash("Username must be at least 3 characters.", "error")
            return render_template("register.html")
        if len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
            return render_template("register.html")

        existing = d1_first(
            "SELECT id FROM accounts WHERE username = ? COLLATE NOCASE",
            username,
        )
        if existing:
            flash("That username is already taken.", "error")
            return render_template("register.html")

        try:
            d1_run(
                "INSERT INTO accounts (username, password_hash) VALUES (?, ?)",
                username,
                hash_password(password),
            )
        except Exception:
            flash("Could not create the account. Please try again.", "error")
            return render_template("register.html")

        account = d1_first(
            "SELECT id, username FROM accounts WHERE username = ? COLLATE NOCASE",
            username,
        )
        login_user(Account(account["id"], account["username"]))
        flash("Account created.", "success")
        return redirect(url_for("index"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        account = d1_first(
            "SELECT id, username, password_hash FROM accounts WHERE username = ? COLLATE NOCASE",
            username,
        )
        if not account or not verify_password(password, account["password_hash"]):
            flash("Invalid username or password.", "error")
            return render_template("login.html")

        login_user(Account(account["id"], account["username"]))
        next_page = request.args.get("next")
        if next_page and next_page.startswith("/"):
            return redirect(next_page)
        return redirect(url_for("index"))

    return render_template("login.html")


@app.get("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


@login_manager.user_loader
def user_loader(userid: str):
    try:
        account = d1_first(
            "SELECT id, username FROM accounts WHERE id = ?",
            int(userid),
        )
    except (TypeError, ValueError):
        return None

    if not account:
        return None
    return Account(account["id"], account["username"])





class Default(WorkerEntrypoint):
	async def fetch(self, request):
		try:
			secret_key = self.env.FLASK_SECRET_KEY
		except AttributeError:
			raise RuntimeError(
				"FLASK_SECRET_KEY is not configured"
			)

		app.config["SECRET_KEY"] = secret_key
		return await wsgi.fetch(app, request, self.env)