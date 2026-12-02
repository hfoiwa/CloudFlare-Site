from flask import Flask, request, Response, Blueprint, make_response, render_template, url_for, redirect
from workers import wsgi
from flask_login import LoginManager, AnonymousUserMixin, login_required
from pyodide import ffi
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

@app.get("/register")
def register():

    return render_template("register.html")

@app.route("/login", methods=['GET', 'POST'])
def login():

    if request.method == 'POST':

        # Check credentials sent in form data

        return redirect(url_for("index"))

    else:

        return render_template("login.html")

@app.get("/logout")
def logout():

    return redirect(url_for("index"))


@login_manager.user_loader
def user_loader(userid: str):
    return None

Default = wsgi.entrypoint(app)