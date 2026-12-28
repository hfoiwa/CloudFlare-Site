from flask import Flask, request, Response, Blueprint, make_response, render_template, url_for, redirect, flash
from workers import wsgi, WorkerEntrypoint
from flask_login import LoginManager, AnonymousUserMixin, login_required, login_user, logout_user, UserMixin, current_user
from pyodide import ffi
from pyodide.ffi import to_js
import hashlib
import hmac
import secrets
import random
import re
from datetime import datetime, timedelta, timezone
from collections import Counter

from enum import Enum


app = Flask(__name__)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "/login"


class GameType(Enum):
    SUDOKU_EASY = 0
    SUDOKU_MEDIUM = 1
    SUDOKU_HARD = 2
    SUGURU_EASY = 3
    SUGURU_MEDIUM = 4
    SUGURU_HARD = 5
    TENTSANDTREES_EASY = 6
    TENTSANDTREES_MEDIUM = 7
    TENTSANDTREES_HARD = 8
    KDOKU_EASY = 9
    KDOKU_MEDIUM = 10
    KDOKU_HARD = 11
    QUEENS_EASY = 12
    QUEENS_MEDIUM = 13
    QUEENS_HARD = 14
    NONOGRAM_EASY = 15
    NONOGRAM_MEDIUM = 16
    NONOGRAM_HARD = 17
    THERMOMETERS_EASY = 18
    THERMOMETERS_MEDIUM = 19
    THERMOMETERS_HARD = 20



game_type_seed_amounts = {GameType.SUDOKU_EASY : 57,
                        GameType.SUDOKU_MEDIUM : 56,
                        GameType.SUDOKU_HARD : 158,
                        GameType.SUGURU_EASY : 48,
                        GameType.SUGURU_MEDIUM : 34,
                        GameType.SUGURU_HARD : 42,
                        GameType.TENTSANDTREES_EASY : 47,
                        GameType.TENTSANDTREES_MEDIUM : 42,
                        GameType.TENTSANDTREES_HARD : 50,
                        GameType.KDOKU_EASY : 43,
                        GameType.KDOKU_MEDIUM : 57,
                        GameType.KDOKU_HARD : 32,
                        GameType.QUEENS_EASY : 48,
                        GameType.QUEENS_MEDIUM : 48,
                        GameType.QUEENS_HARD : 50,
                        GameType.NONOGRAM_EASY : 90,
                        GameType.NONOGRAM_MEDIUM : 51,
                        GameType.NONOGRAM_HARD : 27,
                        GameType.THERMOMETERS_EASY : 44,
                        GameType.THERMOMETERS_MEDIUM : 45,
                        GameType.THERMOMETERS_HARD : 50}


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
            "email": getattr(row, "email", None),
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


def d1_all(query, *params):
    statement = get_db().prepare(query)
    if params:
        statement = statement.bind(*params)
    result = ffi.run_sync(statement.run())

    if hasattr(result, "results"):
        rows = result.results
    elif isinstance(result, dict):
        rows = result.get("results", [])
    else:
        rows = []

    if hasattr(rows, "to_py"):
        rows = rows.to_py()

    return [js_row_to_dict(row) for row in rows if row is not None]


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
    if mode == "daily":
        daily = choose_daily_puzzle(
            "SUDOKU",
            ("easy", "medium", "hard"),
            lambda line: len(line.split()) >= 2
            and len(line.split()[0]) == 81
            and len(line.split()[1]) == 81,
        )
        if daily is None:
            return redirect("/game/sudoku")
        daily_mode, daily_seed, daily_date = daily
        return redirect(f"/game/sudoku/{daily_mode}/{daily_seed}?daily={daily_date}")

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

@app.route("/game/sudoku/<mode>/<seed>", methods=["GET", "POST"])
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
        if request.method == "POST":
            return {"success": False, "reason": "invalid_seed"}
        return redirect("/game/sudoku")

    if request.method == "POST":
        payload = request.get_json(silent=True)
        submitted_solution = payload.get("solution", None) if payload else None
        completion_time = payload.get("completion_time", None) if payload else None

        if not isinstance(submitted_solution, str) or len(submitted_solution) != 81:
            return {"success": False, "reason": "invalid_solution"}
        if completion_time == None:
            return {"success": False, "reason": "invalid_completion_time"}

        correct_solution = lines[intseed].split(" ")[1]
        if submitted_solution != correct_solution:
            return {"success": False, "reason": "incorrect_solution"}

        try:
            completion_seconds = max(0, int(completion_time))
        except (TypeError, ValueError):
            return {"success": False, "reason": "invalid_completion_time"}

        if current_user.is_authenticated:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, ?, 0)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  completion_time = CASE
                    WHEN completed_puzzles.completion_time < 0 THEN excluded.completion_time
                    WHEN excluded.completion_time < completed_puzzles.completion_time
                      THEN excluded.completion_time
                    ELSE completed_puzzles.completion_time
                  END,
                  completed_at = CASE
                    WHEN completed_puzzles.completion_time < 0 OR excluded.completion_time < completed_puzzles.completion_time
                      THEN CURRENT_TIMESTAMP
                    ELSE completed_puzzles.completed_at
                  END
                """,
                int(current_user.id),
                f"SUDOKU_{mode.upper()}",
                intseed,
                completion_seconds,
            )

        return {"success": True}

    puzzle = lines[intseed].split(" ")[0]
    board = [
        [int(puzzle[row * 9 + col]) for col in range(9)]
        for row in range(9)
    ]

    page_data = {
        "mode" : mode,
        "seed" : seed,
        "daily_date": request.args.get("daily", ""),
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

    gametype = f"SUDOKU_{mode.upper()}"
    filename = f"{gametype}.txt"

    assets = request.environ["workers.env"].ASSETS
    asset_response = ffi.run_sync(assets.fetch(f"https://assets.local/{filename}"))
    body = ffi.run_sync(asset_response.bytes()).decode("utf-8")

    lines = body.splitlines()

    if intseed >= len(lines):
        return {"success" : False}

    if current_user.is_authenticated:
        try:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, -1, 1)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  used_hints = 1
                """,
                int(current_user.id),
                gametype,
                intseed,
            )
        except Exception:
            pass

    line = lines[intseed]
    solution = line.split(" ")[1]
    board = [
            [int(solution[row * 9 + col]) for col in range(9)]
            for row in range(9)
        ]
    steps = line.split(" ")[2:]

    return {"success" : True, "solution" : board, "steps" : steps}

# ---------------------------------------------------------------------------
# Suguru
#
# Puzzle files (assets/SUGURU_<MODE>.txt) hold one puzzle per line, space separated:
#   rows cols <rows*cols start digits> <rows*cols region ids> <rows*cols solution digits> <steps...>
# Cells are stored row by row, region ids start at 1 and 0 means an empty start cell.
# ---------------------------------------------------------------------------

SUGURU_MODES = ("easy", "medium", "hard")


def fetch_asset_lines(filename):
    assets = request.environ["workers.env"].ASSETS
    asset_response = ffi.run_sync(assets.fetch(f"https://assets.local/{filename}"))
    if not getattr(asset_response, "ok", True):
        return []
    body = ffi.run_sync(asset_response.bytes()).decode("utf-8")
    return body.splitlines()


def choose_daily_puzzle(game, modes, is_valid):
    """Choose a stable difficulty and seed for the current UTC date."""
    candidates = {}
    for mode in modes:
        lines = fetch_asset_lines(f"{game}_{mode.upper()}.txt")
        valid_seeds = [index for index, line in enumerate(lines) if is_valid(line)]
        if valid_seeds:
            candidates[mode] = valid_seeds

    if not candidates:
        return None

    daily_date = datetime.now(timezone.utc).date().isoformat()
    available_modes = sorted(candidates)
    mode_key = hashlib.sha256(f"daily:{game}:{daily_date}:difficulty".encode()).digest()
    mode_index = int.from_bytes(mode_key[:8], "big") % len(available_modes)
    mode = available_modes[mode_index]

    seed_key = hashlib.sha256(f"daily:{game}:{daily_date}:seed".encode()).digest()
    seed_index = int.from_bytes(seed_key[:8], "big") % len(candidates[mode])
    return mode, candidates[mode][seed_index], daily_date


def parse_suguru_line(line):
    tokens = line.split()
    if len(tokens) < 2 or not tokens[0].isdigit() or not tokens[1].isdigit():
        return None

    rows = int(tokens[0])
    cols = int(tokens[1])
    total = rows * cols
    if rows <= 0 or cols <= 0 or len(tokens) < 2 + total * 3:
        return None

    start = tokens[2:2 + total]
    regions = tokens[2 + total:2 + total * 2]
    solution = tokens[2 + total * 2:2 + total * 3]
    steps = tokens[2 + total * 3:]

    if not all(t.isdigit() and len(t) == 1 for t in start + solution):
        return None
    if not all(t.isdigit() and int(t) >= 1 for t in regions):
        return None

    return {
        "rows": rows,
        "cols": cols,
        "start": [int(t) for t in start],
        "regions": [int(t) - 1 for t in regions],
        "solution": solution,
        "steps": steps,
    }


def load_suguru_puzzle(mode, seed):
    """Returns (game_type, seed as int, parsed puzzle) or None if the request is invalid."""
    if mode not in SUGURU_MODES or not seed.isdigit():
        return None

    game_type = f"SUGURU_{mode.upper()}"
    lines = fetch_asset_lines(f"{game_type}.txt")
    intseed = int(seed)
    if intseed >= len(lines):
        return None

    puzzle = parse_suguru_line(lines[intseed])
    if puzzle is None:
        return None
    return game_type, intseed, puzzle


@app.get("/game/suguru")
def suguru_menu():
    return render_template("suguru_menu.html", modes=SUGURU_MODES)


@app.get("/game/suguru/<mode>")
def suguru_randseed(mode=""):
    if mode == "daily":
        daily = choose_daily_puzzle(
            "SUGURU", SUGURU_MODES, lambda line: parse_suguru_line(line) is not None
        )
        if daily is None:
            return redirect("/game/suguru")
        daily_mode, daily_seed, daily_date = daily
        return redirect(f"/game/suguru/{daily_mode}/{daily_seed}?daily={daily_date}")

    if mode not in SUGURU_MODES:
        return redirect("/game/suguru")

    lines = fetch_asset_lines(f"SUGURU_{mode.upper()}.txt")
    valid_seeds = [i for i, line in enumerate(lines) if parse_suguru_line(line) is not None]
    if not valid_seeds:
        return redirect("/game/suguru")

    return redirect(f"/game/suguru/{mode}/{random.choice(valid_seeds)}")


@app.route("/game/suguru/<mode>/<seed>", methods=["GET", "POST"])
def suguru_ingame(mode="", seed=""):
    loaded = load_suguru_puzzle(mode, seed)

    if loaded is None:
        if request.method == "POST":
            return {"success": False, "reason": "invalid_seed"}
        return redirect("/game/suguru")

    game_type, intseed, puzzle = loaded
    rows = puzzle["rows"]
    cols = puzzle["cols"]

    if request.method == "POST":
        payload = request.get_json(silent=True)
        submitted_solution = payload.get("solution", None) if payload else None
        completion_time = payload.get("completion_time", None) if payload else None

        if not isinstance(submitted_solution, str) or len(submitted_solution) != rows * cols:
            return {"success": False, "reason": "invalid_solution"}
        if completion_time is None:
            return {"success": False, "reason": "invalid_completion_time"}

        if submitted_solution != "".join(puzzle["solution"]):
            return {"success": False, "reason": "incorrect_solution"}

        try:
            completion_seconds = max(0, int(completion_time))
        except (TypeError, ValueError):
            return {"success": False, "reason": "invalid_completion_time"}

        if current_user.is_authenticated:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, ?, 0)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  completion_time = CASE
                    WHEN completed_puzzles.completion_time < 0 THEN excluded.completion_time
                    WHEN excluded.completion_time < completed_puzzles.completion_time
                      THEN excluded.completion_time
                    ELSE completed_puzzles.completion_time
                  END,
                  completed_at = CASE
                    WHEN completed_puzzles.completion_time < 0 OR excluded.completion_time < completed_puzzles.completion_time
                      THEN CURRENT_TIMESTAMP
                    ELSE completed_puzzles.completed_at
                  END
                """,
                int(current_user.id),
                game_type,
                intseed,
                completion_seconds,
            )

        return {"success": True}

    start = puzzle["start"]
    region_ids = puzzle["regions"]

    page_data = {
        "mode": mode,
        "seed": seed,
        "daily_date": request.args.get("daily", ""),
        "label": mode.capitalize(),
        "rows": rows,
        "cols": cols,
        "board": [start[r * cols:(r + 1) * cols] for r in range(rows)],
        "regions": [region_ids[r * cols:(r + 1) * cols] for r in range(rows)],
        "regions_flat": region_ids,
        "max_digit": max(Counter(region_ids).values()),
        "puzzle_id": intseed,
    }

    return render_template("suguru_ingame.html", **page_data)


@app.get("/game/suguru/<mode>/<seed>/hint")
def suguru_hint(mode="", seed=""):
    loaded = load_suguru_puzzle(mode, seed)
    if loaded is None:
        return {"success": False}

    game_type, intseed, puzzle = loaded
    rows = puzzle["rows"]
    cols = puzzle["cols"]

    if current_user.is_authenticated:
        try:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, -1, 1)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  used_hints = 1
                """,
                int(current_user.id),
                game_type,
                intseed,
            )
        except Exception:
            pass

    solution = puzzle["solution"]
    board = [[int(solution[r * cols + c]) for c in range(cols)] for r in range(rows)]

    return {"success": True, "solution": board, "steps": puzzle["steps"]}


# ---------------------------------------------------------------------------
# Tents & Trees
#
# Puzzle files (assets/TENTSANDTREES_<MODE>.txt) hold one puzzle per line, space separated:
#   rows cols <rows*cols board: 1 = tree, 0 = empty> <tent count of each row> <tent count of each column>
#   <rows*cols solution: 0 = empty, 1 = tree, 2 = tent> <steps...>
# Cells are stored row by row. The board and solution may also be written as longer strings of digits.
# ---------------------------------------------------------------------------

TENTSANDTREES_MODES = ("easy", "medium", "hard")


def parse_tentsandtrees_line(line):
    tokens = line.split()
    if len(tokens) < 2 or not tokens[0].isdigit() or not tokens[1].isdigit():
        return None

    rows = int(tokens[0])
    cols = int(tokens[1])
    total = rows * cols
    if rows <= 0 or cols <= 0:
        return None

    pos = 2

    def take_cells(pos):
        text = ""
        while pos < len(tokens) and len(text) < total:
            text += tokens[pos]
            pos += 1
        return text, pos

    board, pos = take_cells(pos)
    if len(board) != total or any(ch not in "01" for ch in board):
        return None

    counts = tokens[pos:pos + rows + cols]
    pos += rows + cols
    if len(counts) != rows + cols or not all(t.isdigit() for t in counts):
        return None
    counts = [int(t) for t in counts]

    solution, pos = take_cells(pos)
    if len(solution) != total or any(ch not in "012" for ch in solution):
        return None

    return {
        "rows": rows,
        "cols": cols,
        "trees": [int(ch) for ch in board],
        "row_counts": counts[:rows],
        "col_counts": counts[rows:],
        "solution": solution,
        "steps": tokens[pos:],
    }


def verify_tentsandtrees_solution(puzzle, submitted):
    """A submitted board is solved if it has the right tents, whichever way they were found."""
    rows = puzzle["rows"]
    cols = puzzle["cols"]
    trees = puzzle["trees"]

    if submitted == puzzle["solution"]:
        return True
    if len(submitted) != rows * cols:
        return False

    tents = []
    for i, ch in enumerate(submitted):
        if ch not in "012":
            return False
        if (ch == "1") != (trees[i] == 1):
            return False
        if ch == "2":
            tents.append(i)

    if len(tents) != sum(trees):
        return False

    tent_set = set(tents)
    for tent in tents:
        r, c = divmod(tent, cols)
        for rr in range(max(0, r - 1), min(rows, r + 2)):
            for cc in range(max(0, c - 1), min(cols, c + 2)):
                if (rr, cc) != (r, c) and rr * cols + cc in tent_set:
                    return False

    for r in range(rows):
        if sum(1 for c in range(cols) if r * cols + c in tent_set) != puzzle["row_counts"][r]:
            return False
    for c in range(cols):
        if sum(1 for r in range(rows) if r * cols + c in tent_set) != puzzle["col_counts"][c]:
            return False

    # Every tent needs its own tree next to it
    def adjacent_trees(tent):
        r, c = divmod(tent, cols)
        result = []
        for rr, cc in ((r - 1, c), (r + 1, c), (r, c - 1), (r, c + 1)):
            if 0 <= rr < rows and 0 <= cc < cols and trees[rr * cols + cc] == 1:
                result.append(rr * cols + cc)
        return result

    owner = {}

    def assign(tent, seen):
        for tree in adjacent_trees(tent):
            if tree not in seen:
                seen.add(tree)
                if tree not in owner or assign(owner[tree], seen):
                    owner[tree] = tent
                    return True
        return False

    return all(assign(tent, set()) for tent in tents)


def load_tentsandtrees_puzzle(mode, seed):
    """Returns (game_type, seed as int, parsed puzzle) or None if the request is invalid."""
    if mode not in TENTSANDTREES_MODES or not seed.isdigit():
        return None

    game_type = f"TENTSANDTREES_{mode.upper()}"
    lines = fetch_asset_lines(f"{game_type}.txt")
    intseed = int(seed)
    if intseed >= len(lines):
        return None

    puzzle = parse_tentsandtrees_line(lines[intseed])
    if puzzle is None:
        return None
    return game_type, intseed, puzzle


@app.get("/game/tentsandtrees")
def tentsandtrees_menu():
    return render_template("tentsandtrees_menu.html", modes=TENTSANDTREES_MODES)


@app.get("/game/tentsandtrees/<mode>")
def tentsandtrees_randseed(mode=""):
    if mode == "daily":
        daily = choose_daily_puzzle(
            "TENTSANDTREES",
            TENTSANDTREES_MODES,
            lambda line: parse_tentsandtrees_line(line) is not None,
        )
        if daily is None:
            return redirect("/game/tentsandtrees")
        daily_mode, daily_seed, daily_date = daily
        return redirect(f"/game/tentsandtrees/{daily_mode}/{daily_seed}?daily={daily_date}")

    if mode not in TENTSANDTREES_MODES:
        return redirect("/game/tentsandtrees")

    lines = fetch_asset_lines(f"TENTSANDTREES_{mode.upper()}.txt")
    valid_seeds = [i for i, line in enumerate(lines) if parse_tentsandtrees_line(line) is not None]
    if not valid_seeds:
        return redirect("/game/tentsandtrees")

    return redirect(f"/game/tentsandtrees/{mode}/{random.choice(valid_seeds)}")


@app.route("/game/tentsandtrees/<mode>/<seed>", methods=["GET", "POST"])
def tentsandtrees_ingame(mode="", seed=""):
    loaded = load_tentsandtrees_puzzle(mode, seed)

    if loaded is None:
        if request.method == "POST":
            return {"success": False, "reason": "invalid_seed"}
        return redirect("/game/tentsandtrees")

    game_type, intseed, puzzle = loaded
    rows = puzzle["rows"]
    cols = puzzle["cols"]

    if request.method == "POST":
        payload = request.get_json(silent=True)
        submitted_solution = payload.get("solution", None) if payload else None
        completion_time = payload.get("completion_time", None) if payload else None

        if not isinstance(submitted_solution, str) or len(submitted_solution) != rows * cols:
            return {"success": False, "reason": "invalid_solution"}
        if completion_time is None:
            return {"success": False, "reason": "invalid_completion_time"}

        if not verify_tentsandtrees_solution(puzzle, submitted_solution):
            return {"success": False, "reason": "incorrect_solution"}

        try:
            completion_seconds = max(0, int(completion_time))
        except (TypeError, ValueError):
            return {"success": False, "reason": "invalid_completion_time"}

        if current_user.is_authenticated:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, ?, 0)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  completion_time = CASE
                    WHEN completed_puzzles.completion_time < 0 THEN excluded.completion_time
                    WHEN excluded.completion_time < completed_puzzles.completion_time
                      THEN excluded.completion_time
                    ELSE completed_puzzles.completion_time
                  END,
                  completed_at = CASE
                    WHEN completed_puzzles.completion_time < 0 OR excluded.completion_time < completed_puzzles.completion_time
                      THEN CURRENT_TIMESTAMP
                    ELSE completed_puzzles.completed_at
                  END
                """,
                int(current_user.id),
                game_type,
                intseed,
                completion_seconds,
            )

        return {"success": True}

    page_data = {
        "mode": mode,
        "seed": seed,
        "daily_date": request.args.get("daily", ""),
        "label": mode.capitalize(),
        "rows": rows,
        "cols": cols,
        "trees": puzzle["trees"],
        "row_counts": puzzle["row_counts"],
        "col_counts": puzzle["col_counts"],
        "puzzle_id": intseed,
    }

    return render_template("tentsandtrees_ingame.html", **page_data)


@app.get("/game/tentsandtrees/<mode>/<seed>/hint")
def tentsandtrees_hint(mode="", seed=""):
    loaded = load_tentsandtrees_puzzle(mode, seed)
    if loaded is None:
        return {"success": False}

    game_type, intseed, puzzle = loaded
    rows = puzzle["rows"]
    cols = puzzle["cols"]

    if current_user.is_authenticated:
        try:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, -1, 1)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  used_hints = 1
                """,
                int(current_user.id),
                game_type,
                intseed,
            )
        except Exception:
            pass

    solution = puzzle["solution"]
    board = [[int(solution[r * cols + c]) for c in range(cols)] for r in range(rows)]

    return {"success": True, "solution": board, "steps": puzzle["steps"]}


# ---------------------------------------------------------------------------
# K-doku
#
# Puzzle files (assets/KDOKU_<MODE>.txt) hold one puzzle per line, space separated:
#   size <size*size region numbers (1, 2, ...)> <one clue per region> <size*size solution digits> <steps...>
# A clue is a target number followed by + - x / (a region of one cell has no operation: that digit is given).
# Cells are stored row by row. The solution may also be written as one string of digits.
# ---------------------------------------------------------------------------

KDOKU_MODES = ("easy", "medium", "hard")

KDOKU_OP_SYMBOLS = {"+": "+", "-": "\u2212", "x": "\u00d7", "/": "\u00f7"}


def parse_kdoku_clue(token):
    token = token.lower().replace("*", "x")
    op = "="
    if token and token[-1] in "+-x/=":
        op = token[-1]
        token = token[:-1]
    if not token.isdigit():
        return None
    return (op, int(token))


def kdoku_evaluate(op, digits):
    """Applies a cage's operation to its digits, None if it doesn't work for them."""
    if op == "+":
        return sum(digits)
    if op == "=":
        return digits[0] if len(digits) == 1 else None
    if op == "x":
        product = 1
        for digit in digits:
            product *= digit
        return product

    rest = list(digits)
    top = max(rest)
    rest.remove(top)
    if op == "-":
        return top - sum(rest)
    if op == "/":
        product = 1
        for digit in rest:
            product *= digit
        if top % product != 0:
            return None
        return top // product
    return None


def parse_kdoku_line(line):
    tokens = line.split()
    if not tokens or not tokens[0].isdigit():
        return None

    size = int(tokens[0])
    if size < 1 or size > 9:
        return None
    total = size * size
    if len(tokens) < 1 + total:
        return None

    region_tokens = tokens[1:1 + total]
    if not all(t.isdigit() and int(t) >= 1 for t in region_tokens):
        return None
    regions = [int(t) - 1 for t in region_tokens]

    count = max(regions) + 1
    cage_cells = [[] for _ in range(count)]
    for cell, region in enumerate(regions):
        cage_cells[region].append(cell)
    if any(len(cells) == 0 for cells in cage_cells):
        return None

    pos = 1 + total
    clue_tokens = tokens[pos:pos + count]
    pos += count
    if len(clue_tokens) != count:
        return None

    clues = []
    givens = [0] * total
    clue_labels = [""] * total
    for group, token in enumerate(clue_tokens):
        clue = parse_kdoku_clue(token)
        if clue is None:
            return None
        op, target = clue

        cells = cage_cells[group]
        if op == "=" and len(cells) != 1:
            return None

        if len(cells) == 1:
            # A cage of one cell is a given digit
            if not 1 <= target <= size:
                return None
            givens[cells[0]] = target
        else:
            clue_labels[cells[0]] = f"{target}{KDOKU_OP_SYMBOLS[op]}"

        clues.append([op, target])

    solution = ""
    while pos < len(tokens) and len(solution) < total:
        solution += tokens[pos]
        pos += 1
    if len(solution) != total or any(ch not in "123456789"[:size] for ch in solution):
        return None

    return {
        "size": size,
        "regions": regions,
        "cage_cells": cage_cells,
        "clues": clues,
        "givens": givens,
        "clue_labels": clue_labels,
        "solution": solution,
        "steps": tokens[pos:],
    }


def verify_kdoku_solution(puzzle, submitted):
    """A submitted board is solved if every row and column has each digit once and every cage fits its clue."""
    size = puzzle["size"]

    if submitted == puzzle["solution"]:
        return True
    if len(submitted) != size * size or any(ch not in "123456789"[:size] for ch in submitted):
        return False

    digits = [int(ch) for ch in submitted]
    wanted = list(range(1, size + 1))

    for i in range(size):
        if sorted(digits[i * size:(i + 1) * size]) != wanted:
            return False
        if sorted(digits[i::size]) != wanted:
            return False

    for (op, target), cells in zip(puzzle["clues"], puzzle["cage_cells"]):
        if kdoku_evaluate(op, [digits[cell] for cell in cells]) != target:
            return False

    return True


def load_kdoku_puzzle(mode, seed):
    """Returns (game_type, seed as int, parsed puzzle) or None if the request is invalid."""
    if mode not in KDOKU_MODES or not seed.isdigit():
        return None

    game_type = f"KDOKU_{mode.upper()}"
    lines = fetch_asset_lines(f"{game_type}.txt")
    intseed = int(seed)
    if intseed >= len(lines):
        return None

    puzzle = parse_kdoku_line(lines[intseed])
    if puzzle is None:
        return None
    return game_type, intseed, puzzle


@app.get("/game/kdoku")
def kdoku_menu():
    return render_template("kdoku_menu.html", modes=KDOKU_MODES)


@app.get("/game/kdoku/<mode>")
def kdoku_randseed(mode=""):
    if mode == "daily":
        daily = choose_daily_puzzle(
            "KDOKU", KDOKU_MODES, lambda line: parse_kdoku_line(line) is not None
        )
        if daily is None:
            return redirect("/game/kdoku")
        daily_mode, daily_seed, daily_date = daily
        return redirect(f"/game/kdoku/{daily_mode}/{daily_seed}?daily={daily_date}")

    if mode not in KDOKU_MODES:
        return redirect("/game/kdoku")

    lines = fetch_asset_lines(f"KDOKU_{mode.upper()}.txt")
    valid_seeds = [i for i, line in enumerate(lines) if parse_kdoku_line(line) is not None]
    if not valid_seeds:
        return redirect("/game/kdoku")

    return redirect(f"/game/kdoku/{mode}/{random.choice(valid_seeds)}")


@app.route("/game/kdoku/<mode>/<seed>", methods=["GET", "POST"])
def kdoku_ingame(mode="", seed=""):
    loaded = load_kdoku_puzzle(mode, seed)

    if loaded is None:
        if request.method == "POST":
            return {"success": False, "reason": "invalid_seed"}
        return redirect("/game/kdoku")

    game_type, intseed, puzzle = loaded
    size = puzzle["size"]

    if request.method == "POST":
        payload = request.get_json(silent=True)
        submitted_solution = payload.get("solution", None) if payload else None
        completion_time = payload.get("completion_time", None) if payload else None

        if not isinstance(submitted_solution, str) or len(submitted_solution) != size * size:
            return {"success": False, "reason": "invalid_solution"}
        if completion_time is None:
            return {"success": False, "reason": "invalid_completion_time"}

        if not verify_kdoku_solution(puzzle, submitted_solution):
            return {"success": False, "reason": "incorrect_solution"}

        try:
            completion_seconds = max(0, int(completion_time))
        except (TypeError, ValueError):
            return {"success": False, "reason": "invalid_completion_time"}

        if current_user.is_authenticated:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, ?, 0)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  completion_time = CASE
                    WHEN completed_puzzles.completion_time < 0 THEN excluded.completion_time
                    WHEN excluded.completion_time < completed_puzzles.completion_time
                      THEN excluded.completion_time
                    ELSE completed_puzzles.completion_time
                  END,
                  completed_at = CASE
                    WHEN completed_puzzles.completion_time < 0 OR excluded.completion_time < completed_puzzles.completion_time
                      THEN CURRENT_TIMESTAMP
                    ELSE completed_puzzles.completed_at
                  END
                """,
                int(current_user.id),
                game_type,
                intseed,
                completion_seconds,
            )

        return {"success": True}

    givens = puzzle["givens"]

    page_data = {
        "mode": mode,
        "seed": seed,
        "daily_date": request.args.get("daily", ""),
        "label": mode.capitalize(),
        "size": size,
        "board": [givens[r * size:(r + 1) * size] for r in range(size)],
        "regions": [puzzle["regions"][r * size:(r + 1) * size] for r in range(size)],
        "regions_flat": puzzle["regions"],
        "clues": puzzle["clues"],
        "clue_labels": [puzzle["clue_labels"][r * size:(r + 1) * size] for r in range(size)],
        "puzzle_id": intseed,
    }

    return render_template("kdoku_ingame.html", **page_data)


@app.get("/game/kdoku/<mode>/<seed>/hint")
def kdoku_hint(mode="", seed=""):
    loaded = load_kdoku_puzzle(mode, seed)
    if loaded is None:
        return {"success": False}

    game_type, intseed, puzzle = loaded
    size = puzzle["size"]

    if current_user.is_authenticated:
        try:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, -1, 1)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  used_hints = 1
                """,
                int(current_user.id),
                game_type,
                intseed,
            )
        except Exception:
            pass

    solution = puzzle["solution"]
    board = [[int(solution[r * size + c]) for c in range(size)] for r in range(size)]

    return {"success": True, "solution": board, "steps": puzzle["steps"]}


# ---------------------------------------------------------------------------
# Nonogram
#
# Puzzle files (assets/NONOGRAM_<MODE>.txt) hold one puzzle per line, space separated:
#   rows cols <clue of each column, left to right> <clue of each row, top to bottom>
#   <rows*cols solution: 1 = filled, 0 = empty> <steps...>
# A clue is the lengths of the blocks of filled cells in the line, separated by commas (3,1,2),
# or 0 for a line without any. Cells are stored row by row. The solution may also be written
# as one longer string of digits. A line is what the nonogram solver prints with --start --steps.
# ---------------------------------------------------------------------------

NONOGRAM_MODES = ("easy", "medium", "hard")


def parse_nonogram_clue(token):
    parts = token.split(",")
    if not all(part.isdigit() for part in parts):
        return None

    blocks = [int(part) for part in parts]
    if blocks == [0]:
        return []
    if 0 in blocks:
        return None
    return blocks


def nonogram_line_clue(values):
    """The clue of a line of 0s and 1s."""
    blocks = []
    run = 0
    for value in values:
        if value == 1:
            run += 1
        elif run:
            blocks.append(run)
            run = 0
    if run:
        blocks.append(run)
    return blocks


def parse_nonogram_line(line):
    tokens = line.split()
    if len(tokens) < 2 or not tokens[0].isdigit() or not tokens[1].isdigit():
        return None

    rows = int(tokens[0])
    cols = int(tokens[1])
    total = rows * cols
    if rows <= 0 or cols <= 0:
        return None

    pos = 2
    clue_tokens = tokens[pos:pos + cols + rows]
    pos += cols + rows
    if len(clue_tokens) != cols + rows:
        return None

    clues = []
    for token in clue_tokens:
        clue = parse_nonogram_clue(token)
        if clue is None:
            return None
        clues.append(clue)
    col_clues = clues[:cols]
    row_clues = clues[cols:]

    solution = ""
    while pos < len(tokens) and len(solution) < total:
        solution += tokens[pos]
        pos += 1
    if len(solution) != total or any(ch not in "01" for ch in solution):
        return None

    # The solution has to match the clues, or the puzzle would never be solvable
    cells = [int(ch) for ch in solution]
    for r in range(rows):
        if nonogram_line_clue(cells[r * cols:(r + 1) * cols]) != row_clues[r]:
            return None
    for c in range(cols):
        if nonogram_line_clue(cells[c::cols]) != col_clues[c]:
            return None

    return {
        "rows": rows,
        "cols": cols,
        "row_clues": row_clues,
        "col_clues": col_clues,
        "solution": solution,
        "steps": tokens[pos:],
    }


def verify_nonogram_solution(puzzle, submitted):
    """A submitted board is solved if every row and column has the blocks of its clue."""
    rows = puzzle["rows"]
    cols = puzzle["cols"]

    if submitted == puzzle["solution"]:
        return True
    if len(submitted) != rows * cols or any(ch not in "01" for ch in submitted):
        return False

    cells = [int(ch) for ch in submitted]
    for r in range(rows):
        if nonogram_line_clue(cells[r * cols:(r + 1) * cols]) != puzzle["row_clues"][r]:
            return False
    for c in range(cols):
        if nonogram_line_clue(cells[c::cols]) != puzzle["col_clues"][c]:
            return False

    return True


def load_nonogram_puzzle(mode, seed):
    """Returns (game_type, seed as int, parsed puzzle) or None if the request is invalid."""
    if mode not in NONOGRAM_MODES or not seed.isdigit():
        return None

    game_type = f"NONOGRAM_{mode.upper()}"
    lines = fetch_asset_lines(f"{game_type}.txt")
    intseed = int(seed)
    if intseed >= len(lines):
        return None

    puzzle = parse_nonogram_line(lines[intseed])
    if puzzle is None:
        return None
    return game_type, intseed, puzzle


@app.get("/game/nonogram")
def nonogram_menu():
    return render_template("nonogram_menu.html", modes=NONOGRAM_MODES)


@app.get("/game/nonogram/<mode>")
def nonogram_randseed(mode=""):
    if mode == "daily":
        daily = choose_daily_puzzle(
            "NONOGRAM", NONOGRAM_MODES, lambda line: parse_nonogram_line(line) is not None
        )
        if daily is None:
            return redirect("/game/nonogram")
        daily_mode, daily_seed, daily_date = daily
        return redirect(f"/game/nonogram/{daily_mode}/{daily_seed}?daily={daily_date}")

    if mode not in NONOGRAM_MODES:
        return redirect("/game/nonogram")

    lines = fetch_asset_lines(f"NONOGRAM_{mode.upper()}.txt")
    valid_seeds = [i for i, line in enumerate(lines) if parse_nonogram_line(line) is not None]
    if not valid_seeds:
        return redirect("/game/nonogram")

    return redirect(f"/game/nonogram/{mode}/{random.choice(valid_seeds)}")


@app.route("/game/nonogram/<mode>/<seed>", methods=["GET", "POST"])
def nonogram_ingame(mode="", seed=""):
    loaded = load_nonogram_puzzle(mode, seed)

    if loaded is None:
        if request.method == "POST":
            return {"success": False, "reason": "invalid_seed"}
        return redirect("/game/nonogram")

    game_type, intseed, puzzle = loaded
    rows = puzzle["rows"]
    cols = puzzle["cols"]

    if request.method == "POST":
        payload = request.get_json(silent=True)
        submitted_solution = payload.get("solution", None) if payload else None
        completion_time = payload.get("completion_time", None) if payload else None

        if not isinstance(submitted_solution, str) or len(submitted_solution) != rows * cols:
            return {"success": False, "reason": "invalid_solution"}
        if completion_time is None:
            return {"success": False, "reason": "invalid_completion_time"}

        if not verify_nonogram_solution(puzzle, submitted_solution):
            return {"success": False, "reason": "incorrect_solution"}

        try:
            completion_seconds = max(0, int(completion_time))
        except (TypeError, ValueError):
            return {"success": False, "reason": "invalid_completion_time"}

        if current_user.is_authenticated:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, ?, 0)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  completion_time = CASE
                    WHEN completed_puzzles.completion_time < 0 THEN excluded.completion_time
                    WHEN excluded.completion_time < completed_puzzles.completion_time
                      THEN excluded.completion_time
                    ELSE completed_puzzles.completion_time
                  END,
                  completed_at = CASE
                    WHEN completed_puzzles.completion_time < 0 OR excluded.completion_time < completed_puzzles.completion_time
                      THEN CURRENT_TIMESTAMP
                    ELSE completed_puzzles.completed_at
                  END
                """,
                int(current_user.id),
                game_type,
                intseed,
                completion_seconds,
            )

        return {"success": True}

    page_data = {
        "mode": mode,
        "seed": seed,
        "daily_date": request.args.get("daily", ""),
        "label": mode.capitalize(),
        "rows": rows,
        "cols": cols,
        "row_clues": puzzle["row_clues"],
        "col_clues": puzzle["col_clues"],
        "puzzle_id": intseed,
    }

    return render_template("nonogram_ingame.html", **page_data)


@app.get("/game/nonogram/<mode>/<seed>/hint")
def nonogram_hint(mode="", seed=""):
    loaded = load_nonogram_puzzle(mode, seed)
    if loaded is None:
        return {"success": False}

    game_type, intseed, puzzle = loaded
    rows = puzzle["rows"]
    cols = puzzle["cols"]

    if current_user.is_authenticated:
        try:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, -1, 1)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  used_hints = 1
                """,
                int(current_user.id),
                game_type,
                intseed,
            )
        except Exception:
            pass

    solution = puzzle["solution"]
    board = [[int(solution[r * cols + c]) for c in range(cols)] for r in range(rows)]

    return {"success": True, "solution": board, "steps": puzzle["steps"]}


 
# ---------------------------------------------------------------------------
# Queens
#
# Puzzle files (assets/QUEENS_<MODE>.txt) hold one puzzle per line, space separated:
#   size <size*size region numbers (1 to size)> <size*size solution: 1 = queen, 0 = empty> <steps...>
# Cells are stored row by row. The solution may also be written as one string of digits.
# ---------------------------------------------------------------------------
 
QUEENS_MODES = ("easy", "medium", "hard")
 
 
def parse_queens_line(line):
    tokens = line.split()
    if not tokens or not tokens[0].isdigit():
        return None
 
    size = int(tokens[0])
    if size < 1 or size > 20:
        return None
    total = size * size
    if len(tokens) < 1 + total:
        return None
 
    region_tokens = tokens[1:1 + total]
    if not all(t.isdigit() and 1 <= int(t) <= size for t in region_tokens):
        return None
    regions = [int(t) - 1 for t in region_tokens]
    if len(set(regions)) != size:
        return None
 
    pos = 1 + total
    solution = ""
    while pos < len(tokens) and len(solution) < total:
        solution += tokens[pos]
        pos += 1
    if len(solution) != total or any(ch not in "01" for ch in solution):
        return None
 
    return {
        "size": size,
        "regions": regions,
        "solution": solution,
        "steps": tokens[pos:],
    }
 
 
def verify_queens_solution(puzzle, submitted):
    """A board is solved if every row, column and region has one queen and no two queens touch."""
    size = puzzle["size"]
    regions = puzzle["regions"]
 
    if submitted == puzzle["solution"]:
        return True
    if len(submitted) != size * size or any(ch not in "01" for ch in submitted):
        return False
 
    queens = [i for i, ch in enumerate(submitted) if ch == "1"]
    if len(queens) != size:
        return False
 
    if len({q // size for q in queens}) != size:
        return False
    if len({q % size for q in queens}) != size:
        return False
    if len({regions[q] for q in queens}) != size:
        return False
 
    for i, first in enumerate(queens):
        for second in queens[i + 1:]:
            if abs(first // size - second // size) <= 1 and abs(first % size - second % size) <= 1:
                return False
 
    return True
 
 
def load_queens_puzzle(mode, seed):
    """Returns (game_type, seed as int, parsed puzzle) or None if the request is invalid."""
    if mode not in QUEENS_MODES or not seed.isdigit():
        return None
 
    game_type = f"QUEENS_{mode.upper()}"
    lines = fetch_asset_lines(f"{game_type}.txt")
    intseed = int(seed)
    if intseed >= len(lines):
        return None
 
    puzzle = parse_queens_line(lines[intseed])
    if puzzle is None:
        return None
    return game_type, intseed, puzzle
 
 
@app.get("/game/queens")
def queens_menu():
    return render_template("queens_menu.html", modes=QUEENS_MODES)
 
 
@app.get("/game/queens/<mode>")
def queens_randseed(mode=""):
    if mode == "daily":
        daily = choose_daily_puzzle(
            "QUEENS", QUEENS_MODES, lambda line: parse_queens_line(line) is not None
        )
        if daily is None:
            return redirect("/game/queens")
        daily_mode, daily_seed, daily_date = daily
        return redirect(f"/game/queens/{daily_mode}/{daily_seed}?daily={daily_date}")
 
    if mode not in QUEENS_MODES:
        return redirect("/game/queens")
 
    lines = fetch_asset_lines(f"QUEENS_{mode.upper()}.txt")
    valid_seeds = [i for i, line in enumerate(lines) if parse_queens_line(line) is not None]
    if not valid_seeds:
        return redirect("/game/queens")
 
    return redirect(f"/game/queens/{mode}/{random.choice(valid_seeds)}")
 
 
@app.route("/game/queens/<mode>/<seed>", methods=["GET", "POST"])
def queens_ingame(mode="", seed=""):
    loaded = load_queens_puzzle(mode, seed)
 
    if loaded is None:
        if request.method == "POST":
            return {"success": False, "reason": "invalid_seed"}
        return redirect("/game/queens")
 
    game_type, intseed, puzzle = loaded
    size = puzzle["size"]
 
    if request.method == "POST":
        payload = request.get_json(silent=True)
        submitted_solution = payload.get("solution", None) if payload else None
        completion_time = payload.get("completion_time", None) if payload else None
 
        if not isinstance(submitted_solution, str) or len(submitted_solution) != size * size:
            return {"success": False, "reason": "invalid_solution"}
        if completion_time is None:
            return {"success": False, "reason": "invalid_completion_time"}
 
        if not verify_queens_solution(puzzle, submitted_solution):
            return {"success": False, "reason": "incorrect_solution"}
 
        try:
            completion_seconds = max(0, int(completion_time))
        except (TypeError, ValueError):
            return {"success": False, "reason": "invalid_completion_time"}
 
        if current_user.is_authenticated:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, ?, 0)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  completion_time = CASE
                    WHEN completed_puzzles.completion_time < 0 THEN excluded.completion_time
                    WHEN excluded.completion_time < completed_puzzles.completion_time
                      THEN excluded.completion_time
                    ELSE completed_puzzles.completion_time
                  END,
                  completed_at = CASE
                    WHEN completed_puzzles.completion_time < 0 OR excluded.completion_time < completed_puzzles.completion_time
                      THEN CURRENT_TIMESTAMP
                    ELSE completed_puzzles.completed_at
                  END
                """,
                int(current_user.id),
                game_type,
                intseed,
                completion_seconds,
            )
 
        return {"success": True}
 
    page_data = {
        "mode": mode,
        "seed": seed,
        "daily_date": request.args.get("daily", ""),
        "label": mode.capitalize(),
        "size": size,
        "regions_flat": puzzle["regions"],
        "puzzle_id": intseed,
    }
 
    return render_template("queens_ingame.html", **page_data)
 
 
@app.get("/game/queens/<mode>/<seed>/hint")
def queens_hint(mode="", seed=""):
    loaded = load_queens_puzzle(mode, seed)
    if loaded is None:
        return {"success": False}
 
    game_type, intseed, puzzle = loaded
    size = puzzle["size"]
 
    if current_user.is_authenticated:
        try:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, -1, 1)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  used_hints = 1
                """,
                int(current_user.id),
                game_type,
                intseed,
            )
        except Exception:
            pass
 
    solution = puzzle["solution"]
    board = [[int(solution[r * size + c]) for c in range(size)] for r in range(size)]
 
    return {"success": True, "solution": board, "steps": puzzle["steps"]}



# ---------------------------------------------------------------------------
# Thermometers
#
# Puzzle files (assets/THERMOMETERS_<MODE>.txt) hold one puzzle per line, space separated:
#   rows cols <thermometer number (1, 2, ...) of each cell> <position of each cell in its thermometer, 0 = the bulb>
#   <filled squares of each row> <filled squares of each column> <rows*cols solution: 1 = filled, 0 = empty> <steps...>
# Cells are stored row by row. The solution may also be written as one string of digits.
# ---------------------------------------------------------------------------
 
THERMOMETERS_MODES = ("easy", "medium", "hard")
 
 
def parse_thermometers_line(line):
    tokens = line.split()
    if len(tokens) < 2 or not tokens[0].isdigit() or not tokens[1].isdigit():
        return None
 
    rows = int(tokens[0])
    cols = int(tokens[1])
    total = rows * cols
    if rows <= 0 or cols <= 0:
        return None
 
    need = 2 + total * 2 + rows + cols
    if len(tokens) < need:
        return None
 
    ids = tokens[2:2 + total]
    positions = tokens[2 + total:2 + total * 2]
    counts = tokens[2 + total * 2:need]
    if not all(t.isdigit() for t in ids + positions + counts):
        return None
 
    thermometers = [int(t) - 1 for t in ids]
    positions = [int(t) for t in positions]
    counts = [int(t) for t in counts]
    if min(thermometers) < 0:
        return None
 
    # Every thermometer is a path of cells next to each other, numbered from the bulb
    cells_of = [[] for _ in range(max(thermometers) + 1)]
    for cell in sorted(range(total), key=lambda cell: positions[cell]):
        cells_of[thermometers[cell]].append(cell)
    for cells in cells_of:
        if not cells or [positions[cell] for cell in cells] != list(range(len(cells))):
            return None
        for a, b in zip(cells, cells[1:]):
            if abs(a // cols - b // cols) + abs(a % cols - b % cols) != 1:
                return None
 
    row_counts = counts[:rows]
    col_counts = counts[rows:]
    if any(c > cols for c in row_counts) or any(c > rows for c in col_counts):
        return None
 
    pos = need
    solution = ""
    while pos < len(tokens) and len(solution) < total:
        solution += tokens[pos]
        pos += 1
    if len(solution) != total or any(ch not in "01" for ch in solution):
        return None
 
    return {
        "rows": rows,
        "cols": cols,
        "thermometers": thermometers,
        "positions": positions,
        "thermometer_cells": cells_of,
        "row_counts": row_counts,
        "col_counts": col_counts,
        "solution": solution,
        "steps": tokens[pos:],
    }
 
 
def verify_thermometers_solution(puzzle, submitted):
    """A board is solved if every line has its filled squares and every thermometer is filled from its bulb."""
    rows = puzzle["rows"]
    cols = puzzle["cols"]
 
    if submitted == puzzle["solution"]:
        return True
    if len(submitted) != rows * cols or any(ch not in "01" for ch in submitted):
        return False
 
    for r in range(rows):
        if sum(1 for c in range(cols) if submitted[r * cols + c] == "1") != puzzle["row_counts"][r]:
            return False
    for c in range(cols):
        if sum(1 for r in range(rows) if submitted[r * cols + c] == "1") != puzzle["col_counts"][c]:
            return False
 
    for cells in puzzle["thermometer_cells"]:
        for before, after in zip(cells, cells[1:]):
            if submitted[after] == "1" and submitted[before] != "1":
                return False
 
    return True
 
 
def load_thermometers_puzzle(mode, seed):
    """Returns (game_type, seed as int, parsed puzzle) or None if the request is invalid."""
    if mode not in THERMOMETERS_MODES or not seed.isdigit():
        return None
 
    game_type = f"THERMOMETERS_{mode.upper()}"
    lines = fetch_asset_lines(f"{game_type}.txt")
    intseed = int(seed)
    if intseed >= len(lines):
        return None
 
    puzzle = parse_thermometers_line(lines[intseed])
    if puzzle is None:
        return None
    return game_type, intseed, puzzle
 
 
@app.get("/game/thermometers")
def thermometers_menu():
    return render_template("thermometers_menu.html", modes=THERMOMETERS_MODES)
 
 
@app.get("/game/thermometers/<mode>")
def thermometers_randseed(mode=""):
    if mode == "daily":
        daily = choose_daily_puzzle(
            "THERMOMETERS", THERMOMETERS_MODES, lambda line: parse_thermometers_line(line) is not None
        )
        if daily is None:
            return redirect("/game/thermometers")
        daily_mode, daily_seed, daily_date = daily
        return redirect(f"/game/thermometers/{daily_mode}/{daily_seed}?daily={daily_date}")
 
    if mode not in THERMOMETERS_MODES:
        return redirect("/game/thermometers")
 
    lines = fetch_asset_lines(f"THERMOMETERS_{mode.upper()}.txt")
    valid_seeds = [i for i, line in enumerate(lines) if parse_thermometers_line(line) is not None]
    if not valid_seeds:
        return redirect("/game/thermometers")
 
    return redirect(f"/game/thermometers/{mode}/{random.choice(valid_seeds)}")
 
 
@app.route("/game/thermometers/<mode>/<seed>", methods=["GET", "POST"])
def thermometers_ingame(mode="", seed=""):
    loaded = load_thermometers_puzzle(mode, seed)
 
    if loaded is None:
        if request.method == "POST":
            return {"success": False, "reason": "invalid_seed"}
        return redirect("/game/thermometers")
 
    game_type, intseed, puzzle = loaded
    rows = puzzle["rows"]
    cols = puzzle["cols"]
 
    if request.method == "POST":
        payload = request.get_json(silent=True)
        submitted_solution = payload.get("solution", None) if payload else None
        completion_time = payload.get("completion_time", None) if payload else None
 
        if not isinstance(submitted_solution, str) or len(submitted_solution) != rows * cols:
            return {"success": False, "reason": "invalid_solution"}
        if completion_time is None:
            return {"success": False, "reason": "invalid_completion_time"}
 
        if not verify_thermometers_solution(puzzle, submitted_solution):
            return {"success": False, "reason": "incorrect_solution"}
 
        try:
            completion_seconds = max(0, int(completion_time))
        except (TypeError, ValueError):
            return {"success": False, "reason": "invalid_completion_time"}
 
        if current_user.is_authenticated:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, ?, 0)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  completion_time = CASE
                    WHEN completed_puzzles.completion_time < 0 THEN excluded.completion_time
                    WHEN excluded.completion_time < completed_puzzles.completion_time
                      THEN excluded.completion_time
                    ELSE completed_puzzles.completion_time
                  END,
                  completed_at = CASE
                    WHEN completed_puzzles.completion_time < 0 OR excluded.completion_time < completed_puzzles.completion_time
                      THEN CURRENT_TIMESTAMP
                    ELSE completed_puzzles.completed_at
                  END
                """,
                int(current_user.id),
                game_type,
                intseed,
                completion_seconds,
            )
 
        return {"success": True}
 
    page_data = {
        "mode": mode,
        "seed": seed,
        "daily_date": request.args.get("daily", ""),
        "label": mode.capitalize(),
        "rows": rows,
        "cols": cols,
        "thermometers": puzzle["thermometers"],
        "positions": puzzle["positions"],
        "row_counts": puzzle["row_counts"],
        "col_counts": puzzle["col_counts"],
        "puzzle_id": intseed,
    }
 
    return render_template("thermometers_ingame.html", **page_data)
 
 
@app.get("/game/thermometers/<mode>/<seed>/hint")
def thermometers_hint(mode="", seed=""):
    loaded = load_thermometers_puzzle(mode, seed)
    if loaded is None:
        return {"success": False}
 
    game_type, intseed, puzzle = loaded
    rows = puzzle["rows"]
    cols = puzzle["cols"]
 
    if current_user.is_authenticated:
        try:
            d1_run(
                """
                INSERT INTO completed_puzzles
                  (account_id, game_type, seed, completion_time, used_hints)
                VALUES (?, ?, ?, -1, 1)
                ON CONFLICT(account_id, game_type, seed)
                DO UPDATE SET
                  used_hints = 1
                """,
                int(current_user.id),
                game_type,
                intseed,
            )
        except Exception:
            pass
 
    solution = puzzle["solution"]
    board = [[int(solution[r * cols + c]) for c in range(cols)] for r in range(rows)]
 
    return {"success": True, "solution": board, "steps": puzzle["steps"]}


 
def format_completion_time(seconds):
    seconds = max(0, int(seconds))
    minutes, remaining = divmod(seconds, 60)
    return f"{minutes}:{remaining:02d}"
 

@app.get("/profile")
@login_required
def profile():
    account_id = int(current_user.id)

    rows = d1_all(
        """
        SELECT game_type, seed, completion_time, used_hints, completed_at
        FROM completed_puzzles
        WHERE account_id = ? AND completion_time >= 0
        ORDER BY completed_at DESC
        LIMIT 20
        """,
        account_id,
    )

    recent = []
    for row in rows:
        game_type = str(row.get("game_type", "SUDOKU_EASY")).upper()
        if game_type.startswith("SUGURU_"):
            game_name = "Suguru"
            difficulty = game_type.removeprefix("SUGURU_").title()
        elif game_type.startswith("TENTSANDTREES_"):
            game_name = "Tents & Trees"
            difficulty = game_type.removeprefix("TENTSANDTREES_").title()
        elif game_type.startswith("KDOKU_"):
            game_name = "K-doku"
            difficulty = game_type.removeprefix("KDOKU_").title()
        elif game_type.startswith("NONOGRAM_"):
            game_name = "Nonogram"
            difficulty = game_type.removeprefix("NONOGRAM_").title()
        else:
            game_name = "Sudoku"
            difficulty = game_type.removeprefix("SUDOKU_").title()
        completed_at = str(row.get("completed_at", ""))
        recent.append({
            "game": game_name,
            "difficulty": difficulty,
            "time": format_completion_time(row.get("completion_time", 0)),
            "date": completed_at,
            "seed": row.get("seed"),
            "used_hints": bool(row.get("used_hints", 0)),
        })

    solved_count = d1_first(
        "SELECT COUNT(*) AS count FROM completed_puzzles WHERE account_id = ? AND completion_time >= 0",
        account_id,
    )
    best_row = d1_first(
        "SELECT MIN(completion_time) AS best FROM completed_puzzles WHERE account_id = ? AND completion_time >= 0",
        account_id,
    )

    solved = solved_count.get("count", 0) if solved_count else 0
    best = best_row.get("best") if best_row else None

    stats = {
        "solved": solved,
        "streak": 0,
        "best_time": format_completion_time(best) if best is not None else "--:--",
    }

    return render_template("profile.html", stats=stats, recent=recent)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if len(username) < 3:
            flash("Username must be at least 3 characters.", "error")
            return render_template("register.html")
        if len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
            return render_template("register.html")
        if email and not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email):
            flash("Please enter a valid email address.", "error")
            return render_template("register.html")

        existing = d1_first(
            "SELECT id FROM accounts WHERE username = ? COLLATE NOCASE",
            username,
        )
        if existing:
            flash("That username is already taken.", "error")
            return render_template("register.html")

        if email:
            existing_email = d1_first(
                "SELECT id FROM accounts WHERE email = ? COLLATE NOCASE",
                email,
            )
            if existing_email:
                flash("That email is already registered.", "error")
                return render_template("register.html")

        try:
            d1_run(
                "INSERT INTO accounts (username, email, password_hash) VALUES (?, ?, ?)",
                username,
                email or None,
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
        identifier = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")

        account = d1_first(
            "SELECT id, username, password_hash FROM accounts WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE",
            identifier,
            identifier,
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


def send_reset_email(to_email, reset_url):
    try:
        env = request.environ["workers.env"]
        api_key = env.RESEND_API_KEY
        from_email = getattr(env, "EMAIL_FROM", "Puzzl Online <noreply@puzzl.online>")
    except (AttributeError, KeyError):
        return False, "Password reset email is not configured."

    if not api_key:
        return False, "Password reset email is not configured."

    try:
        from js import fetch, Object  # type: ignore[import-not-found]

        import json
        payload = {
            "from": from_email,
            "to": [to_email],
            "subject": "Reset your Puzzl Online password",
            "html": (
                "<p>You requested a password reset for your Puzzl Online account.</p>"
                f'<p><a href="{reset_url}">Reset your password</a></p>'
                "<p>This link expires in 1 hour. If you did not request it, you can ignore this email.</p>"
            ),
        }
        options = to_js(
            {
                "method": "POST",
                "headers": {
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                "body": json.dumps(payload),
            },
            dict_converter=Object.fromEntries,
        )
        response = ffi.run_sync(fetch("https://api.resend.com/emails", options))
        if response.status >= 200 and response.status < 300:
            return True, ""
        return False, "Could not send the password reset email."
    except Exception:
        return False, "Could not send the password reset email."


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip().lower()
        account = d1_first(
            "SELECT id, username, email FROM accounts WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE",
            identifier,
            identifier,
        )

        if not account:
            flash("If an account matches that username or email, reset instructions will be sent.", "success")
            return render_template("forgot_password.html")

        if not account.get("email"):
            flash("This account does not have an email address, so its password cannot be reset.", "error")
            return render_template("forgot_password.html")

        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")

        d1_run(
            "UPDATE password_reset_tokens SET used_at = CURRENT_TIMESTAMP WHERE account_id = ? AND used_at IS NULL",
            account["id"],
        )
        d1_run(
            "INSERT INTO password_reset_tokens (account_id, token_hash, expires_at) VALUES (?, ?, ?)",
            account["id"],
            token_hash,
            expires_at,
        )

        reset_url = url_for("reset_password", token=raw_token, _external=True)
        sent, error = send_reset_email(account["email"], reset_url)
        if sent:
            flash("Password reset instructions have been sent to your email.", "success")
        else:
            flash(error, "error")
        return render_template("forgot_password.html")

    return render_template("forgot_password.html")


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    reset = d1_first(
        "SELECT account_id, expires_at, used_at FROM password_reset_tokens WHERE token_hash = ?",
        token_hash,
    )

    if not reset or reset.get("used_at"):
        flash("This password reset link is invalid or has already been used.", "error")
        return redirect(url_for("login"))

    expires_at = str(reset["expires_at"])
    if expires_at < now:
        flash("This password reset link has expired.", "error")
        return redirect(url_for("login"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
            return render_template("reset_password.html", token=token)
        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template("reset_password.html", token=token)

        d1_run(
            "UPDATE accounts SET password_hash = ? WHERE id = ?",
            hash_password(password),
            reset["account_id"],
        )
        d1_run(
            "UPDATE password_reset_tokens SET used_at = CURRENT_TIMESTAMP WHERE token_hash = ?",
            token_hash,
        )
        flash("Your password has been reset. You can now log in.", "success")
        return redirect(url_for("login"))

    return render_template("reset_password.html", token=token)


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