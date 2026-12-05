import os
import secrets
import sqlite3
from datetime import datetime
from functools import wraps
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-eventflow-secret-key-change-me")
DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "events.db")


# ---------------------------------------------------------------------------
# Database Helpers
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'participant',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            category TEXT NOT NULL,
            event_date TEXT NOT NULL,
            event_time TEXT NOT NULL,
            location TEXT NOT NULL,
            capacity INTEGER NOT NULL CHECK(capacity >= 1),
            status TEXT NOT NULL DEFAULT 'open',
            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (created_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS registrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            event_id INTEGER NOT NULL,
            ticket_code TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL DEFAULT 'confirmed',
            checked_in INTEGER NOT NULL DEFAULT 0,
            checked_in_at TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE
        );
        """
    )

    # Seed default organizer and sample events if database is empty
    existing_user = db.execute("SELECT id FROM users LIMIT 1").fetchone()
    if not existing_user:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        db.execute(
            """
            INSERT INTO users (name, email, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "Event Admin",
                "admin@events.local",
                generate_password_hash("admin123"),
                "organizer",
                now,
            ),
        )
        db.execute(
            """
            INSERT INTO users (name, email, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "Alex Rivera",
                "alex@events.local",
                generate_password_hash("user123"),
                "participant",
                now,
            ),
        )
        admin_id = db.execute(
            "SELECT id FROM users WHERE email = ?", ("admin@events.local",)
        ).fetchone()["id"]

        sample_events = [
            (
                "Full-Stack Web Dev Summit 2026",
                "Hands-on workshops covering modern backend APIs, authentication, and responsive UI architecture.",
                "Technology",
                "2026-12-18",
                "10:00 AM",
                "Auditorium Hall A, Tech Park",
                120,
                "open",
                admin_id,
                now,
            ),
            (
                "UI/UX & Product Design Bootcamp",
                "Interactive design sprint focused on wireframing, accessibility, and user testing workflows.",
                "Design",
                "2026-12-22",
                "02:00 PM",
                "Innovation Studio 3",
                45,
                "open",
                admin_id,
                now,
            ),
            (
                "Startup Founders Networking Mixer",
                "Connect with local builders, mentors, and early-stage founders over coffee and lightning talks.",
                "Networking",
                "2026-12-28",
                "05:30 PM",
                "Skyline Lounge & Terrace",
                80,
                "open",
                admin_id,
                now,
            ),
        ]
        db.executemany(
            """
            INSERT INTO events (
                title, description, category, event_date, event_time,
                location, capacity, status, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            sample_events,
        )
        db.commit()


# ---------------------------------------------------------------------------
# Auth Context & Decorators
# ---------------------------------------------------------------------------
@app.before_request
def load_logged_in_user():
    user_id = session.get("user_id")
    if user_id is None:
        g.user = None
    else:
        g.user = get_db().execute(
            "SELECT id, name, email, role FROM users WHERE id = ?", (user_id,)
        ).fetchone()


@app.context_processor
def inject_user():
    return {"current_user": g.user}


def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(**kwargs)

    return wrapped_view


def organizer_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            flash("Please log in first.", "warning")
            return redirect(url_for("login", next=request.path))
        if g.user["role"] != "organizer":
            flash("Organizer access is required for that page.", "danger")
            return redirect(url_for("index"))
        return view(**kwargs)

    return wrapped_view


# ---------------------------------------------------------------------------
# Public Event Listing & Search
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    db = get_db()
    search = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()

    query = """
        SELECT e.*,
               COUNT(CASE WHEN r.status = 'confirmed' THEN 1 END) AS registered_count
        FROM events e
        LEFT JOIN registrations r ON e.id = r.event_id
        WHERE 1=1
    """
    params = []

    if search:
        query += " AND (e.title LIKE ? OR e.description LIKE ? OR e.location LIKE ?)"
        like_term = f"%{search}%"
        params.extend([like_term, like_term, like_term])

    if category and category.lower() != "all":
        query += " AND e.category = ?"
        params.append(category)

    query += " GROUP BY e.id ORDER BY e.event_date ASC, e.event_time ASC"
    events = db.execute(query, params).fetchall()

    categories = [
        row["category"]
        for row in db.execute(
            "SELECT DISTINCT category FROM events ORDER BY category ASC"
        ).fetchall()
    ]

    user_registrations = {}
    if g.user:
        rows = db.execute(
            """
            SELECT event_id, id, ticket_code
            FROM registrations
            WHERE user_id = ? AND status = 'confirmed'
            """,
            (g.user["id"],),
        ).fetchall()
        user_registrations = {row["event_id"]: row for row in rows}

    return render_template(
        "index.html",
        events=events,
        categories=categories,
        selected_category=category or "All",
        search_query=search,
        user_registrations=user_registrations,
    )


# ---------------------------------------------------------------------------
# Participant Registration & Authentication
# ---------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "participant").strip()
        if role not in ("participant", "organizer"):
            role = "participant"

        if not name or not email or not password:
            flash("All fields are required.", "danger")
            return render_template("register.html")

        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            flash("An account with this email already exists.", "warning")
            return render_template("register.html")

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor = db.execute(
            """
            INSERT INTO users (name, email, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (name, email, generate_password_hash(password), role, now),
        )
        db.commit()

        session.clear()
        session["user_id"] = cursor.lastrowid
        flash(f"Welcome, {name}! Your account has been created.", "success")
        return redirect(url_for("index"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            flash("Invalid email or password.", "danger")
            return render_template("login.html")

        session.clear()
        session["user_id"] = user["id"]
        flash(f"Welcome back, {user['name']}!", "success")

        next_url = request.args.get("next")
        if next_url and next_url.startswith("/"):
            return redirect(next_url)
        return redirect(
            url_for("dashboard") if user["role"] == "organizer" else url_for("index")
        )

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Event Booking, Confirmation & Digital Tickets
# ---------------------------------------------------------------------------
@app.route("/events/<int:event_id>/book", methods=["POST"])
@login_required
def book_event(event_id):
    db = get_db()
    event = db.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    if event is None:
        abort(404)

    if event["status"] != "open":
        flash("Registration for this event is currently closed.", "warning")
        return redirect(url_for("index"))

    existing = db.execute(
        """
        SELECT id FROM registrations
        WHERE user_id = ? AND event_id = ? AND status = 'confirmed'
        """,
        (g.user["id"], event_id),
    ).fetchone()
    if existing:
        flash("You are already registered for this event.", "info")
        return redirect(url_for("view_ticket", registration_id=existing["id"]))

    confirmed_count = db.execute(
        """
        SELECT COUNT(*) AS total
        FROM registrations
        WHERE event_id = ? AND status = 'confirmed'
        """,
        (event_id,),
    ).fetchone()["total"]

    if confirmed_count >= event["capacity"]:
        flash("Sorry, this event has reached full capacity.", "danger")
        return redirect(url_for("index"))

    ticket_code = f"EVT-{event_id:03d}-{secrets.token_hex(3).upper()}"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor = db.execute(
        """
        INSERT INTO registrations (user_id, event_id, ticket_code, status, created_at)
        VALUES (?, ?, ?, 'confirmed', ?)
        """,
        (g.user["id"], event_id, ticket_code, now),
    )
    db.commit()

    flash("Registration confirmed! Here is your digital ticket.", "success")
    return redirect(url_for("view_ticket", registration_id=cursor.lastrowid))


@app.route("/tickets")
@login_required
def my_tickets():
    db = get_db()
    tickets = db.execute(
        """
        SELECT r.*, e.title, e.category, e.event_date, e.event_time, e.location
        FROM registrations r
        JOIN events e ON r.event_id = e.id
        WHERE r.user_id = ?
        ORDER BY r.created_at DESC
        """,
        (g.user["id"],),
    ).fetchall()
    return render_template("my_tickets.html", tickets=tickets)


@app.route("/tickets/<int:registration_id>")
@login_required
def view_ticket(registration_id):
    db = get_db()
    ticket = db.execute(
        """
        SELECT r.*,
               e.title, e.description, e.category, e.event_date, e.event_time, e.location,
               u.name AS participant_name, u.email AS participant_email
        FROM registrations r
        JOIN events e ON r.event_id = e.id
        JOIN users u ON r.user_id = u.id
        WHERE r.id = ?
        """,
        (registration_id,),
    ).fetchone()

    if ticket is None:
        abort(404)

    if ticket["user_id"] != g.user["id"] and g.user["role"] != "organizer":
        abort(403)

    return render_template("ticket.html", ticket=ticket)


@app.route("/tickets/<int:registration_id>/cancel", methods=["POST"])
@login_required
def cancel_ticket(registration_id):
    db = get_db()
    ticket = db.execute(
        "SELECT * FROM registrations WHERE id = ?", (registration_id,)
    ).fetchone()

    if ticket is None:
        abort(404)
    if ticket["user_id"] != g.user["id"] and g.user["role"] != "organizer":
        abort(403)

    db.execute(
        "UPDATE registrations SET status = 'cancelled' WHERE id = ?",
        (registration_id,),
    )
    db.commit()
    flash("Registration has been cancelled.", "info")
    return redirect(url_for("my_tickets"))


# ---------------------------------------------------------------------------
# Event Creation, Management & Attendance Dashboard (Organizer)
# ---------------------------------------------------------------------------
@app.route("/dashboard")
@organizer_required
def dashboard():
    db = get_db()
    selected_event_id = request.args.get("event_id", type=int)
    attendee_query = request.args.get("attendee", "").strip()

    events = db.execute(
        """
        SELECT e.*,
               COUNT(CASE WHEN r.status = 'confirmed' THEN 1 END) AS registered_count,
               COUNT(CASE WHEN r.status = 'confirmed' AND r.checked_in = 1 THEN 1 END) AS checked_in_count
        FROM events e
        LEFT JOIN registrations r ON e.id = r.event_id
        GROUP BY e.id
        ORDER BY e.event_date ASC, e.event_time ASC
        """
    ).fetchall()

    totals = db.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM events) AS total_events,
            (SELECT COUNT(*) FROM registrations WHERE status = 'confirmed') AS total_registrations,
            (SELECT COUNT(*) FROM registrations WHERE status = 'confirmed' AND checked_in = 1) AS total_checked_in
        """
    ).fetchone()

    reg_sql = """
        SELECT r.*,
               u.name AS participant_name,
               u.email AS participant_email,
               e.title AS event_title,
               e.event_date
        FROM registrations r
        JOIN users u ON r.user_id = u.id
        JOIN events e ON r.event_id = e.id
        WHERE r.status = 'confirmed'
    """
    reg_params = []

    if selected_event_id:
        reg_sql += " AND r.event_id = ?"
        reg_params.append(selected_event_id)

    if attendee_query:
        reg_sql += " AND (u.name LIKE ? OR u.email LIKE ? OR r.ticket_code LIKE ?)"
        term = f"%{attendee_query}%"
        reg_params.extend([term, term, term])

    reg_sql += " ORDER BY r.created_at DESC"
    registrations = db.execute(reg_sql, reg_params).fetchall()

    return render_template(
        "dashboard.html",
        events=events,
        totals=totals,
        registrations=registrations,
        selected_event_id=selected_event_id,
        attendee_query=attendee_query,
    )


@app.route("/events/create", methods=["GET", "POST"])
@organizer_required
def create_event():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        category = request.form.get("category", "General").strip()
        event_date = request.form.get("event_date", "").strip()
        event_time = request.form.get("event_time", "").strip()
        location = request.form.get("location", "").strip()
        capacity = request.form.get("capacity", type=int)

        if not all([title, description, event_date, event_time, location]) or not capacity or capacity < 1:
            flash("Please fill in all fields with a valid capacity (minimum 1).", "danger")
            return render_template("event_form.html", event=None)

        db = get_db()
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        db.execute(
            """
            INSERT INTO events (
                title, description, category, event_date, event_time,
                location, capacity, status, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
            """,
            (
                title,
                description,
                category,
                event_date,
                event_time,
                location,
                capacity,
                g.user["id"],
                now,
            ),
        )
        db.commit()
        flash("Event created and published!", "success")
        return redirect(url_for("dashboard"))

    return render_template("event_form.html", event=None)


@app.route("/events/<int:event_id>/edit", methods=["GET", "POST"])
@organizer_required
def edit_event(event_id):
    db = get_db()
    event = db.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    if event is None:
        abort(404)

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        category = request.form.get("category", "General").strip()
        event_date = request.form.get("event_date", "").strip()
        event_time = request.form.get("event_time", "").strip()
        location = request.form.get("location", "").strip()
        capacity = request.form.get("capacity", type=int)
        status = request.form.get("status", "open").strip()

        if status not in ("open", "closed"):
            status = "open"

        if not all([title, description, event_date, event_time, location]) or not capacity or capacity < 1:
            flash("Please provide valid details for all fields.", "danger")
            return render_template("event_form.html", event=event)

        db.execute(
            """
            UPDATE events
            SET title = ?, description = ?, category = ?, event_date = ?,
                event_time = ?, location = ?, capacity = ?, status = ?
            WHERE id = ?
            """,
            (
                title,
                description,
                category,
                event_date,
                event_time,
                location,
                capacity,
                status,
                event_id,
            ),
        )
        db.commit()
        flash("Event updated successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("event_form.html", event=event)


@app.route("/events/<int:event_id>/delete", methods=["POST"])
@organizer_required
def delete_event(event_id):
    db = get_db()
    db.execute("DELETE FROM events WHERE id = ?", (event_id,))
    db.commit()
    flash("Event deleted.", "info")
    return redirect(url_for("dashboard"))


@app.route("/registrations/<int:registration_id>/checkin", methods=["POST"])
@organizer_required
def toggle_checkin(registration_id):
    db = get_db()
    reg = db.execute(
        "SELECT * FROM registrations WHERE id = ?", (registration_id,)
    ).fetchone()
    if reg is None:
        abort(404)

    new_status = 0 if reg["checked_in"] else 1
    checked_in_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S") if new_status else None

    db.execute(
        """
        UPDATE registrations
        SET checked_in = ?, checked_in_at = ?
        WHERE id = ?
        """,
        (new_status, checked_in_at, registration_id),
    )
    db.commit()

    msg = "Participant checked in." if new_status else "Check-in reverted."
    flash(msg, "success" if new_status else "info")
    return redirect(request.referrer or url_for("dashboard"))


# ---------------------------------------------------------------------------
# Entry Point & DB Initialization (works with both Flask CLI & Gunicorn)
# ---------------------------------------------------------------------------
with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)