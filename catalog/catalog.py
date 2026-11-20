"""Product list, search/filter and detail pages. Owner: Member 2."""
from flask import Blueprint, abort, render_template, request

from db import get_db

bp = Blueprint("catalog", __name__)


def like_escape(text):
    """Make user text match literally inside LIKE (the % and _ wildcards would otherwise let a
    visitor force expensive pattern scans). Used together with ESCAPE '\\' below."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@bp.route("/")
def index():
    q = request.args.get("q", "").strip()[:100]
    category = request.args.get("category", "").strip()[:50]

    # SQL injection defence: user input is ONLY ever bound through `?` placeholders. The string
    # fragments appended to `sql` below are constants chosen by the code, never user text.
    sql = "SELECT * FROM products WHERE active = 1"
    params = []
    if q:
        sql += " AND (name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\')"
        pattern = f"%{like_escape(q)}%"
        params += [pattern, pattern]
    if category:
        sql += " AND category = ?"
        params.append(category)
    sql += " ORDER BY name"

    db = get_db()
    products = db.execute(sql, params).fetchall()
    categories = [r["category"] for r in db.execute(
        "SELECT DISTINCT category FROM products WHERE active = 1 ORDER BY category")]
    return render_template("index.html", products=products, categories=categories,
                           q=q, category=category)


@bp.route("/product/<int:product_id>")
def detail(product_id):
    product = get_db().execute(
        "SELECT * FROM products WHERE id = ? AND active = 1", (product_id,)
    ).fetchone()
    if product is None:
        abort(404)
    return render_template("product.html", product=product)
