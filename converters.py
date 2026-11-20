"""URL converters with input bounds. Owner: Member 2.

Integer overflow at the language boundary: Flask's stock `<int:...>` converter accepts any
number of digits and Python ints never overflow, but SQLite INTEGER is a signed 64-bit value.
`/product/99999999999999999999` therefore reached `db.execute(...)` and raised OverflowError,
which surfaced as a 500 error on every ID-taking route. This converter refuses out-of-range IDs
during URL matching, so they get the normal 404 before any view or SQL runs.
"""
from werkzeug.routing import IntegerConverter

SQLITE_INT_MAX = 2**63 - 1  # largest value an SQLite INTEGER column can hold


class BoundedIntConverter(IntegerConverter):
    """`<int:x>` limited to 1..SQLITE_INT_MAX unless a route passes its own min/max."""

    def __init__(self, url_map, fixed_digits=0, min=1, max=SQLITE_INT_MAX, signed=False):
        super().__init__(url_map, fixed_digits=fixed_digits, min=min, max=max, signed=signed)


def init_app(app):
    """Replace the default `int` converter. Must run before any blueprint is registered."""
    app.url_map.converters["int"] = BoundedIntConverter
