"""
Read-only: prints how many rows each database table holds, largest first.

A sudden jump (for example thousands of contact or support requests) is
the first sign of form abuse. PreClear Home found 320,000 spam messages
this way. Run it in Render's Shell for the web service:

    python -m scripts.table_counts

It changes nothing.
"""
from sqlalchemy import inspect, text

from app.database import engine


def main() -> None:
    with engine.connect() as connection:
        tables = inspect(connection).get_table_names()
        counts = []
        for table in tables:
            # Table names come from the database itself, never from input.
            quoted = connection.dialect.identifier_preparer.quote(table)
            counts.append(
                (connection.execute(text(f"SELECT COUNT(*) FROM {quoted}")).scalar(), table)
            )

    width = max((len(table) for _, table in counts), default=10)
    for count, table in sorted(counts, reverse=True):
        print(f"{table:<{width}}  {count:>10,}")


if __name__ == "__main__":
    main()
