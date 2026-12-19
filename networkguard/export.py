"""Spreadsheet-safe CSV exports without changing in-memory evidence."""


def csv_bytes(frame):
    safe = frame.copy()

    def cell(value):
        if isinstance(value, str) and (
            value.lstrip().startswith(("=", "+", "-", "@"))
            or value.startswith(("\t", "\r", "\n"))
        ):
            return "'" + value
        return value

    for column in safe.columns:
        if safe[column].dtype.kind in ("O", "U", "S"):
            safe[column] = safe[column].map(cell)
    return safe.to_csv(index=False).encode("utf-8-sig")
