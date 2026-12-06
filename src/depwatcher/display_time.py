"""Human-readable dates for terminal and menu output."""

from datetime import date, datetime


def display_date(value: date) -> str:
    return f'{value.day} {value:%b %Y}'


def local_timestamp(value: datetime | str, zone=None) -> str:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value[:-1] + '+00:00' if value.endswith('Z') else value)
        except ValueError:
            return 'Time unavailable'
    if not isinstance(value, datetime) or value.tzinfo is None:
        return 'Time unavailable'
    local = value.astimezone(zone)
    return f'{display_date(local)}, {local:%H:%M %Z}'
