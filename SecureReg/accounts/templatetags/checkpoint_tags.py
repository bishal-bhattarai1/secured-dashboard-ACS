"""{% checkpoints "register" current="password" %} - the checkpoint rail on sign-up, sign-in and change-password pages."""
from django import template

register = template.Library()

FLOWS = {
    "register": [
        ("details", "Account details", "A unique username; your email comes from the invitation"),
        ("password", "Password", "Long, not a common password, hard to guess"),
        ("email", "Email code", "Proves the email address is yours"),
    ],
    "login": [
        ("password", "Password", "Locks for a while after repeated wrong tries"),
        ("human", "Human check", "Required on every sign-in"),
        ("2fa", "Two-factor code", "Only if you turned it on"),
    ],
    "change": [
        ("confirm", "Confirm it's you", "Your current password, or a code sent to your email"),
        ("password", "New password", "Long, hard to guess and not used before"),
    ],
}


@register.inclusion_tag("partials/checkpoints.html")
def checkpoints(flow, current="", skip=""):
    skipped = set(skip.split(",")) if skip else set()
    keys = [k for k, _, _ in FLOWS[flow]]
    pos = keys.index(current) if current in keys else -1
    steps = []
    for i, (key, name, note) in enumerate(FLOWS[flow]):
        if key in skipped:
            state = "skip"
        elif i < pos:
            state = "done"
        elif i == pos:
            state = "current"
        else:
            state = "todo"
        steps.append((key, name, note, state))
    return {"steps": steps}
