import random
from pathlib import Path

HERE = Path(__file__).parent

APPS = {
    "daibx": "DaiBX",
    "study-aid": "Study Aid",
    "savings-tracker": "Savings Tracker",
}

ICON_ALERT = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.5h.01"/></svg>'
ICON_CHECK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="m8.5 12.2 2.4 2.4 4.6-4.9"/></svg>'
ICON_LAPTOP = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2.5 19h19"/></svg>'
ICON_PHONE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/></svg>'


def qr_svg():
    size = 25
    rng = random.Random(7)
    cells = [[rng.random() < 0.48 for _ in range(size)] for _ in range(size)]

    def finder(r0, c0):
        for r in range(-1, 8):
            for c in range(-1, 8):
                rr, cc = r0 + r, c0 + c
                if 0 <= rr < size and 0 <= cc < size:
                    ring = max(abs(r - 3), abs(c - 3))
                    cells[rr][cc] = ring in (0, 1, 3)

    finder(0, 0)
    finder(0, size - 7)
    finder(size - 7, 0)
    rects = "".join(
        f'<rect x="{c}" y="{r}" width="1" height="1"/>'
        for r in range(size)
        for c in range(size)
        if cells[r][c]
    )
    return (
        f'<svg viewBox="0 0 {size} {size}" shape-rendering="crispEdges" role="img" '
        f'aria-label="QR code for your authenticator app"><g fill="#0a0f0d">{rects}</g></svg>'
    )


def keyring(brand):
    apps = "".join(
        f'<img class="keyring-app" src="/assets/clients/{slug}.svg" alt="{name}"'
        + (' data-current="true"' if slug == brand else "")
        + ">"
        for slug, name in APPS.items()
    )
    neutral = " keyring-neutral" if brand is None else ""
    return (
        f'<div class="keyring{neutral}">'
        '<span class="keyring-home"><img src="/assets/accounts.svg" alt="">Accounts</span>'
        f"{apps}</div>"
    )


HEAD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{{title}} · Accounts</title>
<link rel="icon" href="/assets/accounts.svg" type="image/svg+xml">
<link rel="stylesheet" href="/assets/accounts.css">
{{brand_link}}
</head>
"""

FOOT = """<footer class="auth-foot">
<span>One account for DaiBX, Study Aid and Savings Tracker</span>
<a href="/privacy">Privacy</a>
<a href="/terms">Terms</a>
</footer>
"""

AUTH = HEAD + """<body class="auth">
<main class="auth-main">
{{keyring}}
{{body}}
</main>
""" + FOOT + """</body>
</html>
"""

ACCOUNT = HEAD + """<body>
<header class="topbar">
<a class="wordmark" href="/account"><img src="/assets/accounts.svg" alt="">Accounts</a>
<div class="topbar-user">
<span>alex@example.com</span>
<form method="post" action="/sign-out"><button class="button button-quiet button-small" type="submit">Sign out</button></form>
</div>
</header>
<div class="account">
{{body}}
</div>
""" + FOOT + """</body>
</html>
"""

REQUEST = '<input type="hidden" name="request" value="01938f0e-7c41-7a2b-9d55-3f1e8a6b2c90">'


def sign_in(app, error=False):
    target = app or "Accounts"
    lede = (
        f"Use your Accounts email and password. You'll go straight back to {app}."
        if app
        else "Manage your name, password, devices and the apps you use."
    )
    notice = (
        f"""<div class="notice notice-error" role="alert">{ICON_ALERT}<p>That email and password don't match. Check them and try again.</p></div>
"""
        if error
        else ""
    )
    invalid = ' aria-invalid="true"' if error else ""
    return f"""<h1 class="title">Sign in to {target}</h1>
<p class="lede">{lede}</p>
<section class="panel">
<form class="stack" method="post" action="/sign-in">
{REQUEST if app else ""}
{notice}<div class="field">
<label for="email">Email</label>
<input class="input" id="email" name="email" type="email" autocomplete="username" required value="{'alex@example.com' if error else ''}"{invalid}>
</div>
<div class="field">
<div class="field-head"><label for="password">Password</label><a href="/forgot-password">Forgot it?</a></div>
<input class="input" id="password" name="password" type="password" autocomplete="current-password" required{invalid}>
</div>
<button class="button button-wide" type="submit">Sign in</button>
</form>
</section>
<p class="after">New here? <a href="/sign-up">Create an account</a></p>
"""


SIGN_UP = f"""<h1 class="title">Create your account</h1>
<p class="lede">One account for DaiBX, Study Aid and Savings Tracker. Accounts is invite-only for now.</p>
<section class="panel">
<form class="stack" method="post" action="/sign-up">
{REQUEST}
<div class="field">
<label for="invite">Invite code</label>
<input class="input input-mono" id="invite" name="invite_code" autocomplete="off" spellcheck="false" required aria-describedby="invite-hint">
<p class="hint" id="invite-hint">From the email or message that invited you.</p>
</div>
<div class="field">
<label for="name">Name</label>
<input class="input" id="name" name="name" autocomplete="name" required>
</div>
<div class="field">
<label for="email">Email</label>
<input class="input" id="email" name="email" type="email" autocomplete="email" required>
</div>
<div class="field">
<label for="password">Password</label>
<input class="input" id="password" name="password" type="password" autocomplete="new-password" minlength="15" maxlength="128" required aria-describedby="password-hint">
<p class="hint" id="password-hint">15 to 128 characters. A few unrelated words make a strong one.</p>
</div>
<label class="check"><input type="checkbox" name="age_confirmed" required><span>I'm 16 or older</span></label>
<label class="check"><input type="checkbox" name="terms_version" value="2026-12-01" required><span>I agree to the <a href="/terms">terms</a> and the <a href="/privacy">privacy notice</a></span></label>
<button class="button button-wide" type="submit">Create account</button>
</form>
</section>
<p class="after">Already have an account? <a href="/sign-in">Sign in</a></p>
"""

VERIFY_EMAIL = f"""<h1 class="title">Check your email</h1>
<p class="lede">We sent a link to <span class="email-badge">alex@example.com</span>. Open it on this device to finish creating your account. It works for 24 hours.</p>
<section class="panel">
<form class="stack" method="post" action="/sign-up/verify/resend">
{REQUEST}
<p class="hint">Nothing there after a few minutes? Check spam, or send a new link. Each new link replaces the last one.</p>
<button class="button button-quiet button-wide" type="submit">Send a new link</button>
</form>
</section>
<p class="after">Wrong address? <a href="/sign-up">Start again</a></p>
"""

CONFIRM_EMAIL = f"""<h1 class="title">Confirm your new email</h1>
<p class="lede">Your account's email will change from <span class="email-badge">alex@example.com</span> to <span class="email-badge">alex.rivera@example.org</span>.</p>
<section class="panel">
<form class="stack" method="post" action="/account/email/confirm">
<input type="hidden" name="token" value="mockup">
<p class="hint">From then on you sign in with the new address, in every app. We'll tell the old address it changed.</p>
<button class="button button-wide" type="submit">Confirm new email</button>
</form>
</section>
"""

SET_UP_AUTHENTICATOR = f"""<h1 class="title">Set up your authenticator</h1>
<p class="lede">Every sign-in asks for a code from an authenticator app, so a stolen password alone can't get in.</p>
<section class="panel">
<form class="stack" method="post" action="/sign-in/authenticator">
{REQUEST}
<ol class="steps">
<li>Open an authenticator app, such as 1Password, Google Authenticator or Authy.</li>
<li>Scan this code, or type the key under it.</li>
<li>Enter the 6-digit code the app shows.</li>
</ol>
<div class="qr">{qr_svg()}</div>
<p class="secret" aria-label="Setup key">JBSW Y3DP EHPK 3PXP 4KQM 7RTA</p>
<hr class="divider">
<div class="field">
<label for="code">6-digit code</label>
<input class="input input-code" id="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{{6}}" maxlength="6" required>
</div>
<button class="button button-wide" type="submit">Turn on</button>
</form>
</section>
"""

ENTER_CODE = f"""<h1 class="title">Enter your code</h1>
<p class="lede">Open your authenticator app and enter the 6-digit code for Accounts.</p>
<section class="panel">
<form class="stack" method="post" action="/sign-in/code">
{REQUEST}
<div class="field">
<label for="code">6-digit code</label>
<input class="input input-code" id="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{{6}}" maxlength="6" required autofocus>
</div>
<label class="check"><input type="checkbox" name="remember" value="1"><span>Remember this browser for 30 days<span class="hint">Only on a device you don't share.</span></span></label>
<button class="button button-wide" type="submit">Continue</button>
</form>
</section>
<p class="after">Lost your authenticator? <a href="/sign-in/recovery-code">Use a recovery code</a></p>
"""

ENTER_RECOVERY_CODE = f"""<h1 class="title">Use a recovery code</h1>
<p class="lede">Enter one of the 10 codes you saved when you set up your authenticator. Each code works once.</p>
<section class="panel">
<form class="stack" method="post" action="/sign-in/recovery-code">
{REQUEST}
<div class="field">
<label for="recovery">Recovery code</label>
<input class="input input-mono" id="recovery" name="recovery_code" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="XXXX-XXXX-XXXX" required aria-describedby="recovery-hint">
<p class="hint" id="recovery-hint">Dashes and capitals don't matter. After you sign in, set up your authenticator again.</p>
</div>
<button class="button button-wide" type="submit">Continue</button>
</form>
</section>
<p class="after">Have your authenticator? <a href="/sign-in/code">Enter a code instead</a></p>
"""

CODES = "\n".join(
    [
        "4K7Q-M2XA-9DHT",
        "R8VN-3PZC-6WJE",
        "T1HB-Q9KF-2MXS",
        "Y6DA-W4RN-8CPV",
        "B3ZM-7EJT-5KQH",
        "N9PX-2VSD-4GAF",
        "H5CR-8MYW-1TBZ",
        "E2JK-6QFN-9VDM",
        "W7TG-3BXP-5RHC",
        "F4SV-1ZAM-7NKE",
    ]
)

RECOVERY_CODES = f"""<h1 class="title">Save your recovery codes</h1>
<p class="lede">If you lose your authenticator, each of these codes signs you in once. This is the only time they're shown.</p>
<section class="panel print-keep">
<h2 class="print-title visually-hidden">Accounts recovery codes for alex@example.com</h2>
<form class="stack" method="post" action="/sign-in/recovery-codes/saved">
{REQUEST}
<pre class="codes" aria-label="Recovery codes">{CODES}</pre>
<p class="hint">Click the codes to select them all, then copy them into your password manager. To print just the codes, use your browser's Print.</p>
<label class="check"><input type="checkbox" name="saved" required><span>I've saved these codes somewhere safe</span></label>
<button class="button button-wide" type="submit">Continue to DaiBX</button>
</form>
</section>
"""

FORGOT_PASSWORD = """<h1 class="title">Reset your password</h1>
<p class="lede">Enter your account's email and we'll send a link to choose a new password.</p>
<section class="panel">
<form class="stack" method="post" action="/forgot-password">
<div class="field">
<label for="email">Email</label>
<input class="input" id="email" name="email" type="email" autocomplete="username" required>
</div>
<button class="button button-wide" type="submit">Send reset link</button>
</form>
</section>
<p class="after">Remembered it? <a href="/sign-in">Sign in</a></p>
"""

FORGOT_PASSWORD_SENT = f"""<h1 class="title">Check your email</h1>
<p class="lede">If <span class="email-badge">alex@example.com</span> belongs to an account, a reset link is on its way. It works once, for 30 minutes.</p>
<section class="panel">
<div class="stack">
<div class="notice notice-success" role="status">{ICON_CHECK}<p>Didn't get it? Check spam, or ask for another link in a few minutes.</p></div>
<a class="button button-quiet button-wide" href="/forgot-password">Send another link</a>
</div>
</section>
<p class="after"><a href="/sign-in">Back to sign in</a></p>
"""

RESET_PASSWORD = """<h1 class="title">Choose a new password</h1>
<p class="lede">For <span class="email-badge">alex@example.com</span>. Next you'll enter a code from your authenticator.</p>
<section class="panel">
<form class="stack" method="post" action="/reset-password">
<input type="hidden" name="token" value="mockup">
<input type="email" name="username" autocomplete="username" value="alex@example.com" hidden>
<div class="field">
<label for="password">New password</label>
<input class="input" id="password" name="password" type="password" autocomplete="new-password" minlength="15" maxlength="128" required aria-describedby="password-hint">
<p class="hint" id="password-hint">15 to 128 characters. A few unrelated words make a strong one.</p>
</div>
<p class="hint">This signs you out on every device and in every app.</p>
<button class="button button-wide" type="submit">Save password</button>
</form>
</section>
"""

ERROR = """<img class="mark-big" src="/assets/accounts.svg" alt="">
<h1 class="title">This sign-in link doesn't work</h1>
<p class="lede">The app that sent you here isn't set up to use Accounts, or its link was changed on the way. You haven't been sent anywhere, and nothing was shared.</p>
<section class="panel">
<div class="stack">
<p class="hint">Go back to the app and choose Sign in again. If it keeps happening, the app has a problem to fix on its side.</p>
<a class="button button-quiet button-wide" href="/account">Go to your account</a>
</div>
</section>
"""

ACCOUNT_DELETED = """<img class="mark-big" src="/assets/accounts.svg" alt="">
<h1 class="title">Your account is deleted</h1>
<p class="lede">Your Accounts sign-in is gone, and each app you used is erasing what it holds about you. You don't need to do anything else.</p>
<p class="after"><a href="/sign-up">Create a new account</a></p>
"""


def secured(prefix):
    return f"""<div class="row-2">
<div class="field">
<label for="{prefix}-password">Current password</label>
<input class="input" id="{prefix}-password" name="password" type="password" autocomplete="current-password" required>
</div>
<div class="field">
<label for="{prefix}-code">Authenticator code</label>
<input class="input input-mono" id="{prefix}-code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{{6}}" maxlength="6" required>
</div>
</div>
"""


ACCOUNT_PAGE = f"""<nav class="account-nav" aria-label="Account sections">
<a href="#profile">Profile</a>
<a href="#email">Email</a>
<a href="#password">Password</a>
<a href="#authenticator">Authenticator</a>
<a href="#recovery-codes">Recovery codes</a>
<a href="#devices">Devices</a>
<a href="#apps">Apps</a>
<a class="nav-danger" href="#delete">Delete account</a>
</nav>
<main class="account-body">
<div class="account-head">
<h1 class="title">Your account</h1>
<p class="lede">One sign-in for DaiBX, Study Aid and Savings Tracker. Changes here apply in every app.</p>
</div>
<div class="notice notice-success" role="status">{ICON_CHECK}<p>Name saved. Apps show it from your next sign-in.</p></div>

<section class="section" id="profile">
<div class="section-head"><h2>Profile</h2><p>The name apps use to greet you.</p></div>
<form class="stack" method="post" action="/account/name">
<div class="field">
<label for="name">Name</label>
<input class="input" id="name" name="name" autocomplete="name" value="Alex Rivera" required>
</div>
<div class="actions"><button class="button" type="submit">Save name</button></div>
</form>
</section>

<section class="section" id="email">
<div class="section-head"><h2>Email</h2><p>You sign in with it, and security alerts go to it.</p></div>
<div class="stack">
<div class="fact"><div><strong>alex@example.com</strong><span>Signs you in everywhere</span></div><span class="status">Verified</span></div>
<form class="stack" method="post" action="/account/email">
<div class="field">
<label for="new-email">New email</label>
<input class="input" id="new-email" name="email" type="email" autocomplete="email" required aria-describedby="new-email-hint">
<p class="hint" id="new-email-hint">We'll send a link to the new address. Nothing changes until you open it.</p>
</div>
{secured("email")}<div class="actions"><button class="button" type="submit">Send confirmation link</button></div>
</form>
</div>
</section>

<section class="section" id="password">
<div class="section-head"><h2>Password</h2><p>Changing it signs you out on your other devices, in every app.</p></div>
<form class="stack" method="post" action="/account/password">
<input type="email" name="username" autocomplete="username" value="alex@example.com" hidden>
{secured("password")}<div class="field">
<label for="new-password">New password</label>
<input class="input" id="new-password" name="new_password" type="password" autocomplete="new-password" minlength="15" maxlength="128" required aria-describedby="new-password-hint">
<p class="hint" id="new-password-hint">15 to 128 characters. A few unrelated words make a strong one.</p>
</div>
<div class="actions"><button class="button" type="submit">Change password</button></div>
</form>
</section>

<section class="section" id="authenticator">
<div class="section-head"><h2>Authenticator</h2><p>Every sign-in on a new browser asks for a code from it.</p></div>
<div class="stack">
<div class="fact"><div><strong>Authenticator app</strong><span>Set up 23 Oct 2026</span></div><span class="status">On</span></div>
<form class="stack" method="post" action="/account/authenticator/replace">
<p class="hint">Got a new phone? Replace it here. Your old app stops working, and you're signed out on your other devices.</p>
{secured("authenticator")}<div class="actions"><button class="button button-quiet" type="submit">Replace authenticator</button></div>
</form>
</div>
</section>

<section class="section" id="recovery-codes">
<div class="section-head"><h2>Recovery codes</h2><p>For signing in when you don't have your authenticator.</p></div>
<div class="stack">
<div class="fact"><div><strong><span class="num">7</span> of <span class="num">10</span> codes left</strong><span>Make new ones before you run out</span></div></div>
<form class="stack" method="post" action="/account/recovery-codes">
<p class="hint">New codes replace all your old ones, used or not.</p>
{secured("recovery")}<div class="actions"><button class="button button-quiet" type="submit">Make new codes</button></div>
</form>
</div>
</section>

<section class="section" id="devices">
<div class="section-head"><h2>Devices</h2><p>Browsers signed in to Accounts. Signing one out also signs it out of the apps it opened.</p></div>
<ul class="list">
<li><span class="device-icon">{ICON_LAPTOP}</span><span class="list-main"><strong>Safari on macOS<span class="tag">This browser</span></strong><span>Manila · active now</span></span><span></span></li>
<li><span class="device-icon">{ICON_PHONE}</span><span class="list-main"><strong>Safari on iPhone</strong><span>Manila · 2 days ago</span></span><form method="post" action="/account/devices/0193-a/sign-out"><button class="button button-quiet button-small" type="submit">Sign out</button></form></li>
<li><span class="device-icon">{ICON_LAPTOP}</span><span class="list-main"><strong>Firefox on Windows</strong><span>Cebu · 9 days ago</span></span><form method="post" action="/account/devices/0193-b/sign-out"><button class="button button-quiet button-small" type="submit">Sign out</button></form></li>
</ul>
<form class="actions" method="post" action="/account/sign-out-everywhere">
<button class="button button-quiet" type="submit">Sign out everywhere</button>
<p class="hint">Ends every session on every device, here and in every app.</p>
</form>
</section>

<section class="section" id="apps">
<div class="section-head"><h2>Apps</h2><p>Apps you've signed in to with this account. Each keeps its own data.</p></div>
<ul class="list">
<li><img src="/assets/clients/daibx.svg" alt=""><span class="list-main"><strong>DaiBX</strong><span>First used 23 Oct 2026 · last used today</span></span><form method="post" action="/account/apps/daibx/sign-out"><button class="button button-quiet button-small" type="submit">Sign out of DaiBX</button></form></li>
<li><img src="/assets/clients/study-aid.svg" alt=""><span class="list-main"><strong>Study Aid</strong><span>First used 2 Dec 2026 · last used 3 days ago</span></span><form method="post" action="/account/apps/study-aid/sign-out"><button class="button button-quiet button-small" type="submit">Sign out of Study Aid</button></form></li>
</ul>
</section>

<section class="section section-danger" id="delete">
<div class="section-head"><h2>Delete account</h2><p>Deletes your account at once, and erases your data in DaiBX and Study Aid. It can't be undone.</p></div>
<form class="stack" method="post" action="/account/delete">
{secured("delete")}<div class="field">
<label for="confirm">Type <span class="typed">delete my account</span> to confirm</label>
<input class="input" id="confirm" name="confirmation" autocomplete="off" spellcheck="false" pattern="delete my account" required>
</div>
<div class="actions"><button class="button button-danger" type="submit">Delete account</button></div>
</form>
</section>
</main>
"""

PAGES = [
    ("sign-in", "Sign in", None, "auth", sign_in(None)),
    ("sign-in-daibx", "Sign in to DaiBX", "daibx", "auth", sign_in("DaiBX")),
    ("sign-in-study-aid", "Sign in to Study Aid", "study-aid", "auth", sign_in("Study Aid")),
    ("sign-in-savings-tracker", "Sign in to Savings Tracker", "savings-tracker", "auth", sign_in("Savings Tracker")),
    ("sign-in-error", "Sign in to DaiBX", "daibx", "auth", sign_in("DaiBX", error=True)),
    ("sign-up", "Create your account", "daibx", "auth", SIGN_UP),
    ("verify-email", "Check your email", "daibx", "auth", VERIFY_EMAIL),
    ("set-up-authenticator", "Set up your authenticator", "daibx", "auth", SET_UP_AUTHENTICATOR),
    ("enter-code", "Enter your code", "daibx", "auth", ENTER_CODE),
    ("enter-recovery-code", "Use a recovery code", "daibx", "auth", ENTER_RECOVERY_CODE),
    ("recovery-codes", "Save your recovery codes", "daibx", "auth", RECOVERY_CODES),
    ("forgot-password", "Reset your password", None, "auth", FORGOT_PASSWORD),
    ("forgot-password-sent", "Check your email", None, "auth", FORGOT_PASSWORD_SENT),
    ("reset-password", "Choose a new password", None, "auth", RESET_PASSWORD),
    ("confirm-email", "Confirm your new email", None, "auth", CONFIRM_EMAIL),
    ("error", "This sign-in link doesn't work", None, "auth", ERROR),
    ("account-deleted", "Account deleted", None, "auth", ACCOUNT_DELETED),
    ("account", "Your account", None, "account", ACCOUNT_PAGE),
]


def render(title, brand, kind, body, dark=False):
    layout = AUTH if kind == "auth" else ACCOUNT
    brand_link = f'<link rel="stylesheet" href="/design/brand/{brand}.css">' if brand else ""
    if dark:
        brand_link += '\n<link rel="stylesheet" href="/design/force-dark.css">'
    html = (
        layout.replace("{{title}}", title)
        .replace("{{brand_link}}", brand_link)
        .replace("{{keyring}}", keyring(brand) if kind == "auth" and "mark-big" not in body else "")
        .replace("{{body}}", body.strip())
    )
    return "\n".join(line for line in html.splitlines() if line.strip()) + "\n"


def index():
    links = "\n".join(f'<li><a href="/design/{slug}.html">{title}</a> <span class="hint">{brand or "Accounts"}</span></li>' for slug, title, brand, _, _ in PAGES)
    body = f'<h1 class="title">Accounts pages</h1>\n<p class="lede">Static design for T2.</p>\n<section class="panel"><ul class="steps">\n{links}\n</ul></section>'
    return render("Pages", None, "auth", body)


def frame(slug, scheme, wide=False):
    size = "frame-wide" if wide else "frame"
    folder = "dark/" if scheme == "dark" else ""
    return f'<figure class="{size}"><iframe src="/design/{folder}{slug}.html" title="{slug} ({scheme})" inert></iframe><figcaption><a href="/design/{folder}{slug}.html">{slug}</a> · {scheme}</figcaption></figure>'


def review():
    brands = ["sign-in", "sign-in-daibx", "sign-in-study-aid", "sign-in-savings-tracker"]
    sign_in = "\n".join(frame(s, scheme) for s in brands for scheme in ("light", "dark"))
    others = "\n".join(frame(slug, "light") for slug, _, _, kind, _ in PAGES if slug not in brands and kind == "auth")
    account = frame("account", "light", wide=True) + frame("account", "dark", wide=True)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Accounts · T2 review</title>
<link rel="stylesheet" href="/assets/accounts.css">
<link rel="stylesheet" href="/design/review.css">
</head>
<body>
<main class="review">
<h1 class="title">Accounts pages for review</h1>
<p class="lede">The sign-in page in all four brandings, light and dark, then every other page once.</p>
<h2>Sign in</h2>
<div class="sheet">
{sign_in}
</div>
<h2>Every other page</h2>
<div class="sheet">
{others}
</div>
<h2>Account</h2>
<div class="sheet">
{account}
</div>
</main>
</body>
</html>
"""


def main():
    for slug, title, brand, kind, body in PAGES:
        (HERE / f"{slug}.html").write_text(render(title, brand, kind, body))
    (HERE / "index.html").write_text(index())
    (HERE / "dark").mkdir(exist_ok=True)
    for slug, title, brand, kind, body in PAGES:
        (HERE / "dark" / f"{slug}.html").write_text(render(title, brand, kind, body, dark=True))
    (HERE / "review.html").write_text(review())


if __name__ == "__main__":
    main()
