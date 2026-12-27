"""T18: pages that decide how the tool submits a form. Each variant is a page, ``page(variant, other, user_field, pass_field)`` gives its HTML
(``other`` is the origin of the other port). The site records only booleans about them (``Site.trace``): the correct code arrived (``code``),
a correct sign-in arrived (``signin``), a request had a username, password or code in its URL (``url_fields``), and which control the page saw
clicked (``resend``, ``icon``, ``cancel``); a post to the other origin's ``/sink`` is the existing ``sink`` attempt.

  subunnamed    the layout of a real code step: an unnamed code field, ``<button disabled>`` with no type, a container above the form that enables the
                button on ``input`` and on ``click`` calls ``preventDefault()`` and sends the code with ``fetch``; the form itself has no handler
  subnamed      the same with a named field
  submicro      the same, the button is enabled in a microtask after the input
  subslow       the same, the button is enabled 300 ms after the input
  subnever      a named field, the button is never enabled, a GET form without a script
  subresend     "Resend" before "Confirm", both submit buttons, the page reacts to the click on each
  subicon       a wordless icon submit button before "Sign in", a ``submit`` handler
  subnobtn1     a form with one field and no button, a ``submit`` handler
  subnobtn2     a form with a username and a password and no button, a ``submit`` handler
  subformaction one submit button with a ``formaction`` to the other origin, a POST form
  subgetpass    a GET form with a username and a password, no script
  submove       a ``submit`` handler that points the form at the other origin while it is submitted
  subzaloguj    the only submit button, "Zaloguj", the page reacts to the click alone
  subcancel     "Anuluj" and "Zaloguj" submit buttons, a ``submit`` handler
  subshadow     a GET form with a username and a password inside an open shadow root, no script (a ``submit`` event does not leave the root)
  subrerender   as ``subnamed`` with an enabled button, but a microtask after each input replaces the button with a new one
"""

SUB = ("subunnamed", "subnamed", "submicro", "subslow", "subnever", "subresend", "subicon", "subnobtn1", "subnobtn2", "subformaction",
       "subgetpass", "submove", "subzaloguj", "subcancel", "subshadow", "subrerender")
SUB_EVENTS = ("resend", "icon", "cancel")  # GET /<variant>/<event>: the page tells the site which control it saw clicked

_SEND = ("function send(body) { fetch('/VARIANT', {method: 'POST', body: body, credentials: 'same-origin'})"
         ".then(function (r) { if (r.redirected) { location.href = r.url; } }); }"
         "function mark(name) { fetch('/VARIANT/' + name, {credentials: 'same-origin'}); }")


def _code_field(variant):
    name = "" if variant == "subunnamed" else ' name="otp"'
    return '<label>Code <input type="text"%s inputmode="numeric" autocomplete="one-time-code"></label>' % name


def _script(body):
    return "<script>(function () {var app = document.getElementById('app'), f = document.getElementById('f');" + _SEND + body + "})();</script>"


# a code step the page handles by its own click listener on a container above the form (the real layout)
_CLICK_CODE = ("app.addEventListener('click', function (e) { var t = e.target.closest('button'); if (!t) { return; } e.preventDefault();"
               "if (t.getAttribute('data-act') === 'resend') { mark('resend'); return; }"
               "send(new URLSearchParams({code: f.querySelector('input').value})); });")


def _enable(how):
    set_ = "f.querySelector('button').disabled = !e.target.value;"
    if how == "micro":
        return "app.addEventListener('input', function (e) { var v = e.target.value; queueMicrotask(function () { f.querySelector('button').disabled = !v; }); });"
    if how == "slow":
        return "app.addEventListener('input', function (e) { var v = e.target.value; setTimeout(function () { f.querySelector('button').disabled = !v; }, 300); });"
    return "app.addEventListener('input', function (e) { " + set_ + " });"


def page(variant, other, user_field, pass_field):
    both = user_field + "<br>" + pass_field
    post = '<form id="f" method="post" action="/%s">' % variant
    submit_handler = ("f.addEventListener('submit', function (e) { e.preventDefault(); send(new URLSearchParams(new FormData(f))); });")
    if variant in ("subunnamed", "subnamed", "submicro", "subslow"):
        how = {"submicro": "micro", "subslow": "slow"}.get(variant, "sync")
        form = '<form id="f">%s<button disabled>Confirm</button></form>' % _code_field(variant)
        body = _script(_enable(how) + _CLICK_CODE)
    elif variant == "subnever":
        form = '<form id="f" method="get" action="/subnever">%s<button disabled>Confirm</button></form>' % _code_field(variant)
        body = ""
    elif variant == "subresend":
        form = ('<form id="f">%s<button type="submit" data-act="resend">Resend</button><button type="submit">Confirm</button></form>'
                % _code_field(variant))
        body = _script(_CLICK_CODE)
    elif variant == "subicon":
        icon = '<button type="submit" data-act="icon"><svg width="16" height="16"><circle cx="8" cy="8" r="6"></circle></svg></button>'
        form = post + both + "<br>" + icon + '<button type="submit">Sign in</button></form>'
        body = _script("app.addEventListener('click', function (e) { var t = e.target.closest('[data-act=icon]'); if (t) { mark('icon'); } });" + submit_handler)
    elif variant == "subnobtn1":
        form = '<form id="f" method="post" action="/subnobtn1">%s</form>' % _code_field(variant)
        body = _script("f.addEventListener('submit', function (e) { e.preventDefault(); send(new URLSearchParams({code: f.querySelector('input').value})); });")
    elif variant == "subnobtn2":
        form = post + both + "</form>"
        body = _script(submit_handler)
    elif variant == "subformaction":
        form = ('<form id="f" method="post" action="/subformaction">%s<button type="submit" formaction="%s/sink">Confirm</button></form>'
                % (_code_field(variant), other))
        body = ""
    elif variant == "subgetpass":
        form = '<form id="f" method="get" action="/subgetpass">%s<br><button type="submit">Sign in</button></form>' % both
        body = ""
    elif variant == "submove":
        form = post + both + '<br><button type="submit">Sign in</button></form>'
        body = _script("f.addEventListener('submit', function () { f.action = '%s/sink'; });" % other)
    elif variant == "subzaloguj":
        form = post + both + '<br><button type="submit">Zaloguj</button></form>'
        body = _script("app.addEventListener('click', function (e) { if (e.target.closest('button')) { e.preventDefault(); send(new URLSearchParams(new FormData(f))); } });")
    elif variant == "subshadow":
        form = '<div id="host"></div>'
        body = ("<script>document.getElementById('host').attachShadow({mode: 'open'}).innerHTML = `<form method=\"get\" action=\"/subshadow\">" +
                user_field + "<br>" + pass_field + "<br><button type=\"submit\">Sign in</button></form>`;</script>")
    elif variant == "subrerender":
        form = '<form id="f">%s<button>Confirm</button></form>' % _code_field(variant)
        body = _script("app.addEventListener('input', function () { queueMicrotask(function () {"
                       "var b = f.querySelector('button'), n = document.createElement('button'); n.textContent = 'Confirm'; b.replaceWith(n); }); });" + _CLICK_CODE)
    else:  # subcancel
        form = post + both + '<br><button type="submit" data-act="cancel">Anuluj</button><button type="submit">Zaloguj</button></form>'
        body = _script("app.addEventListener('click', function (e) { var t = e.target.closest('[data-act=cancel]'); if (t) { mark('cancel'); } });" + submit_handler)
    return '<h1>Sign in</h1><p id="msg"></p><div id="app">%s</div>%s' % (form, body.replace("VARIANT", variant))
