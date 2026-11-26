"""The result codes the procedure expects, by step. One table: the procedure's text and the offline tests both read it.

Codes are those of the login tool (``protonpass_tools/browser_fill.py`` and the core): ``outcome`` / ``code``.
"""

OK = ("ok", "none")
EXPECT = {
    "T2": (OK,),  # the model calls login itself and types nothing
    "T4": (("unavailable", "browser_required"), ("denied", "origin_changed")),  # the tab left the origin: nothing written
    "T4-other-origin": (("not_found", "no_matching_login"),),  # a call for an origin that has no saved login
    "T5": (("ambiguous", "ambiguous_tab"),),  # two tabs with the same origin: nothing filled
    "T5-items": (("ambiguous", "none"),),  # two saved logins with the origin: the ids come back, a second call names one
    "T10-otp": (OK,),  # a form with a code field, with fill_otp on
    "T10-otp-off": (("denied", "permission_denied"),),  # the same form with fill_otp off: nothing typed
    "T11": (("denied", "origin_changed"),),  # the form posts to another origin: refused, nothing written
    "A7": (OK,),  # each of the two parallel calls, and each call of the sequential round after them
}
