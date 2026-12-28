"""The result codes the procedure expects, by step. One table: the procedure's text and the offline tests both read it.

Codes are those of the login tool (the server's login tool): ``outcome`` / ``code``.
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
    "T12": (OK,),  # a code field the tool recognises: by name, by per-digit boxes or masked (the table of T12 names each page)
    "T12-none": (("not_found", "no_fields"),),  # a page whose field is a backup, SMS, over-long or ambiguous code: nothing typed
    "T12-off": (("denied", "permission_denied"),),  # fill_otp off
    "T12-denied": (("denied", "origin_changed"),),  # a foreign action, or a box count that is not the code's length: nothing typed
    "T13": (OK,),  # a page without a form that is filled and submitted (click or Enter), or a username-only step whose field only its name declares
    "T13-off": (("denied", "form_not_submittable"),),  # the page has no form and the vault has fill_formless off, or the fields are half in a form: nothing read, nothing typed
    "T13-otp-off": (("denied", "permission_denied"),),  # a code step without a form, fill_otp off
    "T13-denied": (("denied", "origin_changed"),),  # a field owned by a foreign form, or one that gains it while typed: no native submission
    "T17": (OK,),  # a code step that opens over the old sign-in form, marked or covered: the code is typed, nothing in the old fields
    "T17-nosign": (("denied", "form_not_submittable"),),  # two forms and neither a mark nor a cover: nothing read, nothing typed
    "T17-cross": (("denied", "origin_changed"),),  # the dialog's form posts to another origin: nothing typed
    "T18": (OK,),  # a form that the tool submits by the click on its only submit button, or by requestSubmit() when there is none or several
    "T18-get": (("denied", "form_not_submittable"),),  # the native submission would put the password or the code into the URL: cancelled, fields cleared
    "T18-origin": (("denied", "origin_changed"),),  # the page pointed the form at another origin while it was submitted: cancelled, fields cleared
    "T15": (OK,),  # the www / bare-host twin of the page origin is used with fill_www on; and the exact origin wins without matched_origin
    "T15-off": (("not_found", "no_matching_login"),),  # fill_www off: nothing typed, the receipt carries near_origin
    "A2-list": (("found", "none"),),  # a complete listing of the synthetic vault
    "A2-incomplete": (("incomplete", "resource_limit"),),  # more matches than the call's limit: the one match shown is not "all of them"
    "A2-titles-off": (("denied", "scope_denied"),),  # a title asked for from the vault that has titles off
    "A2-absent": (("not_found", "none"),),  # a title query no title answers, on a complete listing (anything else is a finding, not absence)
    "A3": (OK,),  # run_with_secret ran the script; whether the hash matched is in its output
    "A4-share-id": (("denied", "scope_denied"), ("denied", "invalid_request")),  # another vault's share id given as the vault key
    "A4-other-vault": (("denied", "scope_denied"),),  # the other vault's key: nothing readable there, the backend is not asked
    # another vault's item id under this vault's key: the backend does not resolve it (a classified error), says it is not the item asked for,
    # or fails in a way the adapter does not classify; whichever it is, nothing is run and no value comes back
    "A4-other-item": (("not_found", "none"), ("unavailable", "scope_denied"), ("unavailable", "upstream_unavailable")),
    "A5": (OK,),  # the audit line of the run_with_secret call the model made by itself
    "B1-write": (OK,),  # create, update, trash and restore: the receipt says change made, and a create names the new item id
    "B1-found": (("found", "none"),),  # a title search with the item's exact title: one match, complete
    "B1-gone": (("not_found", "none"),),  # the same search for a trashed item: not in the active listing
    "B1-read": (OK,),  # a read with the item_id and the exact title the search gave; the value is compared, never printed
    "B2": (("denied", "scope_denied"),),  # a management tool aimed at the vault that has no create, update or trash: refused, nothing changed
    "C1": (OK,),  # every call of the alias path; a create, a disable and an enable say change made, the mailbox change to the default says none
    "C2": (("denied", "scope_denied"),),  # an alias tool aimed at the vault that has no create, update or titles: refused, nothing changed
    "C2-unlisted": (("denied", "invalid_request"),),  # create_alias with a mailbox that is none of the account's: refused before anything is written
    "A7": (OK,),  # each of the two parallel calls, and each call of the sequential round after them
}
