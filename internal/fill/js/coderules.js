
  function acOf(el) { return (el.getAttribute("autocomplete") || "").toLowerCase(); }
  function hasCodeHint(el) { return acOf(el).indexOf("one-time-code") >= 0; }
  function numericHint(el) { return el.inputMode === "numeric" || el.type === "tel" || el.type === "number" || /\d|0-9/.test(el.pattern || ""); }
  function textLike(el) { return el.type === "text" || el.type === "tel" || el.type === "number"; }
  // a name or id is cut into tokens at anything but a letter or digit and at a change of case (otpCode -> otp, code); letter/digit is no boundary (2fa)
  function nameTokens(text) {
    return text.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  }
  // a name or id that says another kind of code (backup, sms, ...): never the one-time code, by any rule
  function excludedName(el) {
    return [el.getAttribute("name"), el.getAttribute("id")].some(function (a) {
      var joined = nameTokens(a || "").join("");
      return ["backup", "recovery", "sms", "email", "mail", "phone", "tel", "postal", "zip", "promo", "coupon", "captcha"].some(function (w) { return joined.indexOf(w) >= 0; });
    });
  }
  // "strong": a name that says one-time code; "weak": code, passcode, token, pin; "": neither, or an excluded kind of code (backup, sms, ...)
  function nameClass(el) {
    if (excludedName(el)) return "";
    var strong = false, weak = false, attrs = [el.getAttribute("name"), el.getAttribute("id")];
    for (var i = 0; i < attrs.length; i++) {
      var tokens = nameTokens(attrs[i] || ""), joined = tokens.join("");
      var has = function (list) { return list.some(function (w) { return tokens.indexOf(w) >= 0; }); };
      var inside = function (list) { return list.some(function (w) { return joined.indexOf(w) >= 0; }); };
      if (has(["otp", "totp", "2fa", "tfa", "mfa", "twofa"]) ||
          inside(["onetimecode", "twofactor", "twofa", "authcode", "verificationcode", "otpcode", "otpattempt"])) strong = true;
      else if (has(["code", "passcode", "token", "pin"])) weak = true;
    }
    return strong ? "strong" : weak ? "weak" : "";
  }
  function lengthOk(el) { return el.maxLength === -1 || (el.maxLength >= 4 && el.maxLength <= 10); }
  // a masked field that names itself a one-time code is the code and never the account password
  function maskedCode(el) { return el.type === "password" && !hasCodeHint(el) && nameClass(el) === "strong"; }
  // what one field must look like for each rule: a short numeric field, a code name (strong, or weak: no numeric hint needed), a single-digit box
  function shortCode(el) { return textLike(el) && (hasCodeHint(el) || !excludedName(el)) && el.maxLength >= 4 && el.maxLength <= 10 && numericHint(el); }
  function namedCode(el) { return lengthOk(el) && (maskedCode(el) || (textLike(el) && nameClass(el) !== "")); }
  function boxMember(el) {
    var coded = hasCodeHint(el);
    return (textLike(el) || (coded && el.type === "password")) && (el.maxLength === 1 || el.maxLength === -1) && (coded || numericHint(el));
  }
