"""Subset Sigma untuk process_creation: contains/startswith/endswith/all, wildcard, dan condition and/or/not/of."""
import re, fnmatch

FIELDS = {"Image": "image_path", "ParentImage": "parent_path", "CommandLine": "command_line",
          "ParentCommandLine": "parent_command_line", "OriginalFileName": "original_name", "User": "user"}

def check_field(key, want, event):
    name, *mods = key.split("|")
    if name not in FIELDS or set(mods) - {"contains", "startswith", "endswith", "all"}:
        raise ValueError("field/modifier belum didukung: " + key)
    value = str(event.get(FIELDS[name]) or "").lower()
    def hit(w):
        w = str(w).lower()
        pattern = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in w)
        if "contains" in mods: return re.search(pattern, value, re.S) is not None
        if "startswith" in mods: return re.match(pattern, value, re.S) is not None
        if "endswith" in mods: return re.search(pattern + r"\Z", value, re.S) is not None
        return re.fullmatch(pattern, value, re.S) is not None
    results = [hit(w) for w in (want if isinstance(want, list) else [want])]
    return all(results) if "all" in mods else any(results)

def selection(sel, event):
    if isinstance(sel, list): return any([selection(s, event) for s in sel])
    if not isinstance(sel, dict) or not sel: raise ValueError("selection keyword belum didukung")
    return all([check_field(k, v, event) for k, v in sel.items()])

def matches(detection, event):
    values = {k: selection(v, event) for k, v in detection.items() if k != "condition"}
    tokens = re.findall(r"\(|\)|[\w*]+", str(detection["condition"]))
    if "".join(tokens) != re.sub(r"\s", "", str(detection["condition"])): raise ValueError("condition belum didukung")
    def take(): return tokens.pop(0)
    def atom():
        t = take()
        if t == "not": return not atom()
        if t == "(":
            v = expr_or(); take(); return v
        if t in ("1", "all") and tokens[:1] == ["of"]:
            take(); pat = take()
            got = [v for k, v in values.items() if pat == "them" or fnmatch.fnmatch(k, pat)]
            if not got: raise ValueError("selection tidak ada: " + pat)
            return any(got) if t == "1" else all(got)
        return values[t]
    def expr_and():
        v = atom()
        while tokens[:1] == ["and"]: take(); v = atom() and v
        return v
    def expr_or():
        v = expr_and()
        while tokens[:1] == ["or"]: take(); v = expr_and() or v
        return v
    result = expr_or()
    if tokens: raise ValueError("condition belum didukung")
    return result
