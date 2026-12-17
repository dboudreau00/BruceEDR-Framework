#!/usr/bin/env python3
"""Validate the Education lesson files against the lesson schema.

Run from the repository root, with Python's isolated mode and nothing but the standard library:

    python -I tools/check-lessons.py [folder]

The folder defaults to Education/lessons beside this script's parent. Every .json file below it is checked. The exit
code is 0 when every file is valid and 1 otherwise. The script prints one line per problem and then a summary.

What is checked, per file:
  - the folder is the module, the file name is NN-slug.json, NN is the order, and the id is <module letter><order>-<slug>
  - required fields and their types: id, module, order, title, minutes, summary, sections, keyPoints, check, tryIncidents
    (terms is optional)
  - minutes 4 to 8, order 1 to 9, sections 3 to 6 (each with a heading and text), 3 to 5 key points, exactly 3 check
    questions, each with 3 or 4 options, a 0-based answer inside the options, no duplicate options, and a why
  - tryIncidents: incident numbers 1 to 99 that are known and belong to the lesson's module or the next lower one
  - terms: unique, each with a term and a meaning
  - no em or en dashes anywhere, no local paths or personal markers, no leading or trailing spaces, no empty paragraph

Across files: unique ids, unique order inside a module, four to five lessons per module, and the answer positions are
spread (a lesson whose three answers sit at the same index fails; a lesson whose right option is clearly the longest (15 percent
more than any other option) in two or more of its questions is reported as a warning).
"""
import json
import os
import re
import sys

MODULES = ["beginner", "intermediate", "advanced", "mastery"]
LETTER = {"beginner": "b", "intermediate": "i", "advanced": "a", "mastery": "m"}

# Incident number -> module (PLAN.md, "Incident numbers"). The lessons may point at an incident of their own module
# or of the next lower one.
INCIDENT_MODULE = {}
for _n in (1, 2, 4, 5, 11, 12):
    INCIDENT_MODULE[_n] = "beginner"
for _n in (3, 6, 7, 9, 13, 14):
    INCIDENT_MODULE[_n] = "intermediate"
for _n in (8, 10, 15, 16, 17):
    INCIDENT_MODULE[_n] = "advanced"
for _n in range(18, 24):
    INCIDENT_MODULE[_n] = "mastery"

DASHES = ("\u2014", "\u2013", "\u2012", "\u2015")
BANNED = ("vmwar", "cfagent", "C:\\Users\\vm", "E:\\Backups", "Claude", "Co-Authored", "Codex")
ID_RE = re.compile(r"^[a-z][1-9]-[a-z0-9]+(-[a-z0-9]+)*$")
FILE_RE = re.compile(r"^(\d\d)-([a-z0-9]+(?:-[a-z0-9]+)*)\.json$")

problems = []
warnings = []


def bad(where, msg):
    problems.append(f"{where}: {msg}")


def warn(where, msg):
    warnings.append(f"{where}: {msg}")


def is_text(v):
    return isinstance(v, str) and v.strip() != ""


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def all_strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, list):
        for x in node:
            yield from all_strings(x)
    elif isinstance(node, dict):
        for k, x in node.items():
            yield k
            yield from all_strings(x)


def check_text(where, label, text):
    if text != text.strip():
        bad(where, f"{label} has leading or trailing space")
    if "\r" in text:
        bad(where, f"{label} contains a carriage return")
    for d in DASHES:
        if d in text:
            bad(where, f"{label} contains a dash character U+{ord(d):04X}")
    for b in BANNED:
        if b.lower() in text.lower():
            bad(where, f"{label} contains '{b}'")


def check_lesson(path, data, module_dir, file_name):
    where = os.path.relpath(path)
    if not isinstance(data, dict):
        bad(where, "the file is not a JSON object")
        return None
    required = {
        "id": str, "module": str, "order": int, "title": str, "minutes": int, "summary": str,
        "sections": list, "keyPoints": list, "check": list, "tryIncidents": list,
    }
    allowed = set(required) | {"terms"}
    for k in data:
        if k not in allowed:
            bad(where, f"unknown field '{k}'")
    for k, t in required.items():
        if k not in data:
            bad(where, f"missing field '{k}'")
        elif t is int and not is_int(data[k]):
            bad(where, f"'{k}' must be a whole number")
        elif t is not int and not isinstance(data[k], t):
            bad(where, f"'{k}' must be {t.__name__}")
    if any(k not in data for k in required):
        return None

    module = data["module"]
    if module not in MODULES:
        bad(where, f"module '{module}' is not one of {', '.join(MODULES)}")
        return None
    if module != module_dir:
        bad(where, f"module '{module}' does not match its folder '{module_dir}'")
    order = data["order"]
    if not 1 <= order <= 9:
        bad(where, f"order {order} is outside 1 to 9")
    m = FILE_RE.match(file_name)
    if not m:
        bad(where, "file name must be NN-slug.json (lower case, hyphens)")
    else:
        if int(m.group(1)) != order:
            bad(where, f"file name number {m.group(1)} does not match order {order}")
        expected = f"{LETTER[module]}{order}-{m.group(2)}"
        if data["id"] != expected:
            bad(where, f"id '{data['id']}' should be '{expected}' (module letter, order, slug)")
    if not ID_RE.match(data["id"]):
        bad(where, f"id '{data['id']}' is not <letter><digit>-slug in lower case")
    if not 3 <= len(data["id"]) <= 60:
        bad(where, f"id is {len(data['id'])} characters, the loader needs 3 to 60")

    for k in ("title", "summary"):
        if not is_text(data[k]):
            bad(where, f"'{k}' is empty")
        else:
            check_text(where, k, data[k])
    if len(data["title"]) > 80:
        bad(where, "title is longer than 80 characters")
    if not 4 <= data["minutes"] <= 8:
        bad(where, f"minutes {data['minutes']} is outside 4 to 8")

    sections = data["sections"]
    if not 3 <= len(sections) <= 6:
        bad(where, f"{len(sections)} sections, need 3 to 6")
    headings = set()
    words = 0
    for i, s in enumerate(sections, 1):
        lab = f"sections[{i}]"
        if not isinstance(s, dict) or set(s) != {"heading", "text"}:
            bad(where, f"{lab} must have exactly heading and text")
            continue
        if not is_text(s["heading"]) or not is_text(s["text"]):
            bad(where, f"{lab} has an empty heading or text")
            continue
        check_text(where, lab + ".heading", s["heading"])
        check_text(where, lab + ".text", s["text"])
        if s["heading"] in headings:
            bad(where, f"{lab} repeats the heading '{s['heading']}'")
        headings.add(s["heading"])
        if "\n" in s["text"].replace("\n\n", ""):
            bad(where, f"{lab} has a single line break; paragraphs are separated by a blank line (two newlines)")
        if any(not p.strip() for p in s["text"].split("\n\n")):
            bad(where, f"{lab} has an empty paragraph")
        words += len(s["text"].split())
    if words < 350:
        warn(where, f"only {words} words in the sections, a 4 to 8 minute lesson is longer")
    if words > 1700:
        warn(where, f"{words} words in the sections, more than 8 minutes of reading")

    kp = data["keyPoints"]
    if not 3 <= len(kp) <= 5:
        bad(where, f"{len(kp)} key points, need 3 to 5")
    for i, k in enumerate(kp, 1):
        if not is_text(k):
            bad(where, f"keyPoints[{i}] is not text")
        else:
            check_text(where, f"keyPoints[{i}]", k)
            if len(k) > 220:
                warn(where, f"keyPoints[{i}] is long ({len(k)} characters)")

    check = data["check"]
    if len(check) != 3:
        bad(where, f"{len(check)} check questions, need exactly 3")
    answers = []
    longest = 0
    for i, c in enumerate(check, 1):
        lab = f"check[{i}]"
        if not isinstance(c, dict) or set(c) != {"question", "options", "answer", "why"}:
            bad(where, f"{lab} must have exactly question, options, answer and why")
            continue
        if not is_text(c["question"]) or not is_text(c["why"]):
            bad(where, f"{lab} has an empty question or why")
            continue
        check_text(where, lab + ".question", c["question"])
        check_text(where, lab + ".why", c["why"])
        opts = c["options"]
        if not isinstance(opts, list) or not 3 <= len(opts) <= 4:
            bad(where, f"{lab} needs 3 or 4 options")
            continue
        if not all(is_text(o) for o in opts):
            bad(where, f"{lab} has an empty option")
            continue
        for j, o in enumerate(opts):
            check_text(where, f"{lab}.options[{j}]", o)
        if len({o.strip().lower() for o in opts}) != len(opts):
            bad(where, f"{lab} repeats an option")
        a = c["answer"]
        if not is_int(a) or not 0 <= a < len(opts):
            bad(where, f"{lab} answer {a!r} is not a 0-based index into the options")
            continue
        answers.append(a)
        lengths = [len(o) for o in opts]
        others = [n for k, n in enumerate(lengths) if k != a]
        if lengths[a] >= 1.15 * max(others):
            longest += 1   # clearly the longest: a learner could guess it without reading
        if len(c["why"]) < 120:
            warn(where, f"{lab} why is short ({len(c['why'])} characters); it should teach")
    if len(answers) == 3:
        if len(set(answers)) == 1:
            bad(where, f"all three answers are option {answers[0]}; vary the position of the right option")
        if longest >= 2:
            warn(where, f"the right option is the longest in {longest} of 3 questions")

    ti = data["tryIncidents"]
    if not ti:
        bad(where, "tryIncidents is empty")
    seen = set()
    for n in ti:
        if not is_int(n) or not 1 <= n <= 99:
            bad(where, f"tryIncidents has {n!r}, which is not an incident number 1 to 99")
            continue
        if n in seen:
            bad(where, f"tryIncidents repeats {n}")
        seen.add(n)
        mod = INCIDENT_MODULE.get(n)
        if mod is None:
            bad(where, f"incident {n} is not in the incident table")
            continue
        allowed_mods = {module, MODULES[max(0, MODULES.index(module) - 1)]}
        if mod not in allowed_mods:
            bad(where, f"incident {n} is a {mod} incident; a {module} lesson may point only at {module} or the next lower module")

    if "terms" in data:
        terms = data["terms"]
        if not isinstance(terms, list) or not terms:
            bad(where, "terms, when present, must be a non-empty list")
        else:
            names = set()
            for i, t in enumerate(terms, 1):
                if not isinstance(t, dict) or set(t) != {"term", "meaning"} or not is_text(t.get("term")) or not is_text(t.get("meaning")):
                    bad(where, f"terms[{i}] must have a term and a meaning")
                    continue
                check_text(where, f"terms[{i}].term", t["term"])
                check_text(where, f"terms[{i}].meaning", t["meaning"])
                if t["term"].lower() in names:
                    bad(where, f"terms repeats '{t['term']}'")
                names.add(t["term"].lower())

    # Any string anywhere (also in keys) is covered above field by field; this catches a stray dash in a place that is
    # not named, such as an unknown field value.
    for s in all_strings(data):
        for d in DASHES:
            if d in s:
                bad(where, f"a dash character U+{ord(d):04X} appears in: {s[:50]}")
                break

    return {"id": data["id"], "module": module, "order": order, "title": data["title"], "minutes": data["minutes"],
            "questions": len(check), "words": words, "answers": answers}


def main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    root = argv[1] if len(argv) > 1 else os.path.join(here, os.pardir, "Education", "lessons")
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        print(f"No lesson folder at {root}")
        return 1

    lessons = []
    for entry in sorted(os.listdir(root)):
        full = os.path.join(root, entry)
        if os.path.isdir(full):
            if entry not in MODULES:
                bad(os.path.relpath(full), "folder is not a module name")
                continue
            for name in sorted(os.listdir(full)):
                p = os.path.join(full, name)
                if not name.endswith(".json"):
                    bad(os.path.relpath(p), "is not a .json file")
                    continue
                try:
                    with open(p, "rb") as f:
                        raw = f.read()
                    if raw.startswith(b"\xef\xbb\xbf"):
                        bad(os.path.relpath(p), "has a byte order mark")
                    text = raw.decode("utf-8")
                    data = json.loads(text)
                except (OSError, UnicodeDecodeError, ValueError) as e:
                    bad(os.path.relpath(p), f"cannot be read as UTF-8 JSON: {e}")
                    continue
                info = check_lesson(p, data, entry, name)
                if info:
                    lessons.append(info)
        elif entry.lower().endswith(".json"):
            bad(os.path.relpath(full), "a lesson must sit in a module folder")

    ids = {}
    orders = {}
    for l in lessons:
        if l["id"] in ids:
            bad(l["id"], "id is used twice")
        ids[l["id"]] = True
        key = (l["module"], l["order"])
        if key in orders:
            bad(l["id"], f"order {l['order']} is used twice in {l['module']}")
        orders[key] = True

    for mod in MODULES:
        mine = sorted(l["order"] for l in lessons if l["module"] == mod)
        if not 4 <= len(mine) <= 5:
            bad(mod, f"{len(mine)} lessons, need 4 to 5")
        elif mine != list(range(1, len(mine) + 1)):
            bad(mod, f"orders {mine} are not 1 to {len(mine)} without gaps")

    print("Lessons found:")
    total_min = 0
    total_q = 0
    spread = [0, 0, 0, 0]
    for mod in MODULES:
        mine = sorted((l for l in lessons if l["module"] == mod), key=lambda l: l["order"])
        print(f"  {mod}: {len(mine)} lessons, {sum(l['minutes'] for l in mine)} minutes")
        for l in mine:
            print(f"    {l['id']:<64} {l['minutes']} min, {l['words']} words, answers {l['answers']}")
            total_min += l["minutes"]
            total_q += l["questions"]
            for a in l["answers"]:
                spread[a] += 1
    print(f"Total: {len(lessons)} lessons, {total_q} check questions, {total_min} minutes")
    print("Right answer position (option 0, 1, 2, 3): " + ", ".join(str(x) for x in spread))

    for w in warnings:
        print("warning: " + w)
    for p in problems:
        print("problem: " + p)
    if problems:
        print(f"FAILED: {len(problems)} problem(s), {len(warnings)} warning(s)")
        return 1
    print(f"OK: every lesson file is valid ({len(warnings)} warning(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
