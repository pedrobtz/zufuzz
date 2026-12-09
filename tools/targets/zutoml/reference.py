"""The reference oracle of design 14: Python's tomllib against zutoml.

Replays every document of a corpus through tomllib (TOML 1.0.0) and through
zutoml read as TOML 1.0.0 (tagged.R, run here with Rscript), and compares:

- acceptance: tomllib accepts exactly the documents zutoml accepts;
- values: for a document both accept, the same tree in toml-test's tagged
  form, every scalar with the same TOML type and the same value.

A disagreement is a finding unless its category is in DEVIATIONS, each with
the reason it is not one. Exits 1 on any other disagreement, and 2 when the
replay itself could not run (zutoml's side failed), so that a broken replay
is never read as a caught defect.

    python3 -I tools/targets/zutoml/reference.py [--report out.json] PATH...

PATH is a file or a directory of documents (an AFL++ queue, the seeds).

    python3 -I tools/targets/zutoml/reference.py --self-test TOML_TEST_DIR

checks this script's own reading of tomllib against toml-test's expected
tagged JSON, for every valid TOML 1.0.0 case: the oracle's oracle.

Needs Python >= 3.11 (tomllib); run it with -I so nothing on the corpus side
can shadow a module.
"""

import argparse
import datetime
import json
import math
import os
import re
import subprocess
import sys
import tempfile

if sys.version_info < (3, 11):
    sys.exit("reference.py needs Python >= 3.11 for tomllib")
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))

# Disagreements that are not findings, by category, with the reason. A
# category is listed only once it is understood; anything else fails.
DEVIATIONS = {
    "unrepresentable": (
        "valid TOML that R cannot hold: a string or key holding U+0000, or a "
        "float beyond a double (zutoml design 6.4). zutoml accepts it in "
        "toml_validate() and refuses it in toml_parse() with "
        "zutoml_unrepresentable, so there is no value to compare."
    ),
    "zutoml-limit": (
        "zutoml refuses the document at one of its limits (max_depth 128 and "
        "the others, zutoml design 11): a resource policy, not a reading of "
        "TOML."
    ),
    "tomllib-recursion": (
        "tomllib recurses once per nesting level and stops at Python's "
        "recursion limit with RecursionError, not TOMLDecodeError: a limit of "
        "the reference, not a reading of TOML."
    ),
}

ZUTOML_LIMIT_KINDS = {"size_limit", "depth_limit", "item_limit", "string_limit"}


# --- tomllib's reading, in toml-test's tagged form -------------------------


def fmt_frac(us):
    return "" if us == 0 else "." + ("%06d" % us)


def tag(v):
    """tomllib's value as the tagged tree tagged.R writes."""
    if isinstance(v, dict):
        return {"keys": list(v.keys()), "values": [tag(x) for x in v.values()]}
    if isinstance(v, list):
        return {"array": [tag(x) for x in v]}
    if isinstance(v, bool):
        return {"type": "bool", "value": "true" if v else "false"}
    if isinstance(v, int):
        return {"type": "integer", "value": str(v)}
    if isinstance(v, float):
        if math.isnan(v):
            text = "nan"
        elif math.isinf(v):
            text = "inf" if v > 0 else "-inf"
        else:
            text = repr(v)
        return {"type": "float", "value": text}
    if isinstance(v, str):
        return {"type": "string", "value": v}
    if isinstance(v, datetime.datetime):
        if v.tzinfo is None:
            return {"type": "datetime-local", "value": v.isoformat()}
        return {"type": "datetime", "value": v.isoformat()}
    if isinstance(v, datetime.date):
        return {"type": "date-local", "value": v.isoformat()}
    if isinstance(v, datetime.time):
        return {"type": "time-local", "value": v.isoformat()}
    raise TypeError("tomllib returned a %s" % type(v).__name__)


# --- comparing two scalars by value ----------------------------------------

DT = re.compile(
    r"^(?:(\d{4})-(\d{2})-(\d{2}))?[Tt ]?"
    r"(?:(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?)?"
    r"([Zz]|[+-]\d{2}:\d{2})?$"
)


def dt_parts(text):
    """A date-time's fields, the fraction truncated to microseconds as TOML
    allows and tomllib does, the offset in minutes (None when local)."""
    m = DT.match(text)
    if not m:
        raise ValueError("not a date-time: %r" % text)
    y, mo, d, h, mi, s, frac, off = m.groups()
    us = int((frac or "")[:6].ljust(6, "0")) if frac else 0
    if off is None:
        offset = None
    elif off in ("Z", "z"):
        offset = 0
    else:
        sign = -1 if off[0] == "-" else 1
        offset = sign * (int(off[1:3]) * 60 + int(off[4:6]))
    num = lambda x: None if x is None else int(x)  # noqa: E731
    return (num(y), num(mo), num(d), num(h), num(mi), num(s or ("0" if h else None)), us, offset)


def same_scalar(a, b):
    if a["type"] != b["type"]:
        return False
    t, x, y = a["type"], a["value"], b["value"]
    if t == "integer":
        return int(x) == int(y)
    if t == "float":
        fx, fy = float(x), float(y)
        if math.isnan(fx) or math.isnan(fy):
            return math.isnan(fx) and math.isnan(fy)
        return fx == fy and math.copysign(1, fx) == math.copysign(1, fy)
    if t in ("datetime", "datetime-local", "date-local", "time-local"):
        return dt_parts(x) == dt_parts(y)
    return x == y


def diff(a, b, path="$"):
    """The first path where two tagged trees differ, or None."""
    if "keys" in a or "keys" in b:
        if not ("keys" in a and "keys" in b):
            return path + " (table against a non-table)"
        ma = dict(zip(a["keys"], a["values"]))
        mb = dict(zip(b["keys"], b["values"]))
        if len(ma) != len(a["keys"]) or len(mb) != len(b["keys"]):
            return path + " (a key repeats)"
        if set(ma) != set(mb):
            return path + " (keys %r against %r)" % (
                sorted(set(ma) - set(mb)),
                sorted(set(mb) - set(ma)),
            )
        for k in a["keys"]:
            d = diff(ma[k], mb[k], "%s.%s" % (path, json.dumps(k, ensure_ascii=False)))
            if d:
                return d
        return None
    if "array" in a or "array" in b:
        if not ("array" in a and "array" in b):
            return path + " (array against a non-array)"
        if len(a["array"]) != len(b["array"]):
            return path + " (%d elements against %d)" % (len(a["array"]), len(b["array"]))
        for i, (x, y) in enumerate(zip(a["array"], b["array"])):
            d = diff(x, y, "%s[%d]" % (path, i))
            if d:
                return d
        return None
    if not same_scalar(a, b):
        return "%s (%s %r against %s %r)" % (path, a["type"], a["value"], b["type"], b["value"])
    return None


# --- the replay -------------------------------------------------------------


def tomllib_read(data):
    """("accept", value) | ("refuse", reason) | ("recursion", None)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ("refuse", "invalid UTF-8")
    try:
        return ("accept", tomllib.loads(text))
    except tomllib.TOMLDecodeError as e:
        return ("refuse", str(e))
    except RecursionError:
        return ("recursion", None)


def zutoml_read(paths, rscript):
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "zutoml.json")
        env = dict(os.environ)
        # A zutoml built with ASan loads only into an R that has the runtime
        # preloaded; this process stays unsanitized.
        preload = os.environ.get("ZUTOML_ASAN_RUNTIME")
        if preload:
            env["LD_PRELOAD"] = preload
            env.setdefault("ASAN_OPTIONS", "detect_leaks=0:alloc_dealloc_mismatch=0")
        subprocess.run(
            [rscript, "--vanilla", os.path.join(HERE, "tagged.R"), out] + paths,
            check=True,
            env=env,
        )
        with open(out, encoding="utf-8") as f:
            return json.load(f)


def classify(z, data):
    """None when tomllib and zutoml agree, else (category, detail)."""
    ref, value = tomllib_read(data)
    if ref == "recursion":
        return ("tomllib-recursion", "RecursionError")
    if z["status"] == "refuse" and z.get("kind") in ZUTOML_LIMIT_KINDS:
        return None if ref == "refuse" else ("zutoml-limit", z["kind"])
    if z["status"] == "unrepresentable":
        if ref == "accept":
            return ("unrepresentable", z.get("kind"))
        return ("acceptance", "zutoml: valid (%s); tomllib: %s" % (z.get("kind"), value))
    if z["status"] == "refuse":
        if ref == "refuse":
            return None
        return ("acceptance", "zutoml refuses (%s); tomllib accepts" % z.get("kind"))
    if ref == "refuse":
        return ("acceptance", "zutoml accepts; tomllib refuses: %s" % value)
    d = diff(z["value"], tag(value))
    return None if d is None else ("value", d)


def replay(paths, rscript, report):
    records = zutoml_read(paths, rscript)
    counts = {"documents": 0, "accepted": 0, "agree": 0}
    # AFL's queue starts as a copy of the seeds: each document once.
    seen = set()
    by_category = {}
    failures = []
    for z in records:
        with open(z["file"], "rb") as f:
            data = f.read()
        if data in seen:
            continue
        seen.add(data)
        counts["documents"] += 1
        counts["accepted"] += z["status"] == "accept"
        c = classify(z, data)
        if c is None:
            counts["agree"] += 1
            continue
        category, detail = c
        by_category[category] = by_category.get(category, 0) + 1
        entry = {"file": z["file"], "category": category, "detail": detail}
        if category not in DEVIATIONS:
            failures.append(entry)
            print("DISAGREE %s: %s: %s" % (category, z["file"], detail))
        else:
            print("deviation %s: %s: %s" % (category, z["file"], detail))
    summary = {
        "python": sys.version.split()[0],
        "counts": counts,
        "categories": by_category,
        "deviation_reasons": {k: DEVIATIONS[k] for k in by_category if k in DEVIATIONS},
        "failures": failures,
    }
    if report:
        with open(report, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
    print(
        "reference: %d documents, %d accepted by zutoml, %d agree, categories %s, "
        "%d disagreements" % (
            counts["documents"],
            counts["accepted"],
            counts["agree"],
            json.dumps(by_category, sort_keys=True),
            len(failures),
        )
    )
    return 1 if failures else 0


# --- the self-test against toml-test's own answers --------------------------


def from_toml_test(v):
    """toml-test's expected JSON in tagged.R's form."""
    if isinstance(v, list):
        return {"array": [from_toml_test(x) for x in v]}
    if set(v) == {"type", "value"} and isinstance(v["value"], str):
        return {"type": v["type"], "value": v["value"]}
    return {"keys": list(v.keys()), "values": [from_toml_test(x) for x in v.values()]}


def self_test(root):
    manifest = os.path.join(root, "manifest.tsv")
    cases = []
    with open(manifest, encoding="utf-8") as f:
        next(f)
        for line in f:
            path, versions, _ = line.rstrip("\n").split("\t")
            if path.startswith("valid/") and path.endswith(".toml") and "1.0.0" in versions.split(";"):
                cases.append(path)
    bad = 0
    for path in cases:
        with open(os.path.join(root, path), "rb") as f:
            ref, value = tomllib_read(f.read())
        with open(os.path.join(root, path[:-5] + ".json"), encoding="utf-8") as f:
            expected = from_toml_test(json.load(f))
        if ref != "accept":
            print("SELF-TEST tomllib refuses %s: %s" % (path, value))
            bad += 1
            continue
        d = diff(tag(value), expected)
        if d:
            print("SELF-TEST %s: %s" % (path, d))
            bad += 1
    print("self-test: %d valid TOML 1.0.0 cases, %d differ from toml-test" % (len(cases), bad))
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--report", help="write the summary as JSON here")
    ap.add_argument("--rscript", default=os.environ.get("RSCRIPT", "Rscript"))
    ap.add_argument("--self-test", metavar="TOML_TEST_DIR")
    a = ap.parse_args()
    if a.self_test:
        return self_test(a.self_test)
    if not a.paths:
        ap.error("no corpus given")
    try:
        return replay(a.paths, a.rscript, a.report)
    except (subprocess.CalledProcessError, OSError, ValueError) as e:
        print("reference: the replay did not run: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
