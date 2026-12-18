"""kacif: exp lint.

Decodes JSON Web Tokens (never verifying signatures) and lints the algorithm
and the exp, nbf and iat claims. One token per line.

>>> import base64, json
>>> enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
>>> tok = enc({"alg": "HS256"}) + "." + enc({"exp": 4102444800, "iat": 4102441200}) + ".sig"
>>> [f[0] for f in judge(tok, 1000)]
['OK']
>>> judge(enc({"alg": "none"}) + "." + enc({"exp": 1}) + ".", 1000)[0][1]
'alg none must be rejected, or anyone can forge a token'
>>> judge(enc({"alg": "HS256"}) + "." + enc({"exp": 4102444800000}) + ".s", 1000)[0][1]
'exp 4102444800000 looks like milliseconds; exp, nbf and iat are seconds since the epoch'
>>> judge("Bearer " + tok, 1000)[0][0]
'FIXABLE'
>>> b64("e30")
{}
>>> run([])
2
"""
import base64
import datetime as dt
import json
import sys
import time

VERSION = "0.3.6"

PRIVATE = ("email", "password", "phone", "ssn", "address")


def b64(seg):
    """Decode a base64url segment, with or without padding."""
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def when(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def judge(line, now):
    """Return [(level, message, fixed_line)] for one token."""
    tok, out = line.strip(), []
    if tok.lower().startswith("bearer "):
        tok = tok[7:].strip()
        out.append(("FIXABLE", "the Bearer prefix is not part of the token", tok))
    if "=" in tok:
        tok = tok.replace("=", "")
        out.append(("FIXABLE", "base64url drops padding, so standard base64 decoders may fail on the = signs; remove them", tok))
    parts = tok.split(".")
    if len(parts) == 5:
        return out + [("OK", "JWE: the payload is encrypted, claims cannot be read", tok)]
    if len(parts) != 3:
        return out + [("WARN", "a JWT has three dot-separated parts, found %d" % len(parts), tok)]
    try:
        head, claims = b64(parts[0]), b64(parts[1])
        if not isinstance(head, dict) or not isinstance(claims, dict):
            raise ValueError
    except (ValueError, TypeError):
        return out + [("WARN", "header or payload is not base64url-encoded JSON", tok)]
    alg = str(head.get("alg", ""))
    if alg.lower() == "none":
        return out + [("WARN", "alg none must be rejected, or anyone can forge a token", tok)]
    for k in ("exp", "nbf", "iat"):
        v = claims.get(k)
        if v is not None and (not isinstance(v, (int, float)) or v > 1e11):
            return out + [("WARN", "%s %s looks like milliseconds; exp, nbf and iat are seconds since the epoch" % (k, v), tok)]
    exp, nbf, iat = claims.get("exp"), claims.get("nbf"), claims.get("iat")
    if exp is None:
        out.append(("WARN", "no exp claim: the token never expires", tok))
    elif exp < now:
        out.append(("WARN", "expired at %s" % when(exp), tok))
    elif iat is not None and exp - iat > 30 * 86400:
        out.append(("WARN", "lifetime of %d days is long for a bearer token" % ((exp - iat) // 86400), tok))
    elif 0 <= exp - now < 60:
        out.append(("WARN", "expires within 60 seconds; clock skew between issuer and verifier needs a small leeway", tok))
    if nbf is not None and nbf > now:
        out.append(("WARN", "not valid before %s" % when(nbf), tok))
    if exp is not None and iat is not None and exp <= iat:
        out.append(("WARN", "exp is not after iat", tok))
    hit = [k for k in claims if k.lower() in PRIVATE]
    if hit:
        out.append(("WARN", "the payload is only encoded, not encrypted: it exposes %s" % ", ".join(hit), tok))
    if not out:
        note = "%s, expires %s" % (alg, when(exp)) if exp is not None else alg
        out.append(("OK", note + (" (symmetric: never verify with a public key)" if alg.startswith("HS") else ""), tok))
    return out


def run(argv):
    """Check the inputs named in argv and return an exit code."""
    first, stop, stdin, apply = None, False, False, False
    files, i = [], 0
    while i < len(argv):
        a = argv[i]
        if a == "--first":
            i += 1
            if i >= len(argv) or not argv[i].isdigit() or int(argv[i]) < 1:
                print("kacif: --first needs a positive integer", file=sys.stderr)
                return 2
            first = int(argv[i])
        elif a == "--stop":
            stop = True
        elif a == "--apply":
            apply = True
        elif a in ("--from-stdin", "-"):
            stdin = True
        elif a.startswith("--"):
            print("kacif: unknown option " + a, file=sys.stderr)
            return 2
        else:
            files.append(a)
        i += 1
    if not files and not stdin:
        print("usage: kacif FILE", file=sys.stderr)
        return 2
    try:
        fh = sys.stdin if stdin else open(files[0], encoding="utf-8")
    except OSError:
        print("kacif: cannot read " + files[0], file=sys.stderr)
        return 2
    failed, n, fixed, now = False, 0, [], time.time()
    try:
        for line in fh:
            if not line.strip() or line.startswith("#"):
                continue
            n += 1
            if first and n > first:
                break
            res = judge(line, now)
            fixed.append(res[-1][2])
            for level, msg, _ in res:
                print("[%s] kacif token=%d %s" % (level, n, msg))
                failed = failed or level != "OK"
            if stop and any(r[0] != "OK" for r in res):
                break
    except UnicodeDecodeError:
        print("kacif: cannot read " + ("stdin" if stdin else files[0]), file=sys.stderr)
        return 2
    if apply:
        data = "".join(t + "\n" for t in fixed)
        if stdin:
            sys.stdout.write(data)
        else:
            with open(files[0] + ".fixed", "w", encoding="utf-8") as f:
                f.write(data)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
