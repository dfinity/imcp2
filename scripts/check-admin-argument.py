#!/usr/bin/env python3
"""Refuses a Candid argument that names a field its method's type does not declare.

Usage: check-admin-argument.py <interface.did> <method> <candid argument>

Candid drops a record field the receiving type does not declare, and icp encodes a
textual argument with the canister's interface before sending it. So a misspelled
field (`authorised`), or a field nested in the wrong record
(`record { config = record { idle_timeout_secs = … } }` for admin_update_config),
vanishes unseen, and the call succeeds without doing what it says. This walks the
argument against the method's parameter types and lists every record field and
variant tag the types do not declare, with where it is, and every value past the
method's parameters, which Candid drops too. Quoted (`"name" = …`, unescaped by
Candid's rules) and numeric (hashed) labels count too. It also lists every type
annotation other than a primitive one (`5 : nat64`): Candid applies it before the
method's types, keeping only what its own type declares
(`(record { authorized = … } : record {})` sends the empty record), or nothing
(`: reserved`).

Messages quote the argument only on one line (escaped otherwise), but the
caller should still print them as untrusted text: in a GitHub Actions log, a
line that starts with `::` is a workflow command.

Exit status: 0 when every label is declared and no value is surplus; 1 otherwise
(the problems listed on stderr); 2 when the interface or the argument cannot be
read (nothing is checked, so the caller should refuse the call). Python 3.8+,
standard library only.
"""

import re
import sys

PRIMITIVES = {
    "nat", "nat8", "nat16", "nat32", "nat64", "int", "int8", "int16", "int32",
    "int64", "float32", "float64", "bool", "text", "null", "reserved", "empty",
    "principal", "blob",
}

TOKEN = re.compile(
    r"""
    (?P<ws>\s+|//[^\n]*)
  | (?P<string>"(?:[^"\\]|\\.)*")
  | (?P<arrow>->)
  | (?P<number>[+-]?(?:0x[0-9a-fA-F_]+|[0-9][0-9_]*(?:\.[0-9_]*)?(?:[eE][+-]?[0-9]+)?))
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<punct>[{}();:,=.])
    """,
    re.VERBOSE | re.DOTALL,
)


class ParseError(Exception):
    pass


def block_comment_end(text, pos):
    """The offset just past the block comment that starts at `pos`. Candid nests
    block comments: inside one, it reads `/*` and `*/` alone, from left to right,
    one character at a time when neither is there (`/* // */` ends at its `*/`,
    `/* //*/` opens a second comment, and `/* **/` ends)."""
    depth, pos = 1, pos + 2
    while depth:
        if pos >= len(text):
            raise ParseError("unclosed block comment")
        pair = text[pos:pos + 2]
        if pair == "/*":
            depth, pos = depth + 1, pos + 2
        elif pair == "*/":
            depth, pos = depth - 1, pos + 2
        else:
            pos += 1
    return pos


def tokenize(text):
    tokens, pos = [], 0
    while pos < len(text):
        if text.startswith("/*", pos):
            pos = block_comment_end(text, pos)
            continue
        m = TOKEN.match(text, pos)
        if not m:
            raise ParseError(f"unexpected character {text[pos]!r} at offset {pos}")
        pos = m.end()
        kind = m.lastgroup
        if kind != "ws":
            tokens.append((kind, m.group()))
    return tokens


class Tokens:
    def __init__(self, text):
        self.toks = tokenize(text)
        self.i = 0

    def peek(self, k=0):
        j = self.i + k
        return self.toks[j] if j < len(self.toks) else (None, None)

    def next(self):
        tok = self.peek()
        if tok[0] is None:
            raise ParseError("unexpected end of input")
        self.i += 1
        return tok

    def expect(self, value):
        kind, text = self.next()
        if text != value:
            raise ParseError(f"expected {value!r}, got {text!r}")

    def accept(self, value):
        if self.peek()[1] == value:
            self.i += 1
            return True
        return False


def idl_hash(name):
    h = 0
    for b in name.encode():
        h = (h * 223 + b) % (1 << 32)
    return h


# A string escape as Candid's lexer (candid_parser) reads it, longest first:
# `\u{HEX}` a code point, `\HH` one byte, `\c` one of n r t \ " '.
ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F][0-9a-fA-F_]*)\}|([0-9a-fA-F]{2})|(.))", re.DOTALL)
SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'"}


def candid_text(body):
    """The text of a string literal's body, unescaped by Candid's rules, not
    Python's: `\\141` is the byte 0x14 then `1` (not `a`), and an escape Candid
    does not know, or bytes that are not UTF-8, cannot be read."""
    out, pos = bytearray(), 0
    for m in ESCAPE.finditer(body):
        out += body[pos:m.start()].encode()
        codepoint, byte, char = m.groups()
        if codepoint is not None:
            value = int(codepoint.replace("_", ""), 16)
            if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
                raise ParseError(f"\\u{{{codepoint}}} is not a Unicode scalar value")
            out += chr(value).encode()
        elif byte is not None:
            out.append(int(byte, 16))
        elif char in SIMPLE_ESCAPES:
            out += SIMPLE_ESCAPES[char].encode()
        else:
            escape = "\\" + char
            raise ParseError(f"unknown escape {escape!r} in a string")
        pos = m.end()
    out += body[pos:].encode()
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        raise ParseError(f"the string {body!r} is not UTF-8 once unescaped") from None


def label_of(kind, text):
    """A field label as written: its name, or a number for a hashed or tuple label."""
    if kind == "string":
        return candid_text(text[1:-1])
    if kind == "number":
        return int(text.replace("_", ""), 0)
    return text


# --- The interface ---------------------------------------------------------------


def parse_type(t):
    kind, text = t.next()
    if text in ("record", "variant"):
        t.expect("{")
        fields, position = {}, 0
        while not t.accept("}"):
            k, label = t.peek()
            if t.peek(1)[1] == ":" and k in ("ident", "string", "number"):
                t.next()
                t.next()
                fields[label_of(k, label)] = parse_type(t)
            elif text == "variant" and k in ("ident", "string", "number"):
                t.next()
                fields[label_of(k, label)] = ("prim", "null")
            else:
                fields[position] = parse_type(t)
                position += 1
            t.accept(";")
        return (text, fields)
    if text in ("opt", "vec"):
        return (text, parse_type(t))
    if text == "func":
        parse_func_sig(t)
        return ("prim", "func")
    if text == "service":
        t.expect("{")
        depth = 1
        while depth:
            _, x = t.next()
            depth += {"{": 1, "}": -1}.get(x, 0)
        return ("prim", "service")
    if kind == "ident":
        return ("prim", text) if text in PRIMITIVES else ("ref", text)
    raise ParseError(f"not a type: {text!r}")


def parse_type_list(t):
    """`(T, name : T, …)`: the parameter or result types."""
    t.expect("(")
    types = []
    while not t.accept(")"):
        if t.peek()[0] == "ident" and t.peek(1)[1] == ":":
            t.next()
            t.next()
        types.append(parse_type(t))
        t.accept(",")
    return types


def parse_func_sig(t):
    params = parse_type_list(t)
    t.expect("->")
    parse_type_list(t)
    while t.peek()[1] in ("query", "composite_query", "oneway"):
        t.next()
    return params


def parse_interface(text):
    t = Tokens(text)
    env, methods = {}, {}
    while t.peek()[0] is not None:
        kind, word = t.next()
        if word == "type":
            _, name = t.next()
            t.expect("=")
            env[name] = parse_type(t)
            t.accept(";")
        elif word == "import":
            t.next()
            t.accept(";")
        elif word == "service":
            if t.peek()[0] == "ident":
                t.next()
            t.expect(":")
            if t.peek()[1] == "(":
                parse_type_list(t)
                t.expect("->")
            t.expect("{")
            while not t.accept("}"):
                k, name = t.next()
                t.expect(":")
                methods[label_of(k, name)] = parse_func_sig(t)
                t.accept(";")
            t.accept(";")
        else:
            raise ParseError(f"unexpected {word!r} in the interface")
    return env, methods


# --- The argument ----------------------------------------------------------------


def parse_annotation(t, value):
    """`value : type`, the type kept with the value as written, for check()."""
    start = t.i
    ty = parse_type(t)
    return ("annotated", value, ty, " ".join(text for _, text in t.toks[start:t.i]))


def parse_value(t):
    if t.accept("("):
        value = parse_value(t)
        if t.accept(":"):
            value = parse_annotation(t, value)
        t.expect(")")
        return value
    kind, text = t.next()
    if text == "record":
        t.expect("{")
        fields, position = [], 0
        while not t.accept("}"):
            k, label = t.peek()
            if t.peek(1)[1] == "=" and k in ("ident", "string", "number"):
                t.next()
                t.next()
                fields.append((label_of(k, label), parse_value(t)))
            else:
                fields.append((position, parse_value(t)))
                position += 1
            t.accept(";")
        return ("record", fields)
    if text == "variant":
        t.expect("{")
        k, label = t.next()
        value = parse_value(t) if t.accept("=") else ("null",)
        t.accept(";")
        t.expect("}")
        return ("variant", label_of(k, label), value)
    if text == "opt":
        return ("opt", parse_value(t))
    if text == "vec":
        t.expect("{")
        items = []
        while not t.accept("}"):
            items.append(parse_value(t))
            t.accept(";")
        return ("vec", items)
    if text in ("blob", "principal", "service"):
        t.next()
        return ("scalar",)
    if text == "func":
        t.next()
        t.expect(".")
        t.next()
        return ("scalar",)
    if text == "null":
        return ("null",)
    if kind in ("string", "number") or text in ("true", "false"):
        value = ("scalar",)
    else:
        raise ParseError(f"not a value: {text!r}")
    if t.accept(":"):
        value = parse_annotation(t, value)
    return value


def parse_args(text):
    t = Tokens(text)
    t.expect("(")
    values = []
    while not t.accept(")"):
        values.append(parse_value(t))
        t.accept(",")
    if t.peek()[0] is not None:
        raise ParseError(f"unexpected {t.peek()[1]!r} after the argument")
    return values


# --- The check -------------------------------------------------------------------


def resolve(env, ty, seen=()):
    while ty[0] == "ref":
        if ty[1] in seen or ty[1] not in env:
            raise ParseError(f"type {ty[1]} is not defined in the interface")
        seen = seen + (ty[1],)
        ty = env[ty[1]]
    return ty


def lookup(fields, label):
    """The declared type of `label` (a name, or a number matched by hash or position)."""
    if label in fields:
        return fields[label]
    if isinstance(label, int):
        for name, ty in fields.items():
            if isinstance(name, str) and idl_hash(name) == label:
                return ty
    return None


def shown(label):
    """A label for a message: as is, or escaped when it holds an unprintable
    character (an escape such as `\\14` can put one in)."""
    if isinstance(label, str) and not label.isprintable():
        return repr(label)
    return label


# The annotations that only pick a primitive value's type (`5 : nat64`). Any
# other is applied before the method's types and can drop what it annotates:
# Candid keeps only the fields a record type declares, turns anything into
# `reserved` (which an `opt` parameter then takes as null), and the type names
# of the interface are not in scope (icp refuses those anyway).
PRIMITIVE_ANNOTATIONS = PRIMITIVES - {"reserved"}


def check(env, value, ty, path, problems, type_name=None):
    while value[0] == "annotated":
        _, value, note, text = value
        if note[0] != "prim" or note[1] not in PRIMITIVE_ANNOTATIONS:
            problems.append(
                f"{path} is annotated `: {shown(text)}`, which Candid applies first, keeping only "
                "what that type declares; write the value without it (icp types it with the "
                "interface)"
            )
    if ty[0] == "ref":
        type_name = ty[1]
    ty = resolve(env, ty)
    where = f"{path} ({type_name})" if type_name else path
    if ty[0] == "opt":
        inner = value[1] if value[0] == "opt" else value
        if inner[0] != "null":
            check(env, inner, ty[1], path, problems)
    elif ty[0] == "vec" and value[0] == "vec":
        for i, item in enumerate(value[1]):
            check(env, item, ty[1], f"{path}[{i}]", problems)
    elif ty[0] == "record" and value[0] == "record":
        for label, field_value in value[1]:
            declared = lookup(ty[1], label)
            if declared is None:
                problems.append(f"{where} declares no field `{shown(label)}`")
            else:
                check(env, field_value, declared, f"{path}.{label}", problems)
    elif ty[0] == "variant" and value[0] == "variant":
        declared = lookup(ty[1], value[1])
        if declared is None:
            problems.append(f"{where} declares no tag `{shown(value[1])}`")
        else:
            check(env, value[2], declared, f"{path}.{value[1]}", problems)


def main(argv):
    if len(argv) != 4:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    did_path, method, argument = argv[1:]
    try:
        with open(did_path, encoding="utf-8") as f:
            env, methods = parse_interface(f.read())
        if method not in methods:
            print(f"the interface has no method {method}", file=sys.stderr)
            return 2
        params = methods[method]
        values = parse_args(argument)
        problems = []
        # Candid drops arguments past the method's parameters (icp's encoder
        # and the receiving canister alike), so a surplus one vanishes too.
        for i in range(len(params), len(values)):
            problems.append(
                f"argument {i + 1}: {method} takes {len(params)} argument(s); "
                "Candid would drop this one"
            )
        for i, (value, ty) in enumerate(zip(values, params)):
            check(env, value, ty, f"argument {i + 1}", problems)
    except (ParseError, ValueError, OSError) as e:
        print(f"cannot check the argument: {e}", file=sys.stderr)
        return 2
    except RecursionError:
        # The parser and the check recurse once per level of nesting.
        print("cannot check the argument: it is nested too deeply to read", file=sys.stderr)
        return 2
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
