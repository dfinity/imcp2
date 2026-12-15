#!/usr/bin/env bash
#
# Tests for scripts/check-admin-argument.py.
#
# The checker is all that stands between an operator's Candid argument and a
# destructive admin call (deploy-session-canister.sh admin, run with the
# controller key). Candid drops a record field its type does not declare, a
# value past the method's parameters, and whatever a non-primitive annotation
# does not declare, so the call succeeds without doing what it says. A checker
# that waves such an argument through looks exactly like one that checked it,
# so most cases below assert a REFUSAL, and several were live bypasses (each
# names the commit that fixed it). The ACCEPT cases matter as much: every
# argument the workflow documents must pass, or operators learn to dodge the
# check.
#
# Offline and deterministic: the real checker against the real interface,
# with python3 and nothing else. CHECK_ADMIN_ARGUMENT runs the suite against
# another copy of the checker, to show that it fails when the checker fails
# open.
#
# Usage: check-admin-argument.test.sh
# Exit:  0 all pass, 1 some failed.

# Single quotes keep the backticks of quoted messages literal.
# shellcheck disable=SC2016
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
CHECKER="${CHECK_ADMIN_ARGUMENT:-$HERE/check-admin-argument.py}"
DID="$ROOT/crates/imcp2-session-api/imcp2_session.did"
WORKFLOW="$ROOT/.github/workflows/deploy-session-canister.yml"
for f in "$CHECKER" "$DID" "$WORKFLOW"; do
  [ -f "$f" ] || { echo "cannot find $f" >&2; exit 1; }
done
command -v python3 >/dev/null || { echo "these tests need python3" >&2; exit 1; }

pass=0; fail=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Exit statuses, as case patterns. REFUSED is either: the deploy script
# refuses the call on any non-zero status, so where the checker's own choice
# between "listed" and "unreadable" does not matter, the case does not pin it.
ACCEPT=0; LISTED=1; UNREADABLE=2; REFUSED='[12]'

# Prints its argument on one line, escaped, so that a case's name or output
# can never put a workflow command in this suite's own CI log.
oneline() { printf '%q' "$1"; }
# Its argument with every run of white space made one space, for a case name.
flat() { printf '%s' "$1" | tr -s '[:space:]' ' '; }

# Every line the checker prints must come from one of its own message
# templates: it quotes the argument "only on one line", so a label or a type
# cannot start a line of its own (in an Actions log, `::` there is a
# workflow command).
TEMPLATES='^(argument [0-9]+|cannot check the argument: |the interface has no method |Usage: )'
foreign_lines() { tr '\r' '\n' <"$1" | grep -vE "$TEMPLATES" || true; }

# run <method> <argument> [<interface>]: the checker's status in $got, its
# stderr in $tmp/err.
run() {
  python3 -I "$CHECKER" "${3:-$DID}" "$1" "$2" >"$tmp/out" 2>"$tmp/err"
  got=$?
}

# check <want> <name> <method> <argument> [<interface>]
check() {
  local want="$1" name="$2" foreign
  run "$3" "$4" "${5:-}"
  foreign="$(foreign_lines "$tmp/err")"
  # shellcheck disable=SC2254  # $want is a pattern on purpose
  case "$got" in
    $want)
      if [ -n "$foreign" ]; then
        fail=$((fail + 1)); printf '  FAIL  %s: a line not from a message template: %s\n' \
          "$name" "$(oneline "$foreign")"
      else
        pass=$((pass + 1)); printf '  ok    %-3s %s\n' "$got" "$name"
      fi ;;
    *)
      fail=$((fail + 1))
      printf '  FAIL  %s: exit %s, want %s; stderr %s\n' "$name" "$got" "$want" \
        "$(oneline "$(head -c 400 "$tmp/err")")" ;;
  esac
}

# says <name> <text>: the last run's stderr holds <text> (fixed string), so a
# refusal says what and where, not merely that something is wrong.
says() {
  if grep -qF -- "$2" "$tmp/err"; then
    pass=$((pass + 1)); printf '  ok        %s\n' "$1"
  else
    fail=$((fail + 1)); printf '  FAIL  %s: stderr lacks %s: %s\n' "$1" "$(oneline "$2")" \
      "$(oneline "$(head -c 400 "$tmp/err")")"
  fi
}

# The Candid field hash (idl_hash in the checker), for numeric labels.
idl_hash() {
  python3 -c 'import sys
h = 0
for b in sys.argv[1].encode():
    h = (h * 223 + b) % (1 << 32)
print(h)' "$1"
}

PURGE='namespace = variant { Any }; kid = variant { Is = 1 : nat8 }; opened_by = variant { Any };
  created_from = variant { Any }; created_to = variant { Any }'
CHECK16='blob "\00\01\02\03\04\05\06\07\08\09\0a\0b\0c\0d\0e\0f"'

echo "check-admin-argument.py"

echo
echo "every argument the workflow documents passes:"
# Read from the header of deploy-session-canister.yml, so that a documented
# example the checker refuses fails here rather than in front of an operator.
# An example starts at a line `<method>  (…`; one whose parentheses do not
# close on that line continues on the next ones, as the purge filter does.
python3 - "$WORKFLOW" >"$tmp/examples" <<'EOF'
import re, sys
header = []
for line in open(sys.argv[1], encoding="utf-8").read().split("\n"):
    if not line.startswith("#"):
        break
    header.append(line[1:])

def close(text):
    """The offset just past the parenthesis closing the first one, or -1."""
    depth, i, quoted = 0, 0, False
    while i < len(text):
        c = text[i]
        if quoted:
            if c == "\\":
                i += 1
            elif c == '"':
                quoted = False
        elif c == '"':
            quoted = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1

start = re.compile(r"^\s+(admin_[a-z_]+)\s+(\(.*)$")
i = 0
while i < len(header):
    m = start.match(header[i])
    if m:
        method, text = m.groups()
        while close(text) < 0 and i + 1 < len(header):
            i += 1
            text += "\n" + header[i]
        sys.stdout.write(method + "\0" + text[:close(text)] + "\0")
    i += 1
EOF
documented=0
while IFS= read -r -d '' method && IFS= read -r -d '' arg; do
  documented=$((documented + 1))
  check "$ACCEPT" "header: $method $(flat "$arg")" "$method" "$arg"
done <"$tmp/examples"
# A reader that finds nothing would pass vacuously.
if [ "$documented" -ge 5 ]; then
  pass=$((pass + 1)); echo "  ok        found the header's $documented examples"
else
  fail=$((fail + 1))
  echo "  FAIL  found $documented examples in the workflow header, want at least 5"
fi
# The header's prose variant, and the examples in the `argument` input's own
# description (checked to still be there, so this list follows the docs).
check "$ACCEPT" "header: admin_set_key_check with \`; replace = opt true\`" admin_set_key_check \
  '(record { kid = 2 : nat8; check = blob "\0a\0b..."; replace = opt true })'
for example in '(record { idle_timeout_secs = opt 604800 })' '(record { kid = 1 : nat8 })'; do
  if grep -qF -- "$example" "$WORKFLOW"; then
    pass=$((pass + 1)); echo "  ok        the argument input still documents $example"
  else
    fail=$((fail + 1))
    echo "  FAIL  the argument input no longer documents $example: update this list"
  fi
done
check "$ACCEPT" "input: admin_update_config (record { idle_timeout_secs = opt 604800 })" \
  admin_update_config '(record { idle_timeout_secs = opt 604800 })'
check "$ACCEPT" "input: admin_retire_kid (record { kid = 1 : nat8 })" \
  admin_retire_kid '(record { kid = 1 : nat8 })'
# No runbook is checked in on this branch; the header is the operator's
# reference for now. The forms an operator writes besides the examples:
check "$ACCEPT" "a whole 16-byte key check" admin_set_key_check \
  "(record { kid = 2 : nat8; check = $CHECK16 })"
check "$ACCEPT" "a config patch naming every field" admin_update_config \
  '(record { authorized = opt vec { principal "aaaaa-aa" }; idle_timeout_secs = opt 604800;
     max_sessions = opt 2_000_000; max_sessions_per_namespace = opt 1_000_000;
     purge_interval_secs = opt 60; purge_batch = opt 2_000 })'
check "$ACCEPT" "a purge naming a namespace, an opener and a time window" admin_purge_sessions \
  '(record { namespace = variant { Is = blob "\00\01\02\03\04\05\06\07\08\09\0a\0b\0c\0d\0e\0f" };
     kid = variant { Any }; opened_by = variant { Is = principal "aaaaa-aa" };
     created_from = variant { Is = 1_700_000_000 : nat64 };
     created_to = variant { Is = 1_800_000_000 } })'
check "$ACCEPT" "a null for an opt field" admin_update_config \
  '(record { idle_timeout_secs = null })'
check "$ACCEPT" "a trailing comma is not a second value" admin_update_config '(record {},)'

echo
echo "misspelled and misplaced fields are refused:"
check "$LISTED" "a misspelled field (authorised)" admin_update_config \
  '(record { authorised = opt vec {} })'
says "  ... naming the type and the field" 'argument 1 (ConfigPatch) declares no field `authorised`'
check "$LISTED" "a misspelled field beside a correct one" admin_update_config \
  '(record { idle_timeout_secs = opt 604800; authorised = opt vec {} })'
check "$LISTED" "a field nested in the wrong record" admin_update_config \
  '(record { config = record { idle_timeout_secs = opt 604800 } })'
says "  ... naming the record it is in" 'declares no field `config`'
# 20469f3: the first check, a regex in the deploy script, accepted any name the
# interface declared anywhere; `kid` is RetireKidArg's, not ConfigPatch's.
check "$LISTED" "a field another type declares (20469f3)" admin_update_config '(record { kid = 1 })'
# Every purge-filter field is required, so Candid refuses one misspelled in
# place of a correct one; written beside all five, it is one more field that
# Candid drops and nobody reads.
check "$LISTED" "a misspelled field beside all five purge-filter fields" admin_purge_sessions \
  "(record { $PURGE; namspace = variant { Is = blob \"\\00\" } })"
says "  ... naming the purge filter" 'argument 1 (PurgeFilter) declares no field `namspace`'
check "$LISTED" "a misspelled field deep in a variant's record" admin_set_key_check \
  "(record { kid = 2 : nat8; check = $CHECK16; replace = opt true; replaced = opt true })"
check "$LISTED" "a positional field where the type names its fields" admin_update_config \
  '(record { opt 604800 })'

echo
echo "misspelled variant tags are refused, and \`Tag = null\` is a tag:"
# 20469f3: tags carry no `=`, so the regex check never saw them.
check "$LISTED" "a misspelled tag (any) (20469f3)" admin_purge_sessions \
  "(record { namespace = variant { any }; kid = variant { Is = 1 : nat8 };
     opened_by = variant { Any }; created_from = variant { Any }; created_to = variant { Any } })"
says "  ... naming the field" 'argument 1.namespace declares no tag `any`'
check "$LISTED" "a misspelled tag with a value (is = 1)" admin_purge_sessions \
  "(record { namespace = variant { Any }; kid = variant { is = 1 : nat8 };
     opened_by = variant { Any }; created_from = variant { Any }; created_to = variant { Any } })"
# 20469f3: the regex check refused `Any = null`, a correct way to write `Any`.
check "$ACCEPT" "\`Any = null\` (20469f3)" admin_purge_sessions \
  "(record { namespace = variant { Any = null }; kid = variant { Is = 1 : nat8 };
     opened_by = variant { Any }; created_from = variant { Any }; created_to = variant { Any } })"

echo
echo "surplus values are refused (Candid drops arguments past the parameters):"
# e2d552a.
check "$LISTED" "a second record (e2d552a)" admin_update_config \
  '(record {}, record { idle_timeout_secs = opt 604800 })'
says "  ... saying which one" \
  'argument 2: admin_update_config takes 1 argument(s); Candid would drop this one'
check "$LISTED" "a trailing null" admin_retire_kid '(record { kid = 1 : nat8 }, null)'
check "$LISTED" "a second purge filter" admin_purge_sessions \
  "(record { $PURGE }, record { $PURGE })"

echo
echo "quoted and numeric labels count as the names they stand for:"
# 20469f3: the regex check removed strings first, quoted labels with them.
check "$LISTED" "a quoted misspelled field (20469f3)" admin_update_config \
  '(record { "authorised" = opt vec {} })'
check "$ACCEPT" "a quoted declared field" admin_update_config \
  '(record { "idle_timeout_secs" = opt 604800 })'
check "$ACCEPT" "a quoted declared tag" admin_purge_sessions \
  "(record { namespace = variant { \"Any\" }; kid = variant { Any }; opened_by = variant { Any };
     created_from = variant { Any }; created_to = variant { Any } })"
h_idle="$(idl_hash idle_timeout_secs)"; h_bad="$(idl_hash authorised)"
check "$ACCEPT" "the hash of a declared field ($h_idle)" admin_update_config \
  "(record { $h_idle = opt 604800 })"
check "$ACCEPT" "the same hash in hex, with separators" admin_update_config \
  "(record { $(printf '0x%x' "$h_idle" | sed -E 's/^(0x....)/\1_/') = opt 604800 })"
check "$LISTED" "the hash of a misspelled field ($h_bad)" admin_update_config \
  "(record { $h_bad = opt vec {} })"
check "$LISTED" "a number that is no field's hash" admin_update_config '(record { 1 = opt 5 })'
check "$ACCEPT" "the hash of a declared tag" admin_purge_sessions \
  "(record { namespace = variant { $(idl_hash Any) }; kid = variant { Any };
     opened_by = variant { Any }; created_from = variant { Any }; created_to = variant { Any } })"

echo
echo "escapes in quoted labels are read by Candid's rules, not Python's:"
# e2d552a: the checker unescaped labels as Python does, where `\141` is octal
# for `a`; Candid reads the byte 0x14, then `1`, a label nobody declares.
check "$LISTED" "\\141uthorized is not authorized (e2d552a)" admin_update_config \
  '(record { "\141uthorized" = opt vec {} })'
# e2d552a: and Python read `\x61` as `a`, an escape Candid does not know.
check "$UNREADABLE" "\\x61 is not an escape Candid knows (e2d552a)" admin_update_config \
  '(record { "\x61uthorized" = opt vec {} })'
check "$ACCEPT" "\\61 is the byte a" admin_update_config '(record { "\61uthorized" = opt vec {} })'
check "$ACCEPT" "\\u{61} is the code point a" admin_update_config \
  '(record { "\u{61}uthorized" = opt vec {} })'
check "$ACCEPT" "\\u{6_1} too (separators are allowed)" admin_update_config \
  '(record { "\u{6_1}uthorized" = opt vec {} })'
check "$LISTED" "an escaped quote stays in the label" admin_update_config \
  '(record { "authorized\"" = opt vec {} })'
check "$UNREADABLE" "a label that is not UTF-8 once unescaped" admin_update_config \
  '(record { "\ff" = opt vec {} })'
check "$UNREADABLE" "a surrogate code point" admin_update_config \
  '(record { "\u{d800}" = opt vec {} })'
check "$UNREADABLE" "a code point past U+10FFFF" admin_update_config \
  '(record { "\u{110000}" = opt vec {} })'

echo
echo "non-primitive annotations are refused (Candid applies them first):"
# aa8b782. `: reserved` turns a value into reserved, which an opt field takes
# as null, so the field is sent empty.
check "$LISTED" "\`: reserved\` on a field's value (aa8b782)" admin_update_config \
  '(record { idle_timeout_secs = opt 604800 : reserved })'
says "  ... naming the field and the annotation" \
  'argument 1.idle_timeout_secs is annotated `: reserved`'
check "$LISTED" "\`(1 : reserved)\` for a nat8" admin_retire_kid '(record { kid = (1 : reserved) })'
# `: record {}` keeps only the fields the annotation declares: none.
check "$LISTED" "\`: record {}\` on the whole argument, in parentheses (aa8b782)" \
  admin_update_config '((record { authorized = opt vec { principal "aaaaa-aa" } } : record {}))'
# Written without the extra parentheses, as the checker's own docstring has
# it, it is refused as unreadable (exit 2: not a value: ':') rather than
# listed. Either refuses the call.
check "$REFUSED" "\`(record { … } : record {})\`, the docstring's example" admin_update_config \
  '(record { authorized = opt vec { principal "aaaaa-aa" } } : record {})'
check "$REFUSED" "an interface type name (ConfigPatch) as the annotation" admin_update_config \
  '(record { idle_timeout_secs = opt 604800 } : ConfigPatch)'
check "$LISTED" "\`: opt nat64\`, harmless here but not primitive" admin_update_config \
  '(record { idle_timeout_secs = (opt 604800 : opt nat64) })'
check "$ACCEPT" "a primitive annotation (1 : nat8)" admin_retire_kid '(record { kid = 1 : nat8 })'
check "$ACCEPT" "a primitive annotation in parentheses" admin_retire_kid \
  '(record { kid = (1 : nat8) })'

echo
echo "comments are read as Candid reads them:"
# 64f13a3: a regex took `/* /* */` for the whole comment and the rest of the
# line for a line comment, so it saw `(record { })`. Candid nests block
# comments: `/* /* */ // */` is one comment, and the field after it is sent.
check "$LISTED" "a field behind \`/* /* */ // */\` (64f13a3)" admin_update_config \
  $'(record { /* /* */ // */ authorised = opt vec {}\n})'
# Inside a block comment, `//` is two characters, not a line comment.
check "$LISTED" "a field behind \`/* // */\`" admin_update_config \
  $'(record { /* // */ authorised = opt vec {}\n})'
check "$LISTED" "a field behind \`/* **/\`" admin_update_config \
  '(record { /* **/ authorised = opt vec {} })'
# `/* //*/` opens a second comment (`/` then `/*`), which needs a close of its own.
check "$LISTED" "a field behind \`/* //*/ */ */\`" admin_update_config \
  '(record { /* //*/ */ */ authorised = opt vec {} })'
check "$UNREADABLE" "\`/* //*/ */\` is still open" admin_update_config \
  '(record { /* //*/ */ authorised = opt vec {} })'
check "$UNREADABLE" "an unclosed block comment" admin_update_config \
  '(record { /* authorised = opt vec {} })'
check "$ACCEPT" "a field inside a closed block comment is not sent" admin_update_config \
  '(record { /* authorised = opt vec {} */ idle_timeout_secs = opt 604800 })'
check "$ACCEPT" "a field inside a line comment is not sent" admin_update_config \
  $'(record { // authorised = opt vec {}\n idle_timeout_secs = opt 604800 })'
check "$LISTED" "a field on the line after a line comment" admin_update_config \
  $'(record { // note\n authorised = opt vec {} })'
check "$ACCEPT" "a carriage return does not end a line comment" admin_update_config \
  $'(record { // note\r authorised = opt vec {}\n idle_timeout_secs = opt 604800 })'

echo
echo "messages stay on one line, whatever the argument holds:"
# aa8b782. Each case's output is also held to the message templates (see
# foreign_lines), which is the property that matters: no line of the
# argument can start a line of the checker's output.
check "$LISTED" "a label holding a newline and \`::\`" admin_update_config \
  '(record { "\0a::error::injected" = opt vec {} })'
says "  ... shown escaped" "declares no field \`'\\n::error::injected'\`"
check "$LISTED" "an annotation holding a raw newline" admin_update_config \
  $'((record {} : record { "x\n::error::injected" : nat }))'
check "$UNREADABLE" "an unknown escape of a raw newline" admin_update_config \
  $'(record { "\\\n::error::injected" = opt vec {} })'
check "$UNREADABLE" "a non-UTF-8 label holding a raw newline" admin_update_config \
  $'(record { "\\ff\n::error::injected" = opt vec {} })'
check "$UNREADABLE" "an unexpected character after a newline" admin_update_config \
  $'(record {}\n::error::injected)'

echo
echo "what cannot be read is refused with exit 2 (nothing was checked):"
check "$UNREADABLE" "a missing interface" admin_update_config '(record {})' "$tmp/no-such.did"
check "$UNREADABLE" "a directory for the interface" admin_update_config '(record {})' "$tmp"
printf 'service : { admin_update_config : (' >"$tmp/cut.did"
check "$UNREADABLE" "an interface cut short" admin_update_config '(record {})' "$tmp/cut.did"
printf 'this is not candid\n' >"$tmp/junk.did"
check "$UNREADABLE" "an interface that is not Candid" admin_update_config \
  '(record {})' "$tmp/junk.did"
printf '\377\376 not text' >"$tmp/binary.did"
check "$UNREADABLE" "an interface that is not UTF-8" admin_update_config \
  '(record {})' "$tmp/binary.did"
: >"$tmp/empty.did"
check "$UNREADABLE" "an empty interface (a canister without candid:service)" admin_update_config \
  '(record {})' "$tmp/empty.did"
check "$UNREADABLE" "a method the interface does not have" admin_drop_everything '(record {})'
check "$UNREADABLE" "an empty argument" admin_update_config ''
check "$UNREADABLE" "an argument without its parentheses" admin_update_config 'record {}'
check "$UNREADABLE" "an argument cut short" admin_update_config '(record { idle_timeout_secs = opt'
check "$UNREADABLE" "text after the argument" admin_update_config '(record {}) (record {})'
check "$UNREADABLE" "an unclosed string" admin_update_config '(record { "authorised = opt vec {} })'
check "$UNREADABLE" "a label with a leading zero (Candid's number, not Python's)" \
  admin_update_config '(record { 007 = opt 5 })'
python3 -I "$CHECKER" "$DID" admin_update_config >"$tmp/out" 2>"$tmp/err"; got=$?
if [ "$got" = 2 ]; then
  pass=$((pass + 1)); echo "  ok    2   too few arguments to the checker"
else
  fail=$((fail + 1)); echo "  FAIL  too few arguments to the checker: exit $got, want 2"
fi

echo
echo "nesting:"
# A deeply nested argument overflows Python's recursion limit: the checker
# reports it as unreadable (exit 2), not with a traceback.
deep="$(python3 -c 'print("opt " * 3000)')"
check "$UNREADABLE" "an argument nested 3000 deep cannot be read" \
  admin_update_config "(record { idle_timeout_secs = ${deep}5 })"

echo
echo "  $pass passed, $fail failed"
[ "$fail" -eq 0 ]
