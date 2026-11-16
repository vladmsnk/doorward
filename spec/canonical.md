# Canonical encoder

Turns JSON text into the single byte sequence that is hashed. Used for
records and for a call's arguments. Package `internal/domain/canonical`.

```
Transform(json bytes) → canonical bytes, or one error
```

Pure: no I/O, no state. The same input always gives the same output.

## Output

RFC 8785, in UTF-8:

| Part | Written as |
|---|---|
| Whitespace | None |
| Object members | Sorted by name, comparing UTF-16 code units |
| Strings | As is, except `\"` `\\` `\b` `\f` `\n` `\r` `\t`, and `\u00xx` (lower-case hex) for other characters below U+0020 |
| Numbers | Shortest text of the IEEE 754 double, as ECMAScript prints it: `1200`, `0.1`, `1e+21`, `1e-7`. Zero and minus zero are `0` |
| `true`, `false`, `null` | As is |

## Input that is refused

| Input | Error | `request.reason` |
|---|---|---|
| Not JSON per RFC 8259: trailing comma, leading zero, `NaN`, a raw control character in a string, anything after the value, a byte order mark | `ErrSyntax` | `invalid_json` |
| Invalid UTF-8 anywhere | `ErrInvalidUTF8` | `invalid_utf8` |
| A `\u` escape that is a lone surrogate | `ErrInvalidUTF8` | `invalid_utf8` |
| Two members of one object with the same name, after escapes are decoded (`"a"` and `"\u0061"` are the same) | `ErrDuplicateKey` | `duplicate_key` |
| A number that is not exact | `ErrNumberNotExact` | `number_not_exact` |
| Objects and arrays nested more than 128 deep | `ErrTooDeep` | `too_large` |

Error texts never contain any part of the input.

## Exact numbers (P-1)

A number is exact when the value of its text equals the value of its
canonical text. Both are compared as decimals, digit by digit, not as
doubles.

| In the input | Canonical | Exact |
|---|---|---|
| `1200`, `1200.0`, `1.2e3`, `12E2` | `1200` | yes |
| `0.1` | `0.1` | yes |
| `-0`, `0.0`, `0e99` | `0` | yes |
| `0.10000000000000001` | `0.1` | no |
| `12500.000000000000001` | `12500` | no |
| `9007199254740993` | `9007199254740992` | no |
| `1e400` | not a double | no |
| `1e-400` | `0` | no |

An exponent of more than 9 digits on a non-zero number is not exact. No
double is that large or that small.

## What follows

- Two inputs with the same output have the same members and values.
- Member order, spacing and escape style of the input do not change the output.
- `Transform` of its own output returns it unchanged.

## Tests

| Kind | Checks |
|---|---|
| Golden | The records in `spec/examples/journal-v1.jsonl` hash to their `hash` |
| Table, negative | Every row of "Input that is refused" |
| Table, positive | Sorting by UTF-16 units, each escape, each number form |
| Number vectors | Bit patterns of doubles and the text ECMAScript prints for them, generated with Node.js |
| Fuzz | No panic. Output is valid JSON, decodes to the same value as the input, and transforms to itself. Whatever `encoding/json` calls invalid is refused |
