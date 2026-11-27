# Canonical encoder

Turns JSON text into the single byte sequence that is hashed and signed.
Used for records, patches and a call's arguments. Package
`internal/domain/canonical`.

```
Transform(json bytes) → canonical bytes, or one error
```

Pure. The same input always gives the same output.

## Output

RFC 8785 (JSON Canonicalization Scheme), in UTF-8:

| Part | Written as |
|---|---|
| Whitespace | None |
| Object members | Sorted by name, comparing UTF-16 code units |
| Strings | As is, except `\"` `\\` `\b` `\f` `\n` `\r` `\t`, and `\u00xx` (lower-case hex) for other characters below U+0020 |
| Numbers | Shortest text of the IEEE 754 double, as ECMAScript prints it: `1200`, `0.1`, `1e+21`, `1e-7`. Minus zero is `0` |
| `true`, `false`, `null` | As is |

## Refused input

| Input | Error |
|---|---|
| Not JSON per RFC 8259: trailing comma, leading zero, `NaN`, raw control character in a string, anything after the value, a byte order mark | `ErrSyntax` |
| Invalid UTF-8, or a `\u` escape that is a lone surrogate | `ErrInvalidUTF8` |
| Two members of one object with the same name after escapes are decoded | `ErrDuplicateKey` |
| A number that is not exact (P-1) | `ErrNumberNotExact` |
| Nesting deeper than 128 | `ErrTooDeep` |

Error texts never contain any part of the input.

## Exact numbers (P-1)

A number is exact when the decimal value of its text equals the decimal
value of its canonical text.

| Input | Canonical | Exact |
|---|---|---|
| `1200`, `1200.0`, `1.2e3`, `12E2` | `1200` | yes |
| `0.1` | `0.1` | yes |
| `-0`, `0.0`, `0e99` | `0` | yes |
| `0.10000000000000001` | `0.1` | no |
| `9007199254740993` | `9007199254740992` | no |
| `1e400`, `1e-400` | out of range | no |

`Canonical` has a lenient twin, `TransformLossy`, used only to produce a
shape when the hash is withheld.

## Properties

- Member order, spacing and escape style of the input do not change the output.
- `Transform` of its own output returns it unchanged.
- Two inputs with the same output decode to the same value.

## Tests

| Kind | Checks |
|---|---|
| Vectors | The examples of RFC 8785 sections 3.2.2 and 3.2.3, and its number table (Appendix B) |
| Table, negative | Every row of "Refused input" |
| Fuzz | No panic; output is valid JSON, decodes to the input's value, transforms to itself; `encoding/json`-invalid input is refused |
