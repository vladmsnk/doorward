# Redaction

What a record keeps of a call's arguments: their shape, never their
values. Package `internal/domain/redact`.

```
View(arguments) → redacted view in canonical form, or an error
```

## The view

| Arguments | Redacted view |
|---|---|
| `{"amount":1200,"iban":"DE02","note":null,"urgent":true}` | `{"amount":"number","iban":"string","note":"null","urgent":"boolean"}` |
| `{"payee":{"name":"Ada","country":"DE"}}` | `{"payee":{"country":"string","name":"string"}}` |
| `{"ids":[7,8,9]}` | `{"ids":["number"]}` |
| `{"lines":[{"sku":"a"},{"sku":"b","qty":2}]}` | `{"lines":[{"sku":"string"},{"qty":"number","sku":"string"}]}` |
| `{"tags":[]}` | `{"tags":[]}` |
| none | `{}` |

## Rules

| Rule | Detail |
|---|---|
| No values | Every string, number, boolean and null becomes the name of its type |
| Names stay | Member names are kept as sent |
| Arrays | Each distinct shape of an element once, in order of first appearance. The length is not kept |
| Numbers | Need not be exact: `12345678901234567891` is `"number"` |
| Refused | Text that is not JSON, or not valid UTF-8 |

The hash of the arguments is separate: `record.ArgumentsDigest`.

## What remains

A member name can itself be data, for example an object keyed by e-mail
address. Such names end up in the journal.

## Not included

- Paths whose values are kept in clear (the roadmap's "selected paths").
- Full capture for chosen tools.
