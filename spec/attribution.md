# Attribution

Who a call came from, as far as the request itself says. Package
`internal/domain/attribution`. Nothing is verified in Mode A, so every
actor has the grade `asserted`.

## Where each member comes from

The token is the `Authorization: Bearer` value when it is a JWT. Only its
payload is read. The signature is not checked.

| Member | Taken from, first that is present |
|---|---|
| `actor.agent` | Token claim `azp`; token claim `client_id`; `clientInfo.name` of an `initialize` request; the product part of `User-Agent` |
| `actor.principal` | Token claim `act.sub`; token claim `sub` |
| `actor.on_behalf_of` | Token claim `sub`, only when the token has `act.sub` |
| `actor.device` | Nothing in Mode A |
| `actor.grade` | Always `asserted` |

| Token | agent | principal | on_behalf_of |
|---|---|---|---|
| `{"sub":"alice","act":{"sub":"svc-assistant"},"azp":"assistant"}` | assistant | svc-assistant | alice |
| `{"sub":"svc-assistant","client_id":"assistant"}` | assistant | svc-assistant | |
| `{"sub":"alice"}` with `User-Agent: claude-code/2.1` | claude-code/2.1 | alice | |
| An API key, or no token | from `clientInfo` or `User-Agent` | | |

## Rules

| Rule | Detail |
|---|---|
| Nothing is inferred | A member with no source is absent. A token that cannot be read gives no member and stops nothing |
| The token is never kept | Not in a record, not in a log. Only the claims named above are recorded |
| A value is taken whole or not at all | Longer than 256 bytes, empty, or with a control character: absent |
| Member names are matched exactly | `Sub` is not `sub`. A payload with a duplicate member name is not read |

## Decided by this spec

| Question | Answer |
|---|---|
| What is the principal when a token carries delegation (`act`)? | The party acting, `act.sub`. The person it acts for, `sub`, is `on_behalf_of`. Without `act`, the principal is `sub` and nobody is named as acted for |
| One grade or one per member? | One |

## Not included

Checking the token (B1), remembering `clientInfo` across a session, the
source address, flagging an agent that uses a person's token directly (B6).
