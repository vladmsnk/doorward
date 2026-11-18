# Journal file

The first journal: one append-only file. Adapter
`internal/adapter/journalfile`. PostgreSQL replaces it behind the same
interface in step A3b.

## Rules

| Rule | Detail |
|---|---|
| The file is its own export | JSON Lines, one record per line in canonical form, `\n` after each |
| Append | Seal the record after the current head, write the line, flush it to disk, then return. A caller forwards a call only after `Append` returned |
| One writer | An exclusive lock on the file. A second process is refused |
| Start | Every line is checked from the first. Any failure stops the start and names the line |
| A failed write | Closes the journal for appends until a restart. Nothing is written after a line that may be incomplete |
| A refused record | Is not written. The journal stays usable |
| Permissions | Created readable and writable by its owner only |

## Not included

Rotation, repair, checkpoints, PostgreSQL.

## Commands

`doorward verify FILE` checks a journal file without locking it and prints
the number of records and the head hash, or the first bad line. It uses
doorward's own code; the independent verifier is step A4.

## Open questions

| # | Question | Proposed |
|---|---|---|
| 1 | After a crash the last line can be incomplete. Refuse to start, or cut it off? | Refuse. Doorward never removes anything from a journal by itself; the operator removes the partial line. An incomplete line belongs to a call that was not forwarded |
| 2 | Checking the whole file at start takes time in proportion to its size | Accept it until checkpoints (A18) allow starting from one |
