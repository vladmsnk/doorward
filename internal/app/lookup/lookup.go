// Package lookup asks a server about an object of a call: which folder a
// dashboard is in, say (spec/catalog.md).
package lookup

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
)

// Asker calls one read operation of a server with doorward's credential.
// A refusal by the tool itself comes back as refused, not as err.
type Asker interface {
	Ask(ctx context.Context, server, tool string, args map[string]string) (answer []byte, refused string, err error)
}

const deadline = 5 * time.Second

var ErrAnswer = errors.New("lookup: the server gave no usable answer")

// Find makes one lookup. exists is false only when the server says so in
// the words the lookup expects, and not merely by repeating the value.
func Find(ctx context.Context, a Asker, server string, l catalog.Lookup, value string) (result string, exists bool, err error) {
	args := map[string]string{l.Arg: value}
	for name, v := range l.With {
		args[name] = v
	}
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	answer, refused, err := a.Ask(ctx, server, l.Tool, args)
	switch {
	case err != nil:
		return "", false, err
	case refused != "" && l.Absent != "" && strings.Contains(refused, l.Absent) && !strings.Contains(value, l.Absent):
		return "", false, nil
	case refused != "":
		return "", false, ErrAnswer
	}
	found, ok := l.From(answer)
	if !ok {
		return "", false, ErrAnswer
	}
	return found, true, nil
}
