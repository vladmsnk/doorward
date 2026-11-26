package canonical

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math"
	"os"
	"strings"
	"testing"
)

func TestES6Numbers(t *testing.T) {
	data, err := os.ReadFile("testdata/es6numbers.txt")
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	n := 0
	for sc.Scan() {
		bitsHex, want, _ := strings.Cut(sc.Text(), ",")
		raw, _ := hex.DecodeString(strings.Repeat("0", 16-len(bitsHex)) + bitsHex)
		d := math.Float64frombits(binary.BigEndian.Uint64(raw))
		if got := formatNumber(d); got != want {
			t.Fatalf("%s: got %s want %s", bitsHex, got, want)
		}
		if _, exact := parseExact(want); !exact {
			t.Fatalf("%s: canonical text %s not exact", bitsHex, want)
		}
		n++
	}
	if n < 10000 {
		t.Fatalf("only %d vectors", n)
	}
}
