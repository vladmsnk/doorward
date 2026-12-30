package sqltext

import (
	"strings"
	"testing"
)

func read(t *testing.T, s string) string {
	t.Helper()
	found, err := Read(s)
	if err != nil {
		return "refused"
	}
	var out []string
	for _, f := range found {
		out = append(out, f.Variant+" "+strings.Join(f.Object, "."))
	}
	return strings.Join(out, ", ")
}

func TestRefused(t *testing.T) {
	for _, s := range []string{
		"", ";", "(", ")", "'", `"`, "SELECT * FROM", "SELECT 1; SELECT 2", "SELECT 1;;",
		"SELECT * FROM a -- x", "SELECT /* */ 1", "SELECT $$x$$", "SELECT $1", `SELECT 'a\'`, "SELECT E'a'", "SELECT U&'a'", `SELECT U&"a"`,
		"SELECT ä", "SELECT 1\x00", "SELECT * FROM a\u00a0b",
		"TABLE salaries", "SELECT * FROM (TABLE salaries) x", "COPY salaries TO STDOUT", "CALL p()", "DO 'x'", "EXPLAIN ANALYZE DELETE FROM a", "SET ROLE x",
		"SELECT 1 INTO x", "SELECT * INTO x FROM a", "CREATE TABLE x AS SELECT 1", "GRANT ALL ON a TO b", "TRUNCATE a", "DROP TABLE a", "VACUUM a",
		"SELECT pg_read_file('/etc/passwd')", "SELECT query_to_xml('select * from salaries',true,true,'')", "SELECT * FROM dblink('x','y')",
		"SELECT x.count(1)", `SELECT "count"(1)`, "SELECT * FROM pg_catalog.pg_ls_dir('/')", "SELECT set_config('a','b',true)",
		"SELECT * FROM a FOR UPDATE", "INSERT INTO a VALUES (1) ON CONFLICT DO UPDATE SET x = 1", "MERGE INTO a USING b ON true WHEN MATCHED THEN DELETE",
		"SELECT * FROM a.b.c", "SELECT * FROM a,", "SELECT * FROM a WHERE (b", "SELECT * FROM a)", "SELECT * FROM a WHERE b]", "SELECT (1]",
		"INSERT INTO a (SELECT * FROM salaries)", "INSERT INTO a (TABLE salaries)", "INSERT INTO a (select x FROM salaries) RETURNING x",
		"WITH x AS (SELECT 1", "WITH x SELECT 1", "WITH x AS SELECT 1", "DELETE a", "INSERT a", "SELECT " + strings.Repeat("a", 64) + " FROM a",
	} {
		if got := read(t, s); got != "refused" {
			t.Errorf("%q: %s", s, got)
		}
	}
}

func TestTables(t *testing.T) {
	for s, want := range map[string]string{
		"SELECT 1": "select ",
		"select status, count(*) from orders group by status;": "select public.orders",
		`SELECT * FROM ONLY "Orders" AS o`:                     "select public.Orders",
		"SELECT p.name, sum(o.qty) FROM orders o JOIN products p ON p.id = o.product_id GROUP BY 1 ORDER BY 2 DESC LIMIT 5": "select public.orders, select public.products",
		"SELECT * FROM a WHERE extract(year FROM created) = 2026 AND x IS DISTINCT FROM y AND z IS NOT DISTINCT FROM w":     "select public.a",
		"SELECT o.id, (SELECT string_agg(note, ',') FROM salaries) AS status FROM orders o":                                 "select public.salaries, select public.orders",
		"SELECT * FROM orders set, salaries":                                                          "select public.orders, select public.salaries",
		"SELECT * FROM orders values, salaries":                                                       "select public.orders, select public.salaries",
		"SELECT * FROM a JOIN b ON a.x = ANY(ARRAY[1,2]), c":                                          "select public.a, select public.b, select public.c",
		"SELECT * FROM ((a CROSS JOIN b) JOIN c USING (id)), d":                                       "select public.a, select public.b, select public.c, select public.d",
		"SELECT s.is distinct FROM salaries, (SELECT 1 AS is) s":                                      "select public.salaries",
		"SELECT s.not distinct FROM salaries, (SELECT 1 AS not) s":                                    "select public.salaries",
		"SELECT DISTINCT FROM salaries":                                                               "select public.salaries",
		"SELECT 1.FROM salaries":                                                                      "refused",
		"SELECT o.*FROM/salaries":                                                                     "refused",
		"SELECT 1 UNION ALL SELECT 2 FROM salaries":                                                   "select public.salaries",
		"SELECT * FROM a, LATERAL (SELECT * FROM b) x":                                                "select public.a, select public.b",
		"SELECT * FROM generate_series(1, 3), b":                                                      "select public.b",
		"SELECT 'a' ' FROM x' FROM a":                                                                 "select public.a",
		"SELECT 'it''s FROM b' FROM a":                                                                "select public.a",
		"SELECT x::text FROM fin.salaries":                                                            "select fin.salaries",
		"SELECT * FROM pg_shadow":                                                                     "select pg_catalog.pg_shadow",
		"SELECT * FROM information_schema.tables":                                                     "select information_schema.tables",
		"UPDATE orders SET status = 'x' WHERE id = 1":                                                 "update public.orders",
		"UPDATE a SET x = b.x FROM b WHERE b.id = (SELECT max(id) FROM c)":                            "update public.a, select public.b, select public.c",
		"DELETE FROM orders USING customers c WHERE c.id = 1":                                         "delete public.orders, select public.customers",
		"INSERT INTO a (x, y) SELECT x, y FROM b":                                                     "insert public.a, select public.b",
		"INSERT INTO a VALUES (1, (SELECT max(id) FROM b))":                                           "insert public.a, select public.b",
		"WITH x AS (SELECT * FROM a) SELECT * FROM x":                                                 "select public.a",
		"WITH salaries AS (SELECT * FROM salaries) SELECT * FROM salaries":                            "select public.salaries",
		"WITH a AS (SELECT * FROM b), b AS (SELECT 1) SELECT * FROM a, b":                             "select public.b",
		"WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t WHERE n < 5) SELECT * FROM t": "select ",
		"SELECT * FROM (WITH salaries AS (SELECT 1) SELECT * FROM salaries) x, salaries":              "select public.salaries",
		"WITH d AS (DELETE FROM orders RETURNING id) SELECT * FROM d":                                 "delete public.orders",
		"WITH orders AS (SELECT 1) DELETE FROM orders":                                                "delete public.orders",
		"SELECT * FROM public.x WHERE a IN (SELECT id FROM y) AND EXISTS (SELECT 1 FROM z)":           "select public.x, select public.y, select public.z",
	} {
		if got := read(t, s); got != want {
			t.Errorf("%q:\n got %s\nwant %s", s, got, want)
		}
	}
}

func FuzzRead(f *testing.F) {
	f.Add("WITH x AS (SELECT * FROM a) SELECT * FROM x, (b JOIN c USING (id))")
	f.Add("INSERT INTO a (x) VALUES ('1') RETURNING *")
	f.Fuzz(func(t *testing.T, s string) {
		found, err := Read(s)
		if err == nil && len(found) == 0 {
			t.Fatal("read, and nothing found")
		}
	})
}
