package codexconfig

import "testing"

func TestWithoutSQLiteHome(t *testing.T) {
	const prefix = "# operator comments stay\r\n" + "template = '''\nsqlite_home = \"inside a template\"\n'''\r\n"
	const nested = "[profiles.dev]\r\nsqlite_home = '/named-profile'\r\n"
	for _, tc := range []struct{ name, local, want string }{
		{"absent", "", ""},
		{"multiline array", "sqlite_home = [\n 'inherited', # value comment\n]\r\n", ""},
		{"unquoted", "sqlite_home = '/host'\r\n", ""},
		{"quoted and multiline", "  \"sqlite_ho\\u006de\" = '''\n/somewhere\nelse''' # retain this comment\r\n", "  # retain this comment\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := WithoutSQLiteHome([]byte(prefix + tc.local + nested))
			if err != nil || string(got) != prefix+tc.want+nested {
				t.Fatalf("strip inherited SQLite home: %q, %v", got, err)
			}
		})
	}
	for _, invalid := range []string{
		"sqlite_home = 'one'\n'sqlite_home' = 'two'\n",
		"sqlite_home = \"\"\"unfinished\n",
		"[sqlite_home]\npath = 'host'\n",
	} {
		if _, err := WithoutSQLiteHome([]byte(invalid)); err == nil {
			t.Fatalf("accepted ambiguous SQLite configuration: %q", invalid)
		}
	}
}
