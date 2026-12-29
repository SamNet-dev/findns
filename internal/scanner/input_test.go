package scanner

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

func load(t *testing.T, name, content string, failed bool) (Input, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return LoadInput(path, failed)
}

func TestLoadText(t *testing.T) {
	utf16le := func(s string) string {
		b := []byte{0xFF, 0xFE}
		for _, u := range utf16.Encode([]rune(s)) {
			b = append(b, byte(u), byte(u>>8))
		}
		return string(b)
	}
	for name, tt := range map[string]struct {
		in   string
		want string
	}{
		"plain and CRLF":     {"1.1.1.1\r\n8.8.8.8\r\n", "1.1.1.1 8.8.8.8"},
		"no final newline":   {"1.1.1.1", "1.1.1.1"},
		"UTF-8 BOM":          {"\ufeff1.1.1.1\n8.8.8.8", "1.1.1.1 8.8.8.8"},
		"UTF-16":             {utf16le("1.1.1.1\r\n8.8.8.8\r\n"), "1.1.1.1 8.8.8.8"},
		"comments":           {"# x\n1.1.1.1 # a\n1.1.1.2\t# b\n1.1.1.3#c\n  # d\n", "1.1.1.1 1.1.1.2 1.1.1.3"},
		"names after the IP": {"1.1.1.1,one\n8.8.8.8 google\n9.9.9.9;x", "1.1.1.1 8.8.8.8 9.9.9.9"},
		"ports":              {"1.1.1.1:53\n8.8.8.8:5353\n[::1]:53\n[::2]\n::3", "1.1.1.1 8.8.8.8 ::1 ::2 ::3"},
		"duplicates":         {"1.1.1.1\n1.1.1.1\n::1\n0:0:0:0:0:0:0:1", "1.1.1.1 ::1"},
		"invalid":            {"hello\n1.2.3\n1.1.1.300\n1.1.1.1/33\n-f\n1.1.1.1", "1.1.1.1"},
		"DoH":                {"https://dns.google/dns-query # g\nhttps://a.b/x#y", "https://dns.google/dns-query https://a.b/x#y"},
		"ranges":             {"1.1.1.0/30\n2.2.2.2/31\n3.3.3.3/32\n1.1.1.1", "1.1.1.1 1.1.1.2 2.2.2.2 2.2.2.3 3.3.3.3"},
		"last range":         {"255.255.255.252/30", "255.255.255.253 255.255.255.254"},
		"IPv6 range":         {"2001:db8::/126", "2001:db8:: 2001:db8::1 2001:db8::2 2001:db8::3"},
		"empty":              {"", ""},
	} {
		in, err := load(t, "l.txt", tt.in, false)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got := strings.Join(in.Entries, " "); got != tt.want {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
	for _, huge := range []string{"0.0.0.0/0", "2001:db8::/64", "::/0", "1.0.0.0/8\n2.0.0.0/24"} {
		if _, err := load(t, "l.txt", huge, false); err == nil {
			t.Errorf("%s: no error", huge)
		}
	}
	if _, err := LoadInput("/nope", false); err == nil {
		t.Error("no error for a missing file")
	}
}

func TestLoadJSON(t *testing.T) {
	const js = `{"passed":[{"ip":"1.1.1.1"},{"ip":"1.1.1.1"},{"ip":""},{"ip":"-f"},{"ip":"1.0.0.0/8"},{"ip":"https://d/dns-query"}],
		"partial":[{"ip":"3.3.3.3"}],"failed":[{"ip":"2.2.2.2"},{"ip":"1.1.1.1"}]}`
	in, err := load(t, "r.JSON", "\ufeff"+js, false)
	if want := []string{"1.1.1.1", "https://d/dns-query"}; err != nil || !reflect.DeepEqual(in.Entries, want) {
		t.Errorf("%v %v", in, err)
	}
	in, _ = load(t, "r.json", js, true)
	if got := strings.Join(in.Entries, " "); got != "1.1.1.1 https://d/dns-query 3.3.3.3 2.2.2.2" {
		t.Error(got)
	}
	if _, err := load(t, "r.json", "{", false); err == nil {
		t.Error("no error for broken JSON")
	}
}

func TestOnly(t *testing.T) {
	for doh, want := range map[bool]string{false: "1.1.1.1", true: "https://x/dns-query"} {
		in := Input{Entries: []string{"1.1.1.1", "https://x/dns-query"}}
		in.Only(doh)
		if len(in.Entries) != 1 || in.Entries[0] != want || len(in.Notes) != 1 {
			t.Errorf("doh=%v: %+v", doh, in)
		}
	}
}
