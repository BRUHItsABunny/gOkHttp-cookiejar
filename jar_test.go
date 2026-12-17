package gokhttp_cookiejar

import (
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/publicsuffix"

	gokhttp_constants "github.com/BRUHItsABunny/gOkHttp/constants"
)

func parse(t testing.TB, address string) *url.URL {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func newJar(t testing.TB, path, key string) *CookieJarWrapper {
	t.Helper()
	jar, err := NewCookieJar(path, key, publicsuffix.List)
	if err != nil {
		t.Fatal(err)
	}
	return jar
}

// reload saves a jar and loads it again.
func reload(t testing.TB, jar *CookieJarWrapper) *CookieJarWrapper {
	t.Helper()
	if err := jar.Save(); err != nil {
		t.Fatal(err)
	}
	again := newJar(t, jar.path, jar.encryptionKey)
	if err := again.Load(); err != nil {
		t.Fatal(err)
	}
	return again
}

func text(cookies []*http.Cookie) string {
	var parts []string
	for _, cookie := range cookies {
		parts = append(parts, cookie.String())
	}
	return strings.Join(parts, "; ")
}

func TestCookiesSurvive(t *testing.T) {
	for _, key := range []string{"", "a key"} {
		jar := newJar(t, filepath.Join(t.TempDir(), "new", "folder", "cookies"), key)
		if err := jar.Load(); err != nil {
			t.Fatalf("the first run has no file: %v", err)
		}
		jar.SetCookies(parse(t, "https://login.example.com/account/login"), []*http.Cookie{
			{Name: "sid", Value: "1", Domain: "example.com", Path: "/", MaxAge: 3600, Secure: true, HttpOnly: true},
			{Name: "here", Value: "2"},
			{Name: "short", Value: "3", Path: "/", MaxAge: 1},
		})
		jar.SetCookies(parse(t, "https://[::1]:8080/"), []*http.Cookie{{Name: "ip", Value: "4"}})
		jar = reload(t, reload(t, jar))
		for address, want := range map[string]string{
			"https://api.example.com/":            "sid=1",
			"http://api.example.com/":             "", // it is Secure
			"https://login.example.com/":          "short=3; sid=1",
			"https://login.example.com/account/x": "here=2; short=3; sid=1",
			"https://example.org/":                "",
			"https://[::1]:9090/":                 "ip=4",
		} {
			cookies := jar.Cookies(parse(t, address))
			var got []string
			for _, cookie := range cookies {
				got = append(got, cookie.Name+"="+cookie.Value)
			}
			if !sameSet(got, strings.Split(want, "; ")) {
				t.Errorf("%s: got %q, want %q", address, got, want)
			}
		}
		time.Sleep(1100 * time.Millisecond)
		if got := text(reload(t, jar).Cookies(parse(t, "https://login.example.com/"))); got != "sid=1" {
			t.Errorf("an expired cookie is back: %q", got)
		}
	}
}

func sameSet(a, b []string) bool {
	set := func(list []string) map[string]bool {
		result := map[string]bool{}
		for _, entry := range list {
			if entry != "" {
				result[entry] = true
			}
		}
		return result
	}
	return reflect.DeepEqual(set(a), set(b))
}

// A reloaded jar has to send exactly what the jar of the standard library sends, whatever
// was set, refused, replaced and deleted before.
func TestLikeTheStandardJar(t *testing.T) {
	hosts := []string{"example.com", "login.example.com", "a.login.example.com", "example.co.uk", "www.example.co.uk", "co.uk", "github.io", "me.github.io",
		"127.0.0.1", "[::1]", "localhost", "EXAMPLE.com", "example.com.", "bücher.example", "xn--bcher-kva.example", "example.com:8443"}
	domains := []string{"", "", "", "example.com", ".example.com", "EXAMPLE.COM", "login.example.com", "co.uk", "example.co.uk", "github.io", "me.github.io", "com",
		"127.0.0.1", "::1", "localhost", ".", "..example.com", "example.com.", "bücher.example", "xn--bcher-kva.example", "other.org"}
	paths := []string{"", "/", "/a", "/a/", "/a/b", "a"}
	schemes := []string{"https", "https", "http", "ftp"}
	pick := func(random *rand.Rand, list []string) string { return list[random.Intn(len(list))] }

	for seed := int64(0); seed < 100; seed++ {
		random := rand.New(rand.NewSource(seed))
		var psl cookiejar.PublicSuffixList
		if seed%2 == 0 {
			psl = publicsuffix.List
		}
		standard, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: psl})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "cookies")
		jar, err := NewCookieJar(path, "", psl)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 60; i++ {
			u := parse(t, pick(random, schemes)+"://"+pick(random, hosts)+pick(random, []string{"", "/", "/a", "/a/b", "/a/b/c"}))
			cookie := &http.Cookie{
				Name: pick(random, []string{"x", "y", "z"}), Value: fmt.Sprint(i), Quoted: random.Intn(8) == 0,
				Domain: pick(random, domains), Path: pick(random, paths), Secure: random.Intn(5) == 0, HttpOnly: random.Intn(2) == 0,
			}
			switch random.Intn(6) {
			case 0:
				cookie.MaxAge = -1
			case 1:
				cookie.MaxAge = 1000
			case 2:
				cookie.Expires = time.Now().Add(time.Hour)
			case 3:
				cookie.Expires = time.Now().Add(-time.Hour)
			}
			standard.SetCookies(u, []*http.Cookie{cookie})
			jar.SetCookies(u, []*http.Cookie{cookie})
			if i%25 == 24 {
				if err = jar.Save(); err != nil {
					t.Fatal(err)
				}
				if jar, err = NewCookieJar(path, "", psl); err != nil {
					t.Fatal(err)
				}
				if err = jar.Load(); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, scheme := range schemes {
			for _, host := range hosts {
				for _, p := range []string{"", "/", "/a", "/a/b", "/a/bc", "/a/b/c"} {
					u := parse(t, scheme+"://"+host+p)
					if want, got := text(standard.Cookies(u)), text(jar.Cookies(u)); want != got {
						t.Fatalf("seed %d, %s: got %q, want %q", seed, u, got, want)
					}
				}
			}
		}
	}
}

func TestSaveDuringRequests(t *testing.T) {
	jar := newJar(t, filepath.Join(t.TempDir(), "cookies"), "")
	done := make(chan struct{})
	var group sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		group.Add(1)
		go func(worker int) {
			defer group.Done()
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				default:
				}
				u := &url.URL{Scheme: "https", Host: fmt.Sprintf("host%d.example.com", i%20), Path: "/"}
				jar.SetCookies(u, []*http.Cookie{{Name: fmt.Sprint(worker), Value: fmt.Sprint(i)}})
				jar.Cookies(u)
			}
		}(worker)
	}
	var savers sync.WaitGroup
	for saver := 0; saver < 2; saver++ {
		savers.Add(1)
		go func() {
			defer savers.Done()
			for i := 0; i < 50; i++ {
				if err := jar.Save(); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	savers.Wait()
	close(done)
	group.Wait()
	if got := len(jar.cookies); got > 80 {
		t.Errorf("%d cookies are remembered, there are only 80", got)
	}
	entries, err := os.ReadDir(filepath.Dir(jar.path))
	if err != nil || len(entries) != 1 {
		t.Errorf("something was left behind: %v, %v", entries, err)
	}
}

func TestLegacyFiles(t *testing.T) {
	for name, key := range map[string]string{"v0.3.0.plain": "", "v0.3.0.encrypted": "a test key"} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "cookies")
		if err = os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		jar := newJar(t, path, key)
		if err = jar.Load(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, jar := range []*CookieJarWrapper{jar, reload(t, jar)} {
			if got := text(jar.Cookies(parse(t, "https://login.example.com/account/x"))); !strings.Contains(got, "sid=one") || !strings.Contains(got, "local=two") {
				t.Errorf("%s: got %q", name, got)
			}
			if got := text(jar.Cookies(parse(t, "http://127.0.0.1/"))); got != "ip=three" {
				t.Errorf("%s: got %q", name, got)
			}
		}
		if data, err = os.ReadFile(path); err != nil || !isCurrent(data) {
			t.Errorf("%s was not written in the current format: %v", name, err)
		}
		if key != "" && !errors.Is(loadWith(t, filepath.Join("testdata", name), "another key"), ErrWrongKey) {
			t.Errorf("%s: a wrong key was accepted", name)
		}
	}
}

func loadWith(t *testing.T, path, key string) error {
	t.Helper()
	return newJar(t, path, key).Load()
}

func TestEncryption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cookies")
	jar := newJar(t, path, "key")
	jar.SetCookies(parse(t, "https://example.com/"), []*http.Cookie{{Name: "sid", Value: "very-secret"}})
	save := func() []byte {
		if err := jar.Save(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	first, second := save(), save()
	if strings.Contains(string(first), "very-secret") || string(first) == string(second) {
		t.Error("the cookie can be read, or the same content gives the same file")
	}
	if err := loadWith(t, path, "other"); !errors.Is(err, ErrWrongKey) {
		t.Errorf("wrong key: %v", err)
	}
	if err := loadWith(t, path, ""); !errors.Is(err, ErrEncrypted) {
		t.Errorf("no key: %v", err)
	}
	for at := range second { // every changed byte is noticed
		damaged := append([]byte(nil), second...)
		damaged[at] ^= 1
		if err := os.WriteFile(path, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		if loadWith(t, path, "key") == nil {
			t.Fatalf("a change at byte %d was not noticed", at)
		}
	}
	plain, err := encode(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = loadWith(t, path, "key"); !errors.Is(err, ErrNotEncrypted) {
		t.Errorf("not encrypted: %v", err)
	}
}

// Whatever is in the file, loading it must not end the program, and leaves the jar as it was.
func TestDamagedFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cookies")
	jar := newJar(t, path, "")
	jar.SetCookies(parse(t, "https://example.com/"), []*http.Cookie{{Name: "sid", Value: "1"}})
	if err := jar.Save(); err != nil {
		t.Fatal(err)
	}
	var samples [][]byte
	for _, name := range []string{path, "testdata/v0.3.0.plain", "testdata/v0.3.0.encrypted"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		samples = append(samples, data)
	}
	random := rand.New(rand.NewSource(1))
	for i := 0; i < 900; i++ {
		data := append([]byte(nil), samples[i%3]...)
		data = data[:random.Intn(len(data)+1)]
		for n := random.Intn(4); n > 0 && len(data) > 0; n-- {
			data[random.Intn(len(data))] = byte(random.Intn(256))
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"", "a test key"} {
			loaded := newJar(t, path, key)
			if err := loaded.Load(); err != nil && len(loaded.cookies) != 0 {
				t.Fatalf("a failed Load left %d cookies", len(loaded.cookies))
			}
		}
	}
}

func TestInMemory(t *testing.T) {
	jar := newJar(t, "", "")
	if !errors.Is(jar.Save(), gokhttp_constants.ErrCookieJarNotPersistent) || !errors.Is(jar.Load(), gokhttp_constants.ErrCookieJarNotPersistent) {
		t.Error("a jar without a file can't be saved")
	}
}

func TestPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such permissions")
	}
	path := filepath.Join(t.TempDir(), "folder", "cookies")
	jar := newJar(t, path, "")
	if err := jar.Save(); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: got %v, %v, want %v", name, info.Mode(), err, want)
		}
	}
}
