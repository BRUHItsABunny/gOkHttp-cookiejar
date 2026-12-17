package gokhttp_cookiejar

import (
	"bufio"
	"bytes"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	gokhttp "github.com/BRUHItsABunny/gOkHttp"
	gokhttp_client "github.com/BRUHItsABunny/gOkHttp/client"
)

// rawServer sends exactly these headers, which http.Server would refuse or change, and
// keeps the Cookie headers that it gets, by path.
func rawServer(t *testing.T, answer func(path string) []string) (address string, received func(path string) string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var cookies sync.Map
	serve := func(connection net.Conn) {
		defer func() { _ = connection.Close() }()
		reader := bufio.NewReader(connection)
		first, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		path := strings.Fields(first)[1]
		if u, err := url.Parse(path); err == nil && u.Host != "" { // we are the proxy
			path = u.Path
		}
		cookies.Store(path, "")
		for {
			line, err := reader.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
			if value, found := strings.CutPrefix(line, "Cookie: "); found {
				cookies.Store(path, strings.TrimSuffix(value, "\r\n"))
			}
		}
		status := "200 OK"
		headers := answer(path)
		for _, header := range headers {
			if strings.HasPrefix(header, "Location") {
				status = "302 Found"
			}
		}
		_, _ = fmt.Fprintf(connection, "HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n%s\r\n", status, strings.Join(append(headers, ""), "\r\n"))
	}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go serve(connection)
		}
	}()
	return "http://" + listener.Addr().String(), func(path string) string {
		value, found := cookies.Load(path)
		if !found {
			return "(no request)"
		}
		return value.(string)
	}
}

func get(t *testing.T, client *http.Client, address string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp
}

func TestLikeChrome(t *testing.T) {
	pairs := []string{`json={"a":1,"b":[2]}`, `mid=a"b"c`, `"name"=1`, `cart[x]=2`, `space=a b`, `comma=a,b`, `back=a\b`, "utf=caf\xc3\xa9", `nameless`,
		`whole="a b"`, `plain=1`, `empty=`, `equal=a=b`, `half="a`}
	address, received := rawServer(t, func(path string) []string {
		switch path {
		case "/set":
			var headers []string
			for _, pair := range pairs {
				headers = append(headers, "Set-Cookie: "+pair+"; Path=/")
			}
			return append(headers,
				"Set-Cookie: =; Path=/", "Set-Cookie: __Secure-x; Path=/", "Set-Cookie: long["+strings.Repeat("x", 5000)+"]=1; Path=/",
				"Set-Cookie: deep={\"p\":1}; Path=/set/deep", "Location: /set/deep")
		case "/replace": // deleted by one that net/http reads, then set by one that it doesn't
			return []string{"Set-Cookie: json=x; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT", `Set-Cookie: json={"new":1}; Path=/`}
		case "/delete":
			return []string{`Set-Cookie: json={}; Path=/; Max-Age=0`, "Set-Cookie: plain=x; Path=/; Expires=Thu, 01-Jan-70 00:00:10 GMT"}
		}
		return nil
	})
	path := filepath.Join(t.TempDir(), "cookies")
	jar := newJar(t, path, "a key")
	client, err := gokhttp.NewHTTPClient(NewBrowserJarOption(jar))
	if err != nil {
		t.Fatal(err)
	}
	var warnings bytes.Buffer // net/http complains to the log about what it can't send
	log.SetOutput(&warnings)
	defer log.SetOutput(os.Stderr)

	resp := get(t, client, address+"/set")
	want := strings.Join(pairs, "; ")
	if got := received("/set/deep"); got != `deep={"p":1}; `+want {
		t.Errorf("after the redirect\n got %s\nwant %s", got, `deep={"p":1}; `+want)
	}
	if resp.Request.URL.Path != "/set/deep" || strings.Contains(resp.Request.Header.Get("Cookie"), "json") {
		t.Errorf("the request of the caller was changed: %v", resp.Request.Header)
	}
	get(t, client, address+"/own", &http.Cookie{Name: "own", Value: "1"})
	if got := received("/own"); got != "own=1; "+want {
		t.Errorf("with a cookie of the caller\n got %s\nwant %s", got, "own=1; "+want)
	}

	again := reload(t, jar)
	if client, err = gokhttp.NewHTTPClient(NewBrowserJarOption(jar), NewBrowserJarOption(again)); err != nil {
		t.Fatal(err)
	}
	get(t, client, address+"/reloaded")
	if got := received("/reloaded"); got != want {
		t.Errorf("after a reload\n got %s\nwant %s", got, want)
	}
	get(t, client, address+"/replace")
	get(t, client, address+"/replaced")
	if got := received("/replaced"); !strings.Contains(got, `json={"new":1}`) {
		t.Errorf("the cookie that was set last is lost: %s", got)
	}
	get(t, client, address+"/delete")
	get(t, client, address+"/deleted")
	if got := received("/deleted"); strings.Contains(got, "json") || strings.Contains(got, "plain") || !strings.Contains(got, "cart[x]=2") {
		t.Errorf("after deleting two: %s", got)
	}
	if warnings.Len() > 0 {
		t.Errorf("net/http complained: %s", warnings.String())
	}
	if len(again.received) != 0 {
		t.Errorf("%d cookies are still remembered as received", len(again.received))
	}
}

// Chrome and the proxy have to go together in any order, or the user's own address leaks.
func TestProxyIsUsed(t *testing.T) {
	proxy, received := rawServer(t, func(string) []string { return []string{`Set-Cookie: a={"b":1}; Path=/`} })
	jar := newJar(t, "", "")
	for _, options := range [][]gokhttp_client.Option{
		{gokhttp_client.NewProxyOption(proxy), NewBrowserJarOption(jar)},
		{NewBrowserJarOption(jar), gokhttp_client.NewProxyOption(proxy)},
	} {
		client, err := gokhttp.NewHTTPClient(options...)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/first", "/second"} {
			get(t, client, "http://does-not-exist.invalid"+path)
		}
		if got := received("/second"); got != `a={"b":1}` {
			t.Errorf("the proxy got %q", got)
		}
	}
}

func TestBrowserJarAtOnce(t *testing.T) {
	address, _ := rawServer(t, func(path string) []string {
		return []string{`Set-Cookie: a={"p":"` + path + `"}; Path=/`, "Set-Cookie: b=1; Path=/"}
	})
	jar := newJar(t, filepath.Join(t.TempDir(), "cookies"), "")
	client, err := gokhttp.NewHTTPClient(NewBrowserJarOption(jar))
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for i := 0; i < 20; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			resp, err := client.Get(fmt.Sprint(address, "/", i))
			if err != nil {
				t.Error(err)
				return
			}
			_ = resp.Body.Close()
			if err = jar.Save(); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if len(jar.cookies) != 2 || len(jar.received) != 0 {
		t.Errorf("%d cookies, %d remembered", len(jar.cookies), len(jar.received))
	}
}

func TestParseDate(t *testing.T) {
	want := time.Date(2015, time.October, 21, 7, 28, 0, 0, time.UTC)
	for _, text := range []string{"Wed, 21 Oct 2015 07:28:00 GMT", "Wed, 21-Oct-15 07:28:00 GMT", "Wed Oct 21 07:28:00 2015", "21 october 2015 7:28:0", "2015 Oct 21 07:28:00"} {
		if got, err := parseDate(text); err != nil || !got.Equal(want) {
			t.Errorf("%q: got %v, %v", text, got, err)
		}
	}
	for _, text := range []string{"", "tomorrow", "Wed, 21 Oct 2015", "21 Oct 1500 07:28:00", "41 Oct 2015 07:28:00", "21 Oct 2015 27:28:00", ":: Oct 21 2015"} {
		if got, err := parseDate(text); err == nil {
			t.Errorf("%q: got %v", text, got)
		}
	}
}
