package gokhttp_cookiejar

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// BrowserJarOption makes a client use a jar, and handle cookies the way Chrome does.
//
// net/http is stricter than browsers. It drops a cookie that it receives with a quote, a
// backslash or a letter that isn't ASCII in its value, or a bracket in its name, such as
// data={"a":1} or cart[x]=1, before any jar sees it. When sending, it puts quotes around a
// value with a space or a comma. With this option those cookies are kept, and are sent back
// as they came.
type BrowserJarOption struct {
	Jar *CookieJarWrapper
}

// NewBrowserJarOption returns a client option that makes the client use jar like Chrome
// would. Use it in place of NewJarOption.
//
// It wraps the client's transport, so add it last: an option that replaces the transport,
// such as ja3spoof, would remove it, and the timeout and some of the TLS options of gOkHttp
// don't reach a transport that is wrapped. Read cookies from jar and not from client.Jar,
// which leaves out those that net/http would change.
func NewBrowserJarOption(jar *CookieJarWrapper) *BrowserJarOption {
	return &BrowserJarOption{Jar: jar}
}

// Execute implements the client option of gOkHttp.
func (o *BrowserJarOption) Execute(client *http.Client) error {
	next := client.Transport
	if old, ok := next.(*browserTransport); ok {
		next = old.Transport
	}
	if next == nil {
		next = http.DefaultTransport
	}
	client.Transport = &browserTransport{Transport: next, jar: o.Jar}
	client.Jar = strictJar{o.Jar}
	return nil
}

// strictJar is what http.Client gets. It deals with the cookies that net/http gets right,
// so that those still work when something replaces the transport.
type strictJar struct{ jar *CookieJarWrapper }

// Cookies implements http.CookieJar.
func (s strictJar) Cookies(u *url.URL) []*http.Cookie {
	var strict []*http.Cookie
	for _, cookie := range s.jar.Cookies(u) {
		if isStrict(cookie) {
			strict = append(strict, cookie)
		}
	}
	return strict
}

// SetCookies implements http.CookieJar. Cookies that browserTransport has set already are
// skipped: setting them again could undo what came after them in the same response.
func (s strictJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	var left []*http.Cookie
	for _, cookie := range cookies {
		if !s.jar.wasReceived(u, cookie.Raw) {
			left = append(left, cookie)
		}
	}
	if len(left) > 0 {
		s.jar.SetCookies(u, left)
	}
}

// browserTransport sends and receives the cookies that net/http would change or drop.
type browserTransport struct {
	// Transport has this name because options of gOkHttp, such as the proxy, look for it to
	// find the transport inside.
	Transport http.RoundTripper
	jar       *CookieJarWrapper
}

// RoundTrip implements http.RoundTripper.
func (t *browserTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u := *req.URL // like http.Client, which takes the host of the request if that has one
	if req.Host != "" {
		u.Host = req.Host
	}
	sent := req
	if header, changed := cookieHeader(req.Header.Get("Cookie"), t.jar.Cookies(&u)); changed {
		sent = req.WithContext(req.Context()) // a copy: the request belongs to the caller
		sent.Header = req.Header.Clone()
		if sent.Header == nil {
			sent.Header = http.Header{}
		}
		sent.Header.Set("Cookie", header)
	}
	resp, err := t.Transport.RoundTrip(sent)
	if err != nil {
		return nil, err //nolint:wrapcheck // http.Client looks at what kind of error it is
	}
	if sent != req && resp.Request == sent {
		resp.Request = req
	}
	t.jar.receive(&u, resp)
	return resp, nil
}

// CloseIdleConnections is what http.Client.CloseIdleConnections looks for.
func (t *browserTransport) CloseIdleConnections() {
	if next, ok := t.Transport.(interface{ CloseIdleConnections() }); ok {
		next.CloseIdleConnections()
	}
}

// cookieHeader returns the header with all cookies, where http.Client only added the strict
// ones to what the caller had in it. It keeps the order, longest path first.
func cookieHeader(header string, cookies []*http.Cookie) (string, bool) {
	var strict, loose, all []string
	for _, cookie := range cookies {
		pair := rawPair(cookie)
		all = append(all, pair)
		if isStrict(cookie) {
			strict = append(strict, pair)
		} else {
			loose = append(loose, pair)
		}
	}
	if len(loose) == 0 {
		return header, false
	}
	own, found := strings.CutSuffix(header, strings.Join(strict, "; "))
	if !found || (own != "" && len(strict) > 0 && !strings.HasSuffix(own, "; ")) {
		// Another request changed the jar in between. What is there is right, as far as it goes.
		own, all = header, loose
	}
	if own = strings.TrimSuffix(own, "; "); own != "" {
		all = append([]string{own}, all...)
	}
	return strings.Join(all, "; "), true
}

// rawPair is a cookie the way the site sent it.
func rawPair(cookie *http.Cookie) string {
	value := cookie.Value
	if cookie.Quoted {
		value = `"` + value + `"`
	}
	if cookie.Name == "" {
		return value
	}
	return cookie.Name + "=" + value
}

// isStrict tells if net/http sends the cookie as it is.
func isStrict(cookie *http.Cookie) bool {
	if cookie.Name == "" || (!cookie.Quoted && strings.ContainsAny(cookie.Value, " ,")) {
		return false
	}
	for i := 0; i < len(cookie.Value); i++ {
		if b := cookie.Value[i]; b < 0x20 || b >= 0x7f || b == '"' || b == ';' || b == '\\' {
			return false
		}
	}
	return true
}

// maxReceived is far more than the cookies of all responses that are read at one time.
const maxReceived = 10_000

func receivedKey(u *url.URL, raw string) string { return u.Host + u.Path + "\n" + raw }

// receive sets all cookies of a response, in their order.
func (j *CookieJarWrapper) receive(u *url.URL, resp *http.Response) {
	lines := resp.Header["Set-Cookie"]
	if len(lines) == 0 {
		return
	}
	var cookies []*http.Cookie
	for _, line := range lines {
		if cookie, ok := parseSetCookie(line); ok {
			cookies = append(cookies, cookie)
		}
	}
	j.SetCookies(u, cookies)

	// http.Client is going to set these as well.
	again := resp.Cookies()
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.received == nil || len(j.received) > maxReceived {
		j.received = map[string]int{}
	}
	for _, cookie := range again {
		j.received[receivedKey(u, cookie.Raw)]++
	}
}

// wasReceived tells once for every time that receive has set a cookie.
func (j *CookieJarWrapper) wasReceived(u *url.URL, raw string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	key := receivedKey(u, raw)
	count := j.received[key]
	if count > 1 {
		j.received[key] = count - 1
	} else {
		delete(j.received, key)
	}
	return count > 0
}

// maxPair is how long the name and value of a cookie can be together, as in Chrome.
const maxPair = 4096

// parseSetCookie reads a Set-Cookie header with the rules of Chrome, which takes nearly
// everything: https://chromium.googlesource.com/chromium/src/+/main/net/cookies/parsed_cookie.cc
func parseSetCookie(line string) (*http.Cookie, bool) {
	for i := 0; i < len(line); i++ {
		if b := line[i]; (b < 0x20 && b != '\t') || b == 0x7f {
			return nil, false
		}
	}
	cookie, err := http.ParseSetCookie(line) //nolint:gosec // the site decides
	if err != nil {
		pair, attributes, _ := strings.Cut(line, ";")
		name, value, found := strings.Cut(pair, "=")
		if !found { // it has no name
			name, value = "", pair
		}
		name, value = strings.Trim(name, " \t"), strings.Trim(value, " \t")
		if name+value == "" || len(name)+len(value) > maxPair {
			return nil, false
		}
		if lower := strings.ToLower(value); name == "" && (strings.HasPrefix(lower, "__secure-") || strings.HasPrefix(lower, "__host-")) {
			return nil, false // it would look like a cookie that a site can trust
		}
		// The attributes are no different, so let net/http read those.
		if cookie, err = http.ParseSetCookie("x=y;" + attributes); err != nil {
			return nil, false
		}
		cookie.Name, cookie.Value, cookie.Quoted, cookie.Raw = name, value, false, line
	}
	if cookie.Expires.IsZero() && cookie.RawExpires != "" {
		if expires, err := parseDate(cookie.RawExpires); err == nil {
			cookie.Expires = expires
		}
	}
	return cookie, true
}

// parseDate reads a date the way RFC 6265 (5.1.1) wants it: by what its parts look like, in
// any order. net/http only knows two forms, and then keeps cookies that a site deletes.
func parseDate(text string) (time.Time, error) {
	var day, year int
	var month time.Month
	clock := ""
	for _, part := range strings.FieldsFunc(text, isDateDelimiter) {
		digits := len(part) - len(strings.TrimLeft(part, "0123456789"))
		number, _ := strconv.Atoi(part[:min(digits, 4)])
		switch {
		case clock == "" && strings.Count(part, ":") == 2:
			clock = part
		case day == 0 && (digits == 1 || digits == 2):
			day = number
		case month == 0 && monthOf(part) != 0:
			month = monthOf(part)
		case year == 0 && digits >= 2 && digits <= 4:
			year = fullYear(number, digits)
		}
	}
	var hour, minute, second int
	if _, err := fmt.Sscanf(clock, "%d:%d:%d", &hour, &minute, &second); err != nil {
		return time.Time{}, fmt.Errorf("no time in %q: %w", text, err)
	}
	if day < 1 || day > 31 || month == 0 || year < 1601 || hour > 23 || minute > 59 || second > 59 {
		return time.Time{}, fmt.Errorf("%q is not a date", text)
	}
	return time.Date(year, month, day, hour, minute, second, 0, time.UTC), nil
}

// fullYear makes 1970 of 70, and 2069 of 69.
func fullYear(year, digits int) int {
	switch {
	case digits != 2:
		return year
	case year < 70:
		return year + 2000
	}
	return year + 1900
}

func isDateDelimiter(r rune) bool {
	return r == '\t' || (r >= 0x20 && r <= 0x2f) || (r >= 0x3b && r <= 0x40) || (r >= 0x5b && r <= 0x60) || (r >= 0x7b && r <= 0x7e)
}

func monthOf(part string) time.Month {
	for month := time.January; month <= time.December; month++ {
		if len(part) >= 3 && strings.EqualFold(part[:3], month.String()[:3]) {
			return month
		}
	}
	return 0
}
