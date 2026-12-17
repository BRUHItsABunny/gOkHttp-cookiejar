// Package gokhttp_cookiejar is a cookie jar for gOkHttp that can be saved to a file.
package gokhttp_cookiejar

import (
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"

	gokhttp_constants "github.com/BRUHItsABunny/gOkHttp/constants"
)

// JarOption makes a client use a jar.
type JarOption struct {
	Jar *CookieJarWrapper
}

// NewJarOption returns a client option that makes the client use jar.
func NewJarOption(jar *CookieJarWrapper) *JarOption {
	return &JarOption{Jar: jar}
}

// Execute implements the client option of gOkHttp.
func (o *JarOption) Execute(client *http.Client) error {
	client.Jar = o.Jar
	return nil
}

// CookieJarWrapper is an http.CookieJar that can be saved and loaded. It is safe for
// concurrent use, and can be saved while requests are running.
//
// The file is for one program at a time. When two of them save to it, the last one wins.
type CookieJarWrapper struct {
	// jar decides which cookies are sent. It can't list what it has, so cookies remembers it.
	jar *cookiejar.Jar
	psl cookiejar.PublicSuffixList

	// mu is held for a change of jar and cookies together, so that they always agree.
	mu      sync.Mutex
	cookies map[cookieID]storedCookie
	next    uint64
	// received counts the cookies that a browserTransport has set, see strictJar.
	received map[string]int

	// saving makes sure that an older state is never written over a newer one.
	saving        sync.Mutex
	path          string
	encryptionKey string
}

// cookieID is what makes two cookies the same one: the later replaces the earlier.
type cookieID struct{ site, domain, path, name string }

// storedCookie is a cookie with everything that decides where it is sent, and until when.
type storedCookie struct {
	Name     string
	Value    string
	Quoted   bool
	Host     string // that set it
	Domain   string
	HostOnly bool // only for Domain itself, not for what is below it
	Path     string
	Expires  time.Time // zero when the site set no end
	Secure   bool
	HttpOnly bool
	SameSite http.SameSite

	// order is when it was first set, which decides the order in which cookies are sent.
	order uint64
}

func (c storedCookie) expired(now time.Time) bool {
	return !c.Expires.IsZero() && !c.Expires.After(now)
}

// NewCookieJar returns an empty jar. Use Load to fill it from its file.
//
// Without a fileLocation it can't be saved. With an encryptionKey the file is encrypted;
// use a long random key, since a short one can be guessed. psl decides which domains are
// too broad for a cookie, use publicsuffix.List of golang.org/x/net. It can be nil.
func NewCookieJar(fileLocation, encryptionKey string, psl cookiejar.PublicSuffixList) (*CookieJarWrapper, error) {
	if fileLocation != "" {
		// A folder that can't be made is better known now than when there is a login to save.
		if err := os.MkdirAll(filepath.Dir(fileLocation), 0o700); err != nil {
			return nil, fmt.Errorf("os.MkdirAll: %w", err)
		}
	}
	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: psl})
	if err != nil {
		return nil, fmt.Errorf("cookiejar.New: %w", err)
	}
	return &CookieJarWrapper{jar: jar, psl: psl, cookies: map[cookieID]storedCookie{}, path: fileLocation, encryptionKey: encryptionKey}, nil
}

// SetCookies implements http.CookieJar.
func (j *CookieJarWrapper) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.jar.SetCookies(u, cookies)
	if u.Scheme != "http" && u.Scheme != "https" {
		return
	}
	host, err := canonicalHost(u)
	if err != nil {
		return
	}
	now := time.Now()
	for _, cookie := range cookies {
		j.remember(host, defaultPath(u.Path), cookie, now)
	}
}

// Cookies implements http.CookieJar.
func (j *CookieJarWrapper) Cookies(u *url.URL) []*http.Cookie {
	return j.jar.Cookies(u)
}

// Save writes all cookies to the file, also those that the site meant for one session. It
// replaces the file in one step: after a crash there is the old one or the new one.
func (j *CookieJarWrapper) Save() error {
	if j.path == "" {
		return gokhttp_constants.ErrCookieJarNotPersistent
	}
	j.saving.Lock()
	defer j.saving.Unlock()
	data, err := encode(j.snapshot(), j.encryptionKey)
	if err != nil {
		return err
	}
	return replaceFile(j.path, data)
}

// Load adds the cookies of the file to the jar. Call it before the first request, since
// they replace newer ones. Without a file there is nothing to load, which is no error.
// When it returns an error, the jar is as it was.
func (j *CookieJarWrapper) Load() error {
	if j.path == "" {
		return gokhttp_constants.ErrCookieJarNotPersistent
	}
	data, err := os.ReadFile(j.path)
	if os.IsNotExist(err) || (err == nil && len(data) == 0) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("os.ReadFile: %w", err)
	}
	if !isCurrent(data) {
		return j.loadLegacy(data)
	}
	cookies, err := decode(data, j.encryptionKey)
	if err != nil {
		return err
	}
	now := time.Now()
	for _, cookie := range cookies {
		if !cookie.expired(now) {
			j.SetCookies(cookie.origin(), []*http.Cookie{cookie.cookie()})
		}
	}
	return nil
}

// snapshot returns the cookies that are still valid in the order they were set, and forgets
// the others.
func (j *CookieJarWrapper) snapshot() []storedCookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	result := make([]storedCookie, 0, len(j.cookies))
	for id, cookie := range j.cookies {
		if cookie.expired(now) {
			delete(j.cookies, id)
			continue
		}
		result = append(result, cookie)
	}
	sort.Slice(result, func(a, b int) bool { return result[a].order < result[b].order })
	return result
}

// remember does with cookies what the jar did with it. The rules are those of RFC 6265 and
// of net/http/cookiejar, which has no way to ask what it did.
func (j *CookieJarWrapper) remember(host, path string, cookie *http.Cookie, now time.Time) {
	domain, hostOnly, ok := j.domain(host, cookie.Domain)
	if !ok {
		return
	}
	if strings.HasPrefix(cookie.Path, "/") {
		path = cookie.Path
	}
	id := cookieID{site: site(host, domain), domain: domain, path: path, name: cookie.Name}
	stored := storedCookie{
		Name: cookie.Name, Value: cookie.Value, Quoted: cookie.Quoted, Host: host, Domain: domain, HostOnly: hostOnly, Path: path,
		Expires: cookie.Expires, Secure: cookie.Secure, HttpOnly: cookie.HttpOnly, SameSite: cookie.SameSite,
	}
	if cookie.MaxAge > 0 {
		stored.Expires = now.Add(time.Duration(cookie.MaxAge) * time.Second)
	}
	if cookie.MaxAge < 0 || stored.expired(now) {
		delete(j.cookies, id)
		return
	}
	if old, found := j.cookies[id]; found && !old.expired(now) {
		stored.order = old.order
	} else {
		j.next++
		stored.order = j.next
	}
	j.cookies[id] = stored
}

// domain returns which domain a cookie is for, and false when host may not set it.
func (j *CookieJarWrapper) domain(host, domain string) (result string, hostOnly, ok bool) {
	if domain == "" || strings.Contains(host, ":") || net.ParseIP(host) != nil {
		return host, true, domain == "" || domain == host
	}
	domain = strings.TrimPrefix(domain, ".")
	if domain == "" || domain[0] == '.' || domain[len(domain)-1] == '.' || !isASCII(domain) {
		return "", false, false
	}
	domain = strings.ToLower(domain)
	if j.psl != nil {
		// Nobody can set a cookie for all of .com. A host can itself be such a suffix.
		if suffix := j.psl.PublicSuffix(domain); suffix != "" && !below(domain, suffix) {
			return host, true, host == domain
		}
	}
	return domain, false, host == domain || below(host, domain)
}

// site is only set for a domain without a dot, such as localhost, or all of .com. The last is
// only possible without a list of suffixes, and net/http/cookiejar then keeps such cookies
// apart for each site.
func site(host, domain string) string {
	if strings.Contains(domain, ".") {
		return ""
	}
	labels := strings.Split(host, ".")
	return strings.Join(labels[max(0, len(labels)-2):], ".")
}

// origin is a URL that may set the cookie.
func (c storedCookie) origin() *url.URL {
	host := c.Host
	if strings.Contains(host, ":") && host[0] != '[' {
		host = net.JoinHostPort(host, "443")
	}
	return &url.URL{Scheme: "https", Host: host, Path: "/"}
}

func (c storedCookie) cookie() *http.Cookie {
	//nolint:gosec // it has what the site gave it
	result := &http.Cookie{Name: c.Name, Value: c.Value, Quoted: c.Quoted, Path: c.Path, Expires: c.Expires, Secure: c.Secure, HttpOnly: c.HttpOnly, SameSite: c.SameSite}
	if !c.HostOnly {
		result.Domain = c.Domain
	}
	return result
}

func canonicalHost(u *url.URL) (string, error) {
	// net/http/cookiejar keeps the brackets of an IPv6 address without a port.
	host := u.Host
	if strings.Count(host, ":") == 1 || strings.Contains(host, "]:") {
		var err error
		if host, _, err = net.SplitHostPort(host); err != nil {
			return "", fmt.Errorf("net.SplitHostPort: %w", err)
		}
	}
	host = strings.TrimSuffix(host, ".")
	if !isASCII(host) {
		var err error
		if host, err = idna.Punycode.ToASCII(host); err != nil {
			return "", fmt.Errorf("idna.ToASCII: %w", err)
		}
	}
	return strings.ToLower(host), nil
}

// defaultPath is the path of a cookie that doesn't name one: the folder of the URL.
func defaultPath(path string) string {
	if last := strings.LastIndexByte(path, '/'); last > 0 && path[0] == '/' {
		return path[:last]
	}
	return "/"
}

func below(host, domain string) bool { return strings.HasSuffix(host, "."+domain) }

func isASCII(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] >= 0x80 {
			return false
		}
	}
	return true
}
