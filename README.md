# gOkHttp-cookiejar

A cookie jar for [gOkHttp](https://github.com/BRUHItsABunny/gOkHttp) that can be saved to a file, and that can handle cookies the way Chrome does.

```go
jar, err := gokhttp_cookiejar.NewCookieJar("session/cookies", key, publicsuffix.List)
err = jar.Load() // no error when there is no file yet
client, err := gokhttp.NewHTTPClient(
	gokhttp_client.NewProxyOption(proxy),
	gokhttp_cookiejar.NewBrowserJarOption(jar), // last
)
// requests
err = jar.Save()
```

- `Save` can be used while requests are running. It replaces the file in one step.
- Cookies are saved with their domain, path and expiry. Those without an expiry are saved too.
- With a key the file is encrypted with AES-GCM. Use a long random key. Another key gives `ErrWrongKey`.
- Files of v0.3.0 can be loaded. They only have names and values, so a cookie for a whole domain comes back for one host. The next `Save` writes the new format, which v0.3.0 can't read.

## Which option

| | `NewJarOption` | `NewBrowserJarOption` |
|---|---|---|
| `data={"a":1}`, `cart[x]=1`, `name=café` | Dropped by `net/http` | Kept, and sent back as it came |
| `name=a b` | Sent as `name="a b"` | Sent as it came |
| A date that `net/http` can't read | The cookie stays until the program ends | Read like browsers do |
| Place among the options | Anywhere | Last |

`NewBrowserJarOption` wraps the transport. An option after it that replaces the transport, such as ja3spoof, removes it. The proxy option works before and after it. The timeout and some of the TLS options of gOkHttp only work before it.

Read cookies from your jar and not from `client.Jar`, which leaves out those that `net/http` would change.
