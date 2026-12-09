package server

import (
	_ "embed"
	"hash/fnv"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/codicus-labs/idefix/internal/config"
)

// The browser pages are rendered by hand instead of with html/template,
// whose reflection keeps megabytes of dead code in the binary. Every value
// goes through esc.

//go:embed page.html
var pageHTML string

var esc = html.EscapeString

const chevron = `<svg class="chevron" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 3 5 5-5 5"/></svg>`

// writePage sends a page in the shared layout. title is plain text, body
// HTML.
func writePage(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:")
	w.WriteHeader(status)
	w.Write([]byte(strings.NewReplacer("{{TITLE}}", esc(title), "{{BODY}}", body).Replace(pageHTML)))
}

// errorPage tells the browser user why idefix cannot send them back to the
// client: a short title and the value at fault, if any.
func errorPage(w http.ResponseWriter, status int, title, detail string) {
	body := "<h1>" + esc(title) + "</h1>\n"
	if detail != "" {
		body += `<p class="detail">` + esc(detail) + "</p>\n"
	}
	writePage(w, status, title, body)
}

// renderLogin writes the user picker. The form posts to path without the
// query: its hidden fields carry the parameters, which would otherwise
// arrive twice.
func (s *Server) renderLogin(w http.ResponseWriter, path string, client *config.Client, q url.Values) {
	var b strings.Builder
	b.WriteString("<h1>Sign in to <code>" + esc(client.ID) + "</code></h1>\n")
	b.WriteString(`<form method="post" action="` + esc(path) + "\">\n")
	for k := range q {
		if k != "user" {
			b.WriteString(`<input type="hidden" name="` + esc(k) + `" value="` + esc(q.Get(k)) + "\">\n")
		}
	}
	b.WriteString("<ul>\n")
	for _, u := range s.cfg.Users {
		name, _ := u.Claims["name"].(string)
		sub, _ := u.Claims["email"].(string)
		if name == "" {
			name = u.ID
		} else if sub == "" {
			sub = u.ID
		}
		b.WriteString(`<li><button type="submit" name="user" value="` + esc(u.ID) + `">` +
			`<span class="avatar" style="--h:` + strconv.Itoa(hue(u.ID)) + `" aria-hidden="true">` + esc(initials(name)) + `</span>` +
			`<span class="who"><span class="name">` + esc(name) + `</span>`)
		if sub != "" {
			b.WriteString(`<span class="sub">` + esc(sub) + `</span>`)
		}
		b.WriteString("</span>" + chevron + "</button></li>\n")
	}
	b.WriteString("</ul>\n</form>")
	writePage(w, http.StatusOK, "Sign in", b.String())
}

// initials are the first letters of the first and last word of name.
func initials(name string) string {
	words := strings.FieldsFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	if len(words) == 0 {
		return "?"
	}
	first, _ := utf8.DecodeRuneInString(words[0])
	out := string(unicode.ToUpper(first))
	if len(words) > 1 {
		last, _ := utf8.DecodeRuneInString(words[len(words)-1])
		out += string(unicode.ToUpper(last))
	}
	return out
}

// hue gives each user a stable avatar color.
func hue(id string) int {
	h := fnv.New32a()
	h.Write([]byte(id))
	return int(h.Sum32() % 360)
}
