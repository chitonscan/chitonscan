package mdcompat

import (
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
)

// maxPasswords is how many archive passwords a request may give, and maxHeader how long a header that carries an
// address, a name or a password may be before it is read.
const (
	maxPasswords = 10
	maxHeader    = 8192
)

// passwordHeader matches archivepwd, archivepwd1 … archivepwdN, in any case.
var passwordHeader = regexp.MustCompile(`(?i)^archivepwd([0-9]*)$`)

// upload is POST /file: the raw body as an upload, or, with downloadfrom, an artefact to fetch. It is always
// asynchronous.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil && strings.HasPrefix(t, "multipart/") {
		return problem.With(problem.Schema, "a multipart upload is not supported: send the file as the request body")
	}
	name, err := decode(r.Header.Get("filename"))
	if err != nil {
		return err
	}
	passwords, err := archivePasswords(r.Header)
	if err != nil {
		return err
	}
	// Header values given more than once are one list, as HTTP reads them, which is not a JSON object: it is dropped.
	metadata := strings.Join(r.Header.Values("metadata"), ", ")
	callback := r.Header.Get("callbackurl")
	download := r.Header.Get("downloadfrom")
	if len(callback) > maxHeader || len(download) > maxHeader {
		return problem.With(problem.Schema, "an address is at most 8 KiB")
	}
	settings := h.settings()

	sub := Submission{
		Name: name, Passwords: passwords, CallbackURL: callback, Metadata: metadata,
		SetReadDeadline: http.NewResponseController(w).SetReadDeadline,
	}
	if download != "" {
		sub.DownloadFrom, sub.ExpiresAt = download, time.Now().Add(time.Duration(settings.ScanMaxWait))
	} else {
		sub.Body, sub.Length = r.Body, r.ContentLength
	}

	// ChitonScan-Group names the group, and is refused if the caller cannot submit to it. rule and workflow may name
	// one, and are ignored when they do not name one the caller can submit to.
	sub.Group = r.Header.Get("ChitonScan-Group")
	hinted := ""
	if sub.Group == "" {
		hinted = cmpOr(r.Header.Get("rule"), r.Header.Get("workflow"))
		sub.Group = hinted
	}
	id, err := h.in.Submit(r.Context(), p, sub)
	if hinted != "" && problem.Classify(err, 0).Code == problem.GroupForbidden {
		// Nothing was read of the body: the group is checked before it.
		sub.Group, sub.Again = "", true
		id, err = h.in.Submit(r.Context(), p, sub)
	}
	if err != nil {
		return err
	}
	write(w, http.StatusOK, map[string]string{"data_id": dataID(id)})
	return nil
}

// cmpOr is the first of the values that is not empty.
func cmpOr(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// decode URL-decodes a header value.
func decode(v string) (string, error) {
	out, err := url.PathUnescape(v)
	if err != nil {
		return "", problem.With(problem.Schema, "a header is not URL-encoded")
	}
	return out, nil
}

// archivePasswords is the passwords of the archivepwd… headers, URL-decoded, in order: archivepwd first, then by
// number. An empty one is no password.
func archivePasswords(h http.Header) ([]string, error) {
	type numbered struct {
		n              int
		name, password string
	}
	var found []numbered
	for name, values := range h {
		m := passwordHeader.FindStringSubmatch(name)
		if m == nil || len(values) == 0 {
			continue
		}
		n := 0
		if m[1] != "" {
			var err error
			if n, err = strconv.Atoi(m[1]); err != nil || n < 1 {
				return nil, problem.With(problem.Schema, "an archive password header has a number that is not valid")
			}
		}
		if len(values[0]) > maxHeader {
			return nil, problem.With(problem.Schema, "an archive password is at most 1,024 bytes")
		}
		password, err := decode(values[0])
		if err != nil {
			return nil, err
		}
		if password != "" {
			found = append(found, numbered{n, name, password})
		}
	}
	if len(found) > maxPasswords {
		return nil, problem.With(problem.Schema, "there are at most 10 archive passwords")
	}
	slices.SortFunc(found, func(a, b numbered) int {
		if a.n != b.n {
			return a.n - b.n
		}
		return strings.Compare(a.name, b.name)
	})
	var out []string
	for _, f := range found {
		out = append(out, f.password)
	}
	return out, nil
}
