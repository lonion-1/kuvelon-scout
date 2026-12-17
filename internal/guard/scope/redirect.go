package scope

import (
	"errors"
	"net/http"
	"net/url"
)

func RedirectGuard(b Bundle, maxHop int) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxHop {
			return errors.New("too many redirects")
		}
		if !b.Allows(req.URL.Hostname()) {
			return errors.New("redirect out of scope")
		}
		return nil
	}
}

var _ = url.URL{}
