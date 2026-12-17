package cli

import (
	"fmt"
	"io"
)

func Banner(w io.Writer, silent bool) {
	if !silent {
		fmt.Fprintln(w, "kuvelon-scout by EazyWhale")
		fmt.Fprintln(w, "Signature~ \U0001f433")
	}
}
