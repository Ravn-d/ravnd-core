package closer

import (
	"errors"
	"fmt"
	"io"
)

func Join(err *error, c io.Closer, what string) {
	if cerr := c.Close(); cerr != nil {
		*err = errors.Join(*err, fmt.Errorf("close %s: %w", what, cerr))
	}
}

func JoinFunc(err *error, closeFn func() error, what string) {
	if cerr := closeFn(); cerr != nil {
		*err = errors.Join(*err, fmt.Errorf("close %s: %w", what, cerr))
	}
}
