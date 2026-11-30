//go:build !unix

package selfupdate

import "errors"

func ExecSelf(exePath string) error {
	return errors.New("in-place restart is only supported on Unix")
}
