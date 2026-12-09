package secant

import (
	"errors"
	"fmt"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// RetireError reports that a SKIPSAME or REPLACE call wrote everything it had
// to write, but failed to delete some of the bundles those writes superseded.
// Each subject then lists both its new bundle and the leftover, and the next
// SKIPSAME or REPLACE run tries the delete again.
//
// A call returns a *RetireError only when failed deletes are all that went
// wrong. When anything else failed too (signing, a write, listing referrers,
// pruning a fallback-tag index), it returns that error instead, so a caller
// that tolerates a *RetireError never tolerates a failed write.
type RetireError struct {
	// Failures lists every failed delete of the call.
	Failures []RetireFailure
}

// RetireFailure is one failed delete of a superseded bundle.
type RetireFailure struct {
	// Subject is the digest the bundle is a referrer of.
	Subject name.Digest
	// Referrer is the digest of the bundle that could not be deleted.
	Referrer v1.Hash
	// StatusCode is the registry's HTTP status for the refused DELETE (or for
	// a refused token exchange for the delete scope), or 0 when the delete got
	// no HTTP response, as on a network error or a cancelled context.
	StatusCode int
	// Err is the error from the delete.
	Err error
}

func (f RetireFailure) Error() string {
	return fmt.Sprintf("deleting superseded referrer %s of %q: %v", f.Referrer, f.Subject.String(), f.Err)
}

func (f RetireFailure) Unwrap() error { return f.Err }

func (e *RetireError) Error() string {
	msgs := make([]string, len(e.Failures))
	for i, f := range e.Failures {
		msgs[i] = f.Error()
	}
	return strings.Join(msgs, "\n")
}

// Unwrap returns the error of each failed delete.
func (e *RetireError) Unwrap() []error {
	errs := make([]error, len(e.Failures))
	for i, f := range e.Failures {
		errs[i] = f.Err
	}
	return errs
}

func newRetireFailure(subject name.Digest, referrer v1.Hash, err error) RetireFailure {
	status := 0
	if terr, ok := errors.AsType[*transport.Error](err); ok {
		status = terr.StatusCode
	}
	return RetireFailure{Subject: subject, Referrer: referrer, StatusCode: status, Err: err}
}

// mergeErrors combines the errors of the parts of one call. It returns nil when
// every part succeeded, a single *RetireError holding every failed delete when
// failed deletes are all that went wrong, and otherwise the other errors, with
// the failed deletes kept only as text so that errors.As finds no *RetireError.
//
// Callers keep a *RetireError bare, never wrapped, so that it is recognised
// here and so that a wrapping error cannot carry one beside another failure.
func mergeErrors(errs ...error) error {
	var failures []RetireFailure
	var others []error
	for _, err := range errs {
		if err == nil {
			continue
		}
		if re, ok := err.(*RetireError); ok { //nolint:errorlint // a RetireError is never wrapped; see above.
			failures = append(failures, re.Failures...)
			continue
		}
		others = append(others, err)
	}
	switch {
	case len(others) > 0:
		if len(failures) > 0 {
			others = append(others, errors.New((&RetireError{Failures: failures}).Error()))
		}
		if len(others) == 1 {
			return others[0]
		}
		return errors.Join(others...)
	case len(failures) > 0:
		return &RetireError{Failures: failures}
	default:
		return nil
	}
}

// isRetireError reports whether err is a bare *RetireError, as mergeErrors
// returns when failed deletes are all that went wrong.
func isRetireError(err error) bool {
	_, ok := err.(*RetireError) //nolint:errorlint // a RetireError is never wrapped; see mergeErrors.
	return ok
}
