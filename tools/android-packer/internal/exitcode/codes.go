package exitcode

import "fmt"

// CI/CD exit codes for deterministic pipeline halting and diagnostics.
const (
	Success          = 0
	ErrCLI           = 2
	ErrInputInvalid  = 3
	ErrBinaryFormat  = 4
	ErrKeyManagement = 5
	ErrCrypto        = 6
	ErrTargetPack    = 7
	ErrStorage       = 8
	ErrVerification  = 9
)

// PackerError associates an error with a specific CI/CD exit code and pipeline stage.
type PackerError struct {
	Code  int
	Stage string
	Err   error
}

func (e *PackerError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("[%s] exit_code=%d", e.Stage, e.Code)
	}
	return fmt.Sprintf("[%s] (exit_code=%d): %v", e.Stage, e.Code, e.Err)
}

func (e *PackerError) Unwrap() error {
	return e.Err
}

// New constructs a typed PackerError.
func New(code int, stage string, err error) *PackerError {
	return &PackerError{Code: code, Stage: stage, Err: err}
}

// Wrapf constructs a formatted PackerError.
func Wrapf(code int, stage, format string, args ...any) *PackerError {
	return &PackerError{Code: code, Stage: stage, Err: fmt.Errorf(format, args...)}
}

// CodeOf extracts the CI/CD exit code from an error, defaulting to ErrTargetPack.
func CodeOf(err error) int {
	if err == nil {
		return Success
	}
	if pe, ok := err.(*PackerError); ok {
		return pe.Code
	}
	return ErrTargetPack
}
