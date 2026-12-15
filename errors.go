package khpayment

import (
	"errors"
	"fmt"
)

// Error kinds. Test with errors.Is.
var (
	// ErrValidation reports a local eAPI rule violation. Nothing was sent.
	ErrValidation = errors.New("khpayment: invalid request")
	// ErrConfiguration reports a missing or invalid account, key or endpoint.
	ErrConfiguration = errors.New("khpayment: invalid configuration")
	// ErrInvalidSignature reports an answer or return callback that failed
	// verification against the gateway public key.
	ErrInvalidSignature = errors.New("khpayment: invalid signature")
	// ErrInvalidResponse reports a malformed answer or an answer for another payment.
	ErrInvalidResponse = errors.New("khpayment: invalid response")
	// ErrTransport reports an HTTP failure. The outcome on the gateway is
	// unknown: query Status before retrying a write.
	ErrTransport = errors.New("khpayment: transport failure")
	// ErrAPI reports a non-200 gateway answer. See [*APIError].
	ErrAPI = errors.New("khpayment: gateway error")
)

// APIError is a non-200 gateway answer. These answers are unsigned by design,
// so treat ResultCode and ResultMessage as diagnostics only.
type APIError struct {
	HTTPStatus    int
	ResultCode    *int
	ResultMessage string
}

// Error formats the HTTP status and any diagnostic result code and message.
func (e *APIError) Error() string {
	msg := fmt.Sprintf("khpayment: gateway returned HTTP %d", e.HTTPStatus)
	if e.ResultCode != nil {
		msg += fmt.Sprintf(" (resultCode %d)", *e.ResultCode)
	}
	if e.ResultMessage != "" {
		msg += ": " + e.ResultMessage
	}
	return msg
}

// Is makes errors.Is(err, ErrAPI) true.
func (e *APIError) Is(target error) bool { return target == ErrAPI }

func fail(kind error, format string, args ...any) error {
	return fmt.Errorf("%w: %s", kind, fmt.Sprintf(format, args...))
}
