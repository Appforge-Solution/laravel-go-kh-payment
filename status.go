package khpayment

import "strconv"

// PaymentStatus is one of the ten K&H payment lifecycle states.
type PaymentStatus int

// The K&H payment lifecycle (eAPI v1.0 paymentStatus).
const (
	// StatusInitiated means the gateway has created the payment.
	StatusInitiated PaymentStatus = 1
	// StatusInProgress means the payment is being processed.
	StatusInProgress PaymentStatus = 2
	// StatusCancelled means the payment was cancelled.
	StatusCancelled PaymentStatus = 3
	// StatusConfirmed means the payment is authorized and can be closed.
	StatusConfirmed PaymentStatus = 4
	// StatusReversed means the authorization was reversed.
	StatusReversed PaymentStatus = 5
	// StatusDenied means the payment was declined.
	StatusDenied PaymentStatus = 6
	// StatusWaitingForSettlement means an authorized payment is awaiting settlement.
	StatusWaitingForSettlement PaymentStatus = 7
	// StatusSettled means the payment has settled.
	StatusSettled PaymentStatus = 8
	// StatusRefundProcessing means a refund is in progress.
	StatusRefundProcessing PaymentStatus = 9
	// StatusReturned means the gateway has reported a refund.
	StatusReturned PaymentStatus = 10
)

var statusLabels = [...]string{
	"", "Payment initiated", "Payment in progress", "Payment cancelled", "Payment confirmed", "Payment reversed",
	"Payment denied", "Waiting for settlement", "Payment settled", "Refund processing", "Payment returned",
}

// Valid reports whether s is one of the ten documented states.
func (s PaymentStatus) Valid() bool { return s >= StatusInitiated && s <= StatusReturned }

// String returns the payment state label or a description with the unknown status code.
func (s PaymentStatus) String() string {
	if s.Valid() {
		return statusLabels[s]
	}
	return "Unknown payment status " + strconv.Itoa(int(s))
}

// IsPaid reports an authorized card payment: confirmed, waiting for settlement or settled.
func (s PaymentStatus) IsPaid() bool {
	return s == StatusConfirmed || s == StatusWaitingForSettlement || s == StatusSettled
}

// IsFailed reports a payment that ended without money moving.
func (s PaymentStatus) IsFailed() bool {
	return s == StatusCancelled || s == StatusReversed || s == StatusDenied
}

// IsPending reports a payment still waiting for the payer or the gateway (including an in-flight refund).
func (s PaymentStatus) IsPending() bool {
	return s == StatusInitiated || s == StatusInProgress || s == StatusRefundProcessing
}

// IsRefunded reports a completed refund (state 10). State 9 (RefundProcessing) is still pending.
func (s PaymentStatus) IsRefunded() bool { return s == StatusReturned }

// CanClose reports whether payment/close applies (authorized, not yet captured).
func (s PaymentStatus) CanClose() bool { return s == StatusConfirmed }

// CanReverse reports whether payment/reverse applies (before settlement).
func (s PaymentStatus) CanReverse() bool {
	return s == StatusConfirmed || s == StatusWaitingForSettlement
}

// CanRefund reports whether payment/refund applies (settled, or returned when remaining balance allows further partial refunds).
func (s PaymentStatus) CanRefund() bool { return s == StatusSettled || s == StatusReturned }
