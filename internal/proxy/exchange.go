package proxy

import (
	"bytes"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"sync"

	"github.com/freehold-earth/freehold/internal/audit"
	"github.com/freehold-earth/freehold/internal/receipt"
	"github.com/freehold-earth/freehold/internal/spal"
)

// exchange is the state of one request and its response.
type exchange struct {
	// conditions is the conditions the operator has committed to for the request.
	// It is nil unless the request was made under terms and accepted.
	conditions *spal.Conditions

	// finished is true once the exchange has ended.
	finished bool

	// id is the ID of the request, or nil when it has none.
	id jsontext.Value

	// method is the method of the request.
	method string

	// mu guards finished.
	mu sync.Mutex

	// proxy is the proxy that handles the request.
	proxy *Proxy

	// requestID is the operator's ID for an accepted request.
	requestID string

	// said is the terms label of the request, or nil when the request has no well-formed label.
	said *sent
}

// maxNumberBytes is the maximum length of a numeric ID that is compared by value.
const maxNumberBytes = 64

var (
	// errAnsweredTwice is the error for a second response to one request.
	errAnsweredTwice = errors.New("the server answered one request twice")

	// errUnrecorded is the error for a receipt that could not be written to the audit record.
	errUnrecorded = errors.New("the receipt could not be recorded")
)

// advertise sets advertised in a discovery result, under the terms extension.
func advertise(result map[string]jsontext.Value, advertised advertisement) error {
	capabilities := make(map[string]jsontext.Value)
	if written, ok := result[memberCapabilities]; ok {
		if written.Kind() != '{' || json.Unmarshal(written, &capabilities) != nil {
			return errors.New("the server's capabilities are not one JSON object")
		}
	}
	if err := setMember(capabilities, memberExtensions, extensionID, advertised); err != nil {
		return err
	}

	var err error
	result[memberCapabilities], err = json.Marshal(capabilities, json.Deterministic(true))

	return err
}

// committed returns the commitment for an accepted request.
func (e *exchange) committed() commitment {
	return commitment{
		RequestID:        e.requestID,
		TermsHash:        hex.EncodeToString(e.said.termsHash[:]),
		ContextScope:     e.said.scope,
		Custody:          e.conditions.Custody,
		RetentionSeconds: e.conditions.RetentionSeconds,
		Training:         e.conditions.Training,
		Aggregation:      e.conditions.Aggregation,
		Resale:           e.conditions.Resale,
	}
}

// end ends the exchange and reports whether this call ended it.
// It is idempotent: only the first call has an effect.
// For an accepted request it records outcome, with signed when the request was served.
// It returns an error when this call ended the exchange and could not record that.
func (e *exchange) end(outcome audit.Outcome, signed *receipt.Receipt) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.finished {
		return false, nil
	}
	e.finished = true

	if e.conditions == nil {
		return true, nil
	}
	entry := e.entry(outcome)
	entry.Receipt = signed

	return true, e.proxy.audit.Record(entry)
}

// entry returns the audit entry for an accepted request with the given outcome.
func (e *exchange) entry(outcome audit.Outcome) audit.Entry {
	return audit.Entry{
		Time:         e.proxy.now().UTC(),
		Outcome:      outcome,
		Method:       e.method,
		RequestID:    e.requestID,
		TermsHash:    hex.EncodeToString(e.said.termsHash[:]),
		Nonce:        hex.EncodeToString(e.said.nonce[:]),
		ContextScope: e.said.scope,
		Conditions:   e.conditions,
	}
}

// fail ends the exchange with an accepted request recorded as failed, and reports whether this call ended it.
// It has no effect on an exchange that has ended.
func (e *exchange) fail() bool {
	ended, err := e.end(audit.OutcomeFailed, nil)
	if err != nil {
		// The accepted entry is already recorded, so only the outcome is lost.
		e.proxy.logger.Error("recording that a request failed", "error", err)
	}

	return ended
}

// rewrite returns message with the operator's advertisement added to a discovery result,
// and a signed receipt added to the result of an accepted request.
// A message that is not a response is returned unchanged.
// A response ends the exchange and records an accepted request as served, or as failed when it is an error.
// It returns an error for a response to a different request, for a second response to this request,
// and for a receipt that cannot be recorded.
func (e *exchange) rewrite(message []byte) ([]byte, error) {
	var members map[string]jsontext.Value
	// The decoder's error can quote the message, so it is not returned.
	if jsontext.Value(message).Kind() != '{' || json.Unmarshal(message, &members) != nil {
		return nil, errors.New("the server's message is not one JSON object")
	}
	if _, ok := members[memberMethod]; ok {
		return message, nil
	}
	written, ok := members[memberResult]
	// An error response may have no ID, because the server could not identify the request.
	if answered := members[memberID]; !sameID(answered, e.id) && (ok || answered.Kind() != 'n' && answered != nil) {
		return nil, errors.New("the server answered a request other than the one it was sent")
	}
	if !ok {
		if !e.fail() {
			return nil, errAnsweredTwice
		}

		return message, nil
	}
	var result map[string]jsontext.Value
	if written.Kind() != '{' || json.Unmarshal(written, &result) != nil {
		return nil, errors.New("the server's result is not one JSON object")
	}

	if e.method == methodDiscover {
		if err := advertise(result, e.proxy.advertised); err != nil {
			return nil, err
		}
	}
	var signed *receipt.Receipt
	if e.conditions != nil {
		made, err := e.sign()
		if err != nil {
			return nil, err
		}
		if err := setMember(result, memberMeta, keyReceipt, made); err != nil {
			return nil, err
		}
		signed = &made
	}

	var err error
	if members[memberResult], err = json.Marshal(result, json.Deterministic(true)); err != nil {
		return nil, fmt.Errorf("encoding the server's result: %w", err)
	}
	rewritten, err := json.Marshal(members, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("encoding the server's response: %w", err)
	}
	if err := e.serve(signed); err != nil {
		return nil, err
	}

	return rewritten, nil
}

// rewrites reports whether the response to this request needs rewriting.
func (e *exchange) rewrites() bool {
	return e.conditions != nil || e.method == methodDiscover
}

// sameID reports whether a and b are the same JSON-RPC ID.
// Two strings are the same when their text is equal, and two numbers when their values are equal.
// A value that is neither a string nor a number is not an ID.
func sameID(a jsontext.Value, b jsontext.Value) bool {
	if a.Kind() != b.Kind() {
		return false
	}

	switch a.Kind() {
	case '"':
		var left, right string

		return json.Unmarshal(a, &left) == nil && json.Unmarshal(b, &right) == nil && left == right
	case '0':
		// Numbers are compared as exact rationals, because a float cannot hold every ID.
		// A long number or one with an exponent is compared as written, which bounds the cost.
		if len(a) > maxNumberBytes || len(b) > maxNumberBytes || bytes.ContainsAny(a, "eE") ||
			bytes.ContainsAny(b, "eE") {
			return bytes.Equal(a, b)
		}
		left, leftOK := new(big.Rat).SetString(string(a))
		right, rightOK := new(big.Rat).SetString(string(b))

		return leftOK && rightOK && left.Cmp(right) == 0
	default:
		return false
	}
}

// serve ends the exchange with an accepted request recorded as served, with signed as its receipt.
// It returns errAnsweredTwice for an exchange that has ended, and errUnrecorded when the record cannot be written.
// NOTE: The caller must not release signed when serve returns an error.
func (e *exchange) serve(signed *receipt.Receipt) error {
	ended, err := e.end(audit.OutcomeServed, signed)
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w", errUnrecorded, err)
	case !ended:
		return errAnsweredTwice
	}

	return nil
}

// setMember sets object[name][key] to value.
// It returns an error when object[name] is present and is not a JSON object.
func setMember(object map[string]jsontext.Value, name string, key string, value any) error {
	inner := make(map[string]jsontext.Value)
	if written, ok := object[name]; ok {
		if written.Kind() != '{' || json.Unmarshal(written, &inner) != nil {
			return fmt.Errorf("the server's %s is not one JSON object", name)
		}
	}

	var err error
	if inner[key], err = json.Marshal(value); err != nil {
		return err
	}
	object[name], err = json.Marshal(inner, json.Deterministic(true))

	return err
}

// sign returns the operator's receipt for an accepted request, with the current time as the served time.
func (e *exchange) sign() (receipt.Receipt, error) {
	signed, err := receipt.Sign(e.proxy.key, receipt.Statement{
		Commitment: e.said.commitment,
		Conditions: *e.conditions,
		Nonce:      e.said.nonce,
		RequestID:  e.requestID,
		ServedAt:   e.proxy.now(),
		TermsHash:  e.said.termsHash,
	})
	if err != nil {
		return receipt.Receipt{}, fmt.Errorf("signing a receipt: %w", err)
	}

	return signed, nil
}
