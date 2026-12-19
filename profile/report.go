package profile

import (
	"errors"
	"fmt"
)

// ErrViolation identifies a bag that fails one or more profile rules.
var ErrViolation = errors.New("BagIt profile violation")

// IssueCode identifies the reason a profile rule failed.
type IssueCode string

const (
	CodeMissing         IssueCode = "missing"
	CodeNotAllowed      IssueCode = "not-allowed"
	CodeNotRepeatable   IssueCode = "not-repeatable"
	CodeValueNotAllowed IssueCode = "value-not-allowed"
	CodeEmptyDirectory  IssueCode = "empty-directory"
	CodeDataNotEmpty    IssueCode = "data-not-empty"
)

// Issue describes one violation. Use Rule and Code for programmatic decisions.
type Issue struct {
	// Rule is the name used by the BagIt Profiles specification.
	Rule string
	// Code identifies the reason the rule failed.
	Code IssueCode
	// Subject is a bag-relative path, metadata label or manifest algorithm.
	// It is empty for rules about the delivery as a whole.
	Subject string
	// Message describes the problem for a human reader.
	Message string
}

// ValidationError reports a single profile's violations. Count includes
// issues omitted by [ValidationOptions.MaxIssues]. Issues contains the
// retained details in deterministic order.
type ValidationError struct {
	ProfileIdentifier string
	Count             int
	Issues            []Issue
}

// Error summarizes the first issue. Inspect Issues for individual findings.
func (e *ValidationError) Error() string {
	if len(e.Issues) == 0 {
		return fmt.Sprintf("profile %.96q: %d violations", e.ProfileIdentifier, e.Count)
	}
	first := e.Issues[0]
	subject := ""
	if first.Subject != "" && first.Subject != first.Rule {
		subject = fmt.Sprintf(" (%.96q)", first.Subject)
	}
	summary := fmt.Sprintf("profile %.96q: %s%s: %s", e.ProfileIdentifier, first.Rule, subject, first.Message)
	if e.Count > 1 {
		summary += fmt.Sprintf(" (%d more)", e.Count-1)
	}
	return summary
}

func (e *ValidationError) Unwrap() error { return ErrViolation }

// ValidationReport groups findings by profile in the order checked.
type ValidationReport struct {
	// Complete is false if an operational error or cancellation stopped validation.
	Complete bool
	// Failures includes only profiles that finished with violations.
	Failures []*ValidationError
}

// OK reports whether validation finished and every supplied profile passed.
func (r *ValidationReport) OK() bool {
	return r != nil && r.Complete && len(r.Failures) == 0
}

type issueList struct {
	ValidationError
	limit int
}

func newIssueList(identifier string, limit int) *issueList {
	return &issueList{ProfileIdentifier: identifier, limit: limit}
}

func (l *issueList) add(rule string, code IssueCode, subject, message string) {
	l.Count++
	if l.limit == 0 || len(l.Issues) < l.limit {
		l.Issues = append(l.Issues, Issue{Rule: rule, Code: code, Subject: subject, Message: message})
	}
}

func (l *issueList) result() error {
	if l.Count > 0 {
		return &l.ValidationError
	}
	return nil
}
