package provider

import (
	"encoding"
	"fmt"
)

// ExcludeExpr is a condition in the override-expr syntax, for example
// '.network == "ws" and .tls'. A provider drops the proxies it holds for.
// It sees the proxy's mapping before override, like the other filters.
type ExcludeExpr struct {
	source string
	expr   overrideValueExpr
}

var (
	_ encoding.TextMarshaler   = ExcludeExpr{}
	_ encoding.TextUnmarshaler = (*ExcludeExpr)(nil)
)

// NewExcludeExpr parses source into an ExcludeExpr.
func NewExcludeExpr(source string) (ExcludeExpr, error) {
	tokens, err := lexOverrideExpr(source)
	if err != nil {
		return ExcludeExpr{}, err
	}
	p := overrideExprParser{tokens: tokens}
	if p.peek().kind == overrideTokenEOF {
		return ExcludeExpr{}, fmt.Errorf("expression is empty")
	}
	// conditions and pipelines only: an assignment ('=' typed for '==')
	// would evaluate to the whole mapping, which is true for every proxy
	stages := []overrideValueExpr{}
	for {
		stage, err := p.parseOr()
		if err != nil {
			return ExcludeExpr{}, err
		}
		stages = append(stages, stage)
		if !p.match(overrideTokenPipe) {
			break
		}
	}
	if token := p.peek(); token.kind != overrideTokenEOF {
		return ExcludeExpr{}, p.errorf(token, "unexpected %q", token.text)
	}
	if len(stages) == 1 {
		return ExcludeExpr{source: source, expr: stages[0]}, nil
	}
	return ExcludeExpr{source: source, expr: overridePipelineExpr{stages: stages}}, nil
}

// UnmarshalText parses text into e.
func (e *ExcludeExpr) UnmarshalText(text []byte) error {
	expr, err := NewExcludeExpr(string(text))
	if err != nil {
		return err
	}
	*e = expr
	return nil
}

// MarshalText returns the original expression text.
func (e ExcludeExpr) MarshalText() ([]byte, error) {
	return []byte(e.source), nil
}

// String returns the original expression text.
func (e ExcludeExpr) String() string {
	return e.source
}

// Match reports whether the condition holds for mapping.
func (e ExcludeExpr) Match(mapping map[string]any) (bool, error) {
	value, err := e.expr.eval(mapping)
	if err != nil {
		return false, err
	}
	return overrideTruthy(value), nil
}
