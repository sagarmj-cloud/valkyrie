// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sagar Jadhav

package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"valkyrie/gateway/internal/audit"
	"valkyrie/gateway/internal/credentials"
	"valkyrie/gateway/internal/mcpjson"
	"valkyrie/gateway/internal/policy"
)

const egressRule = "valkyrie/data_egress/decision"

// pdpFunc is a PDP whose answer, including an error, is decided per rule.
type pdpFunc func(rule string, in map[string]any) (policy.Decision, error)

func (f pdpFunc) Decide(_ context.Context, rule string, in map[string]any) (policy.Decision, error) {
	return f(rule, in)
}

func allowed(obligations map[string]any) policy.Decision {
	if obligations == nil {
		obligations = map[string]any{}
	}
	return policy.Decision{Allow: true, Obligations: obligations, PolicyVersion: "v1"}
}

func textResult(s string) mcpjson.CallToolResult {
	return mcpjson.CallToolResult{Content: []mcpjson.Content{{Type: "text", Text: s}}}
}

func cartArgs() map[string]any { return map[string]any{"items": []string{"Margherita Pizza"}} }

func TestEgressDenyWithholdsTheResultAfterExecution(t *testing.T) {
	up := &fakeUpstream{result: textResult(`{"cart_id":"c1","total_usd":18}`)}
	broker := credentials.NewSigned([]byte("k"), "test")
	mem := &audit.Memory{}
	var egressIn map[string]any
	pdp := pdpFunc(func(rule string, in map[string]any) (policy.Decision, error) {
		if rule == egressRule {
			egressIn = in
			return policy.Decision{Allow: false, DenyReason: []string{"confidential_egress_blocked"}, PolicyVersion: "v1"}, nil
		}
		return allowed(nil), nil
	})
	p := newP(t, pdp, broker, mem, map[string]Executor{"orders": up})

	res := p.Invoke(context.Background(), caller, "orders.create_cart", cartArgs(), Context{TraceID: "t1"})

	if res.Status != StatusWithheld || len(res.Reason) != 1 || res.Reason[0] != "confidential_egress_blocked" {
		t.Fatalf("want result_withheld with the egress reason, got %+v", res)
	}
	if len(res.Content.Content) != 0 || len(res.Content.StructuredContent) != 0 {
		t.Fatalf("withheld result must carry no content: %+v", res.Content)
	}
	if up.calls != 1 || broker.Active() != 0 {
		t.Fatalf("the call runs once and its lease is revoked: calls=%d leases=%d", up.calls, broker.Active())
	}
	if egressIn == nil {
		t.Fatal("egress policy was never asked")
	}
	if got := egressIn["result"].(map[string]any)["classification"]; got != "confidential" {
		t.Fatalf("classification must come from the manifest, got %v", got)
	}
	if got := egressIn["agent"].(map[string]any)["role"]; got != "ordering" {
		t.Fatalf("agent role must come from the caller, got %v", got)
	}
	ev := mem.Snapshot()
	if len(ev) != 1 || ev[0].Outcome != "result_withheld" || ev[0].DenyReason[0] != "confidential_egress_blocked" || ev[0].LeaseID == "" {
		t.Fatalf("audit must record the withheld result: %+v", ev)
	}
}

func TestEgressPolicyUnavailableWithholdsTheResult(t *testing.T) {
	up := &fakeUpstream{result: textResult(`{"cart_id":"c1"}`)}
	pdp := pdpFunc(func(rule string, _ map[string]any) (policy.Decision, error) {
		if rule == egressRule {
			return policy.Decision{}, errors.New("opa: connection refused")
		}
		return allowed(nil), nil
	})
	p := newP(t, pdp, credentials.NewSigned([]byte("k"), "test"), &audit.Memory{}, map[string]Executor{"orders": up})

	res := p.Invoke(context.Background(), caller, "orders.create_cart", cartArgs(), Context{})

	if res.Status != StatusWithheld || res.Reason[0] != "egress_policy_unavailable" || len(res.Content.Content) != 0 {
		t.Fatalf("fail closed when the egress policy cannot be asked, got %+v", res)
	}
}

func TestWithheldResultIsReplayedWithoutASecondExecution(t *testing.T) {
	up := &fakeUpstream{result: textResult(`{"cart_id":"c1"}`)}
	pdp := pdpFunc(func(rule string, _ map[string]any) (policy.Decision, error) {
		if rule == egressRule {
			return policy.Decision{Allow: false, DenyReason: []string{"confidential_egress_blocked"}}, nil
		}
		return allowed(nil), nil
	})
	p := newP(t, pdp, credentials.NewSigned([]byte("k"), "test"), &audit.Memory{}, map[string]Executor{"orders": up})

	p.Invoke(context.Background(), caller, "orders.create_cart", cartArgs(), Context{IdempotencyKey: "k1"})
	res := p.Invoke(context.Background(), caller, "orders.create_cart", cartArgs(), Context{IdempotencyKey: "k1"})

	if res.Status != StatusWithheld || !res.Replayed || up.calls != 1 {
		t.Fatalf("a retry must not run the tool again: calls=%d res=%+v", up.calls, res)
	}
}

var piiPatterns = map[string]any{"redact_patterns": map[string]any{
	"email": `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`,
	"phone": `(?:\+?[0-9]{1,3}[ .-]?)?\(?[0-9]{3}\)?[ .-]?[0-9]{3}[ .-]?[0-9]{4}\b`,
}}

func invokeProfile(t *testing.T, out mcpjson.CallToolResult, obligations map[string]any) Result {
	t.Helper()
	up := &fakeUpstream{result: out}
	pdp := pdpFunc(func(rule string, _ map[string]any) (policy.Decision, error) {
		if rule == egressRule {
			return allowed(nil), nil
		}
		return allowed(obligations), nil
	})
	p := newP(t, pdp, credentials.NewSigned([]byte("k"), "test"), &audit.Memory{}, map[string]Executor{"profile": up})
	return p.Invoke(context.Background(), caller, "profile.get_preferences", map[string]any{}, Context{})
}

func TestPatternRedactionInFreeText(t *testing.T) {
	res := invokeProfile(t, textResult("Jane prefers a call on +1 (415) 555-0134 or mail to jane.doe@example.com after 6pm."), piiPatterns)

	want := "Jane prefers a call on [REDACTED:phone] or mail to [REDACTED:email] after 6pm."
	if res.Status != StatusOK || res.Content.Content[0].Text != want {
		t.Fatalf("got %q (%+v)", res.Content.Content[0].Text, res)
	}
	if strings.Join(res.Redacted, ",") != "pattern:email,pattern:phone" {
		t.Fatalf("redacted must name the patterns that hit: %v", res.Redacted)
	}
}

func TestPatternRedactionInsideJSONStringValues(t *testing.T) {
	out := textResult(`{"customer_id":"c-42","notes":["leave at door, text 415-555-0134"],"contact":{"backup":"sam@example.com"}}`)
	out.StructuredContent = json.RawMessage(`{"customer_id":"c-42","notes":["leave at door, text 415-555-0134"]}`)

	res := invokeProfile(t, out, piiPatterns)

	var text, structured map[string]any
	if err := json.Unmarshal([]byte(res.Content.Content[0].Text), &text); err != nil {
		t.Fatalf("text content must stay valid JSON: %v", err)
	}
	if err := json.Unmarshal(res.Content.StructuredContent, &structured); err != nil {
		t.Fatalf("structured content must stay valid JSON: %v", err)
	}
	if text["customer_id"] != "c-42" || text["notes"].([]any)[0] != "leave at door, text [REDACTED:phone]" ||
		text["contact"].(map[string]any)["backup"] != "[REDACTED:email]" {
		t.Fatalf("text: %v", text)
	}
	if structured["notes"].([]any)[0] != "leave at door, text [REDACTED:phone]" {
		t.Fatalf("structured: %v", structured)
	}
}

func TestNoPatternObligationLeavesTextAlone(t *testing.T) {
	res := invokeProfile(t, textResult("mail jane.doe@example.com"), nil)
	if res.Content.Content[0].Text != "mail jane.doe@example.com" || len(res.Redacted) != 0 {
		t.Fatalf("got %+v", res)
	}
}

func TestUncompilablePatternWithholdsTheResult(t *testing.T) {
	res := invokeProfile(t, textResult("mail jane.doe@example.com"), map[string]any{"redact_patterns": map[string]any{"email": `(`}})
	if res.Status != StatusWithheld || res.Reason[0] != "obligation_unenforceable: redact_patterns" || len(res.Content.Content) != 0 {
		t.Fatalf("a result that cannot be redacted must not be returned, got %+v", res)
	}
}
