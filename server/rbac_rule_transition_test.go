package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSecurityOperatorCannotApproveOrActivateDetectionRule(t *testing.T) {
	rig := newRBACRig(t)
	rig.h = rig.s.Handler()

	stamp := time.Now().UnixNano()
	operator := fmt.Sprintf("rule-operator-%d", stamp)
	approver := fmt.Sprintf("rule-approver-%d", stamp)
	rig.mkUser(t, operator, "operator-pass-123", "security_operator")
	rig.mkUser(t, approver, "approver-pass-123", "approver")
	operatorToken := rig.login(t, operator, "operator-pass-123")
	approverToken := rig.login(t, approver, "approver-pass-123")

	marker := fmt.Sprintf("rule-approval-marker-%d", stamp)
	doc := fmt.Sprintf(`title: Rule Approval RBAC %d
id: rule-approval-rbac-%d
level: high
logsource:
  product: linux
detection:
  selection:
    CommandLine|contains:
      - '%s'
  condition: selection
`, stamp, stamp, marker)
	body, err := json.Marshal(map[string]any{"content": doc})
	if err != nil {
		t.Fatal(err)
	}
	resp := rig.do(http.MethodPost, "/api/v1/security/rules/import", operatorToken, string(body))
	if resp.Code != http.StatusCreated {
		t.Fatalf("operator import = %d %s", resp.Code, resp.Body)
	}
	var imported struct {
		Import struct {
			ID int64 `json:"id"`
		} `json:"import"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &imported); err != nil || imported.Import.ID == 0 {
		t.Fatalf("operator import body=%s err=%v", resp.Body, err)
	}
	t.Cleanup(func() { _, _ = rig.pg.Exec(`DELETE FROM sec_rule_imports WHERE id=$1`, imported.Import.ID) })

	resp = rig.do(http.MethodPost, fmt.Sprintf("/api/v1/security/imports/%d/promote", imported.Import.ID), operatorToken, `{}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("operator promote = %d %s", resp.Code, resp.Body)
	}
	var promoted struct {
		Rule struct {
			ID             int64 `json:"id"`
			CurrentVersion int   `json:"current_version"`
		} `json:"rule"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &promoted); err != nil || promoted.Rule.ID == 0 {
		t.Fatalf("operator promote body=%s err=%v", resp.Body, err)
	}
	ruleID := promoted.Rule.ID
	t.Cleanup(func() {
		_, _ = rig.pg.Exec(`DELETE FROM sec_rule_versions WHERE rule_id=$1`, ruleID)
		_, _ = rig.pg.Exec(`DELETE FROM sec_detection_rules WHERE id=$1`, ruleID)
	})

	transitionPath := fmt.Sprintf("/api/v1/security/rules/%d/transition", ruleID)
	approvalBody := fmt.Sprintf(`{"status":"approved","version":%d}`, promoted.Rule.CurrentVersion)
	activationBody := fmt.Sprintf(`{"status":"active","version":%d}`, promoted.Rule.CurrentVersion)
	if resp := rig.do(http.MethodPost, transitionPath, "", approvalBody); resp.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated transition = %d, want 401: %s", resp.Code, resp.Body)
	}
	if resp := rig.do(http.MethodPost, transitionPath, operatorToken, approvalBody); resp.Code != http.StatusForbidden {
		t.Fatalf("security_operator approval = %d, want 403: %s", resp.Code, resp.Body)
	}
	staleApprovalBody := fmt.Sprintf(`{"status":"approved","version":%d}`, promoted.Rule.CurrentVersion+1)
	if resp := rig.do(http.MethodPost, transitionPath, approverToken, staleApprovalBody); resp.Code != http.StatusConflict {
		t.Fatalf("stale approval = %d, want 409: %s", resp.Code, resp.Body)
	}
	if resp := rig.do(http.MethodPost, transitionPath, approverToken, approvalBody); resp.Code != http.StatusOK {
		t.Fatalf("approver approval = %d, want 200: %s", resp.Code, resp.Body)
	}
	if resp := rig.do(http.MethodPost, transitionPath, operatorToken, activationBody); resp.Code != http.StatusForbidden {
		t.Fatalf("security_operator activation = %d, want 403: %s", resp.Code, resp.Body)
	}
	rule, err := rig.pg.GetDetectionRule(ruleID)
	if err != nil {
		t.Fatal(err)
	}
	if rule == nil || rule.Status != "approved" || rule.ApprovedBy != approver {
		t.Fatalf("denied operator activation changed rule = %+v", rule)
	}
	if resp := rig.do(http.MethodPost, transitionPath, approverToken, activationBody); resp.Code != http.StatusOK {
		t.Fatalf("approver activation = %d, want 200: %s", resp.Code, resp.Body)
	}

	rule, err = rig.pg.GetDetectionRule(ruleID)
	if err != nil {
		t.Fatal(err)
	}
	if rule == nil || rule.Status != "active" || rule.ApprovedBy != approver {
		t.Fatalf("rule after independent approval = %+v", rule)
	}
	rules, err := rig.pg.ActiveRulesForRuntime("sigma")
	if err != nil {
		t.Fatal(err)
	}
	for _, active := range rules {
		if active.ID == ruleID && strings.Contains(active.Content, marker) {
			goto rollback
		}
	}
	t.Fatalf("independently approved rule %d not returned by ActiveRulesForRuntime", ruleID)

rollback:
	if resp := rig.do(http.MethodPost, fmt.Sprintf("/api/v1/security/rules/%d/rollback", ruleID), operatorToken, `{"version":1}`); resp.Code != http.StatusOK {
		t.Fatalf("security_operator rollback = %d, want 200: %s", resp.Code, resp.Body)
	}
	rule, err = rig.pg.GetDetectionRule(ruleID)
	if err != nil {
		t.Fatal(err)
	}
	if rule == nil || rule.Status != "validated" || rule.ApprovedBy != "" || rule.ApprovedAt != nil {
		t.Fatalf("rollback did not require fresh approval = %+v", rule)
	}
	rules, err = rig.pg.ActiveRulesForRuntime("sigma")
	if err != nil {
		t.Fatal(err)
	}
	for _, active := range rules {
		if active.ID == ruleID {
			t.Fatalf("rolled-back unapproved rule remained runtime-active: %+v", active)
		}
	}
	if resp := rig.do(http.MethodPost, transitionPath, operatorToken, `{"status":"quarantined"}`); resp.Code != http.StatusOK {
		t.Fatalf("security_operator quarantine = %d, want 200: %s", resp.Code, resp.Body)
	}
	if resp := rig.do(http.MethodPost, transitionPath, operatorToken, `{"status":"draft"}`); resp.Code != http.StatusOK {
		t.Fatalf("security_operator restore to draft = %d, want 200: %s", resp.Code, resp.Body)
	}
}

func TestRuleTransitionPermissionsAreStatusSpecific(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/security/rules/1/transition", nil)
	securityOperator := authIdentity{Username: "operator", Role: "security_operator"}
	approver := authIdentity{Username: "approver", Role: "approver"}
	ordinaryOperator := authIdentity{Username: "operator", Role: "operator"}

	if !authorize(req, securityOperator) || !authorize(req, approver) {
		t.Fatal("transition route should admit security writers and approvers for body-specific authorization")
	}
	if authorize(req, ordinaryOperator) {
		t.Fatal("ordinary operator should not reach the security rule transition handler")
	}
	if canTransitionRule(securityOperator, "approved") || canTransitionRule(securityOperator, "active") {
		t.Fatal("security_operator must not approve or activate rules")
	}
	if !canTransitionRule(securityOperator, "draft") || !canTransitionRule(securityOperator, "validated") || !canTransitionRule(securityOperator, "quarantined") ||
		!canTransitionRule(securityOperator, "disabled") || !canTransitionRule(securityOperator, "revoked") {
		t.Fatal("security_operator should retain non-approval content transitions")
	}
	if !canTransitionRule(approver, "approved") || !canTransitionRule(approver, "active") {
		t.Fatal("approver should be able to approve and activate rules")
	}
	if canTransitionRule(approver, "quarantined") {
		t.Fatal("approver without security-write permission should not edit rule content state")
	}
}
