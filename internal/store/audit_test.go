package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

func TestAuditLogStore(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	entries := []*domain.AuditEntry{
		{ID: "aud_1", Timestamp: base, Actor: "alice", Action: domain.AuditApprovalApproved, TargetType: "approval", TargetID: "apr_1",
			Summary: "Approved call email.send_email", Details: json.RawMessage(`{"tool_name":"email.send_email"}`)},
		{ID: "aud_2", Timestamp: base.Add(time.Minute), Actor: "bob", Action: domain.AuditApprovalRejected, TargetType: "approval", TargetID: "apr_2",
			Summary: "Rejected call email.send_email"},
		{ID: "aud_3", Timestamp: base.Add(2 * time.Minute), Actor: "bob", Action: domain.AuditPolicyReloaded, TargetType: "policy", TargetID: "policy.yaml",
			Summary: "Reloaded policy from policy.yaml"},
	}
	for _, e := range entries {
		if err := st.CreateAuditEntry(ctx, e); err != nil {
			t.Fatalf("CreateAuditEntry(%s): %v", e.ID, err)
		}
	}
	if err := st.CreateAuditEntry(ctx, nil); err == nil {
		t.Fatal("expected error for nil entry")
	}
	if err := st.CreateAuditEntry(ctx, &domain.AuditEntry{ID: "aud_bad"}); err == nil {
		t.Fatal("expected error for missing action")
	}
	if err := st.CreateAuditEntry(ctx, &domain.AuditEntry{ID: "aud_1", Action: domain.AuditLogin}); err == nil {
		t.Fatal("expected conflict for duplicate id")
	}

	all, err := st.ListAuditEntries(ctx, domain.AuditFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListAuditEntries: %v", err)
	}
	if len(all) != 3 || all[0].ID != "aud_3" || all[2].ID != "aud_1" {
		t.Fatalf("order mismatch: %+v", all)
	}
	if string(all[0].Details) != "{}" {
		t.Fatalf("empty details = %s, want {}", all[0].Details)
	}
	if string(all[2].Details) != `{"tool_name":"email.send_email"}` || all[2].Actor != "alice" {
		t.Fatalf("stored entry mismatch: %+v", all[2])
	}
	if !all[0].Timestamp.Equal(base.Add(2 * time.Minute)) {
		t.Fatalf("timestamp = %v", all[0].Timestamp)
	}

	byAction, err := st.ListAuditEntries(ctx, domain.AuditFilter{Action: domain.AuditApprovalApproved, Limit: 10})
	if err != nil || len(byAction) != 1 || byAction[0].ID != "aud_1" {
		t.Fatalf("action filter = %+v err=%v", byAction, err)
	}
	byActor, err := st.ListAuditEntries(ctx, domain.AuditFilter{Actor: "bob", Limit: 10})
	if err != nil || len(byActor) != 2 {
		t.Fatalf("actor filter = %+v err=%v", byActor, err)
	}
	page, err := st.ListAuditEntries(ctx, domain.AuditFilter{Limit: 1, Offset: 1})
	if err != nil || len(page) != 1 || page[0].ID != "aud_2" {
		t.Fatalf("pagination = %+v err=%v", page, err)
	}
	total, err := st.CountAuditEntries(ctx, domain.AuditFilter{Actor: "bob"})
	if err != nil || total != 2 {
		t.Fatalf("count actor = %d err=%v", total, err)
	}
	total, err = st.CountAuditEntries(ctx, domain.AuditFilter{Action: domain.AuditLogin})
	if err != nil || total != 0 {
		t.Fatalf("count action = %d err=%v", total, err)
	}
	total, err = st.CountAuditEntries(ctx, domain.AuditFilter{})
	if err != nil || total != 3 {
		t.Fatalf("count all = %d err=%v", total, err)
	}
}
