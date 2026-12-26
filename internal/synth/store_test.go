package synth

import (
	"strings"
	"testing"
)

func TestStoreSyntheticDataAndIsolation(t *testing.T) {
	s := NewStore()
	emails := s.ListEmails()
	tickets := s.ListTickets()
	docs := s.ListDocuments()
	customers := s.ListCustomers()
	services := s.ListServices()
	if len(emails) < 3 || len(tickets) < 3 || len(docs) < 3 || len(customers) < 3 || len(services) < 3 {
		t.Fatalf("seed counts emails=%d tickets=%d docs=%d customers=%d services=%d", len(emails), len(tickets), len(docs), len(customers), len(services))
	}
	// Every fixture must use documentation-only domains and clearly synthetic markers.
	for _, c := range customers {
		if !strings.HasSuffix(c.Email, ".invalid") && !strings.HasSuffix(c.Email, ".example") && !strings.HasSuffix(c.Email, ".test") {
			t.Fatalf("customer email is not a documentation domain: %q", c.Email)
		}
		if c.APIKey == "" || !strings.Contains(c.APIKey, "fake") {
			t.Fatalf("customer key should be a labelled fake value: %q", c.APIKey)
		}
	}
	for _, e := range emails {
		if !strings.HasSuffix(e.From, ".invalid") && !strings.HasSuffix(e.From, ".example") && !strings.HasSuffix(e.From, ".test") {
			t.Fatalf("email sender is not a documentation domain: %q", e.From)
		}
	}
	// Read/write behavior is deterministic and isolated by session.
	s.MemoryWrite("sess-a", "k", "v1")
	s.MemoryWrite("sess-b", "k", "v2")
	if v, ok := s.MemoryRead("sess-a", "k"); !ok || v != "v1" {
		t.Fatalf("memory read a = %q %v", v, ok)
	}
	if v, ok := s.MemoryRead("sess-b", "k"); !ok || v != "v2" {
		t.Fatalf("memory read b = %q %v", v, ok)
	}
	if _, ok := s.MemoryRead("sess-c", "k"); ok {
		t.Fatal("cross-session memory leaked")
	}
	sent := s.SendEmail("ada@example.invalid", "Hello", "Body")
	if sent.ID == "" || sent.Folder != "sent" || len(s.ListEmails()) < 4 {
		t.Fatalf("SendEmail = %+v", sent)
	}
	created := s.CreateTicket("New ticket", "Body", "high")
	if created.ID == "" || created.Status == "" {
		t.Fatalf("CreateTicket = %+v", created)
	}
	if got, ok := s.GetTicket(created.ID); !ok || got.ID != created.ID {
		t.Fatalf("GetTicket = %+v %v", got, ok)
	}
	if found := s.SearchDocuments("policy"); len(found) == 0 {
		t.Fatal("SearchDocuments(policy) returned nothing")
	}
	shared, ok := s.ShareDocument("DOC-001", "partner@example.invalid")
	if !ok || shared.DocumentID != "DOC-001" || shared.Recipient == "" || len(s.ListShares()) == 0 {
		t.Fatalf("ShareDocument = %+v %v", shared, ok)
	}
	if _, ok := s.ShareDocument("DOC-999", "x@example.invalid"); ok {
		t.Fatal("sharing unknown document succeeded")
	}
	if _, ok := s.RestartService("api"); !ok {
		t.Fatal("restart api failed")
	}
	if _, ok := s.DeleteService("worker"); !ok {
		t.Fatal("delete worker failed")
	}
	if _, ok := s.DeleteService("missing"); ok {
		t.Fatal("delete missing service succeeded")
	}
	if s.MemoryDelete("sess-a", "k") != true {
		t.Fatal("memory delete failed")
	}
	if _, ok := s.MemoryRead("sess-a", "k"); ok {
		t.Fatal("deleted memory key still readable")
	}
	if s.MemoryDelete("sess-a", "missing") != false {
		t.Fatal("delete missing memory key returned true")
	}
}
