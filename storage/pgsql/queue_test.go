package pgsql

import (
	"context"
	"os"
	"testing"

	_ "github.com/lib/pq"
	"github.com/micromdm/nanomdm/mdm"
)

func TestStoreCommandReportForDeletedCommand(t *testing.T) {
	testDSN := os.Getenv("NANOMDM_PGSQL_STORAGE_TEST_DSN")
	if testDSN == "" {
		t.Skip("NANOMDM_PGSQL_STORAGE_TEST_DSN not set")
	}
	s, err := New(WithDSN(testDSN))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const id = "DELETED-CMD-REPORT-DEVICE"
	_, err = s.db.ExecContext(ctx, `
INSERT INTO devices (id, authenticate, authenticate_at) VALUES ($1, 'authenticate', CURRENT_TIMESTAMP)
ON CONFLICT DO NOTHING;`, id)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO enrollments (id, device_id, type, topic, push_magic, token_hex, last_seen_at)
VALUES ($1, $1, 'Device', 'topic', 'magic', 'token', CURRENT_TIMESTAMP)
ON CONFLICT DO NOTHING;`, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.db.ExecContext(ctx, `DELETE FROM devices WHERE id = $1;`, id) })

	for _, cmdUUID := range []string{"DELETED-CMD", "NEXT-CMD"} {
		cmd := &mdm.Command{CommandUUID: cmdUUID, Raw: []byte("<?xml")}
		cmd.Command.RequestType = "DeviceInformation"
		if _, err = s.EnqueueCommand(ctx, []string{id}, cmd, false); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = s.db.ExecContext(ctx, `DELETE FROM commands WHERE command_uuid = 'NEXT-CMD';`) })
	if _, err = s.db.ExecContext(ctx, `DELETE FROM commands WHERE command_uuid = 'DELETED-CMD';`); err != nil {
		t.Fatal(err)
	}

	r := mdm.NewRequestWithContext(ctx, nil)
	r.EnrollID = &mdm.EnrollID{Type: mdm.Device, ID: id}
	report := &mdm.CommandResults{CommandUUID: "DELETED-CMD", Status: "Acknowledged", Raw: []byte("<?xml")}
	if err = s.StoreCommandReport(r, report); err != nil {
		t.Fatalf("want a report for a deleted command ignored, got %v", err)
	}
	next, err := s.RetrieveNextCommand(r, false)
	if err != nil {
		t.Fatal(err)
	}
	if next == nil || next.CommandUUID != "NEXT-CMD" {
		t.Errorf("want the next command NEXT-CMD, got %v", next)
	}
}

func TestEnqueueClearPreviousCommandsKeepsOtherRequestTypes(t *testing.T) {
	testDSN := os.Getenv("NANOMDM_PGSQL_STORAGE_TEST_DSN")
	if testDSN == "" {
		t.Skip("NANOMDM_PGSQL_STORAGE_TEST_DSN not set")
	}
	s, err := New(WithDSN(testDSN))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const id = "CLEAR-PREVIOUS-COMMANDS-DEVICE"
	_, err = s.db.ExecContext(ctx, `
INSERT INTO devices (id, authenticate, authenticate_at) VALUES ($1, 'authenticate', CURRENT_TIMESTAMP)
ON CONFLICT DO NOTHING;`, id)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO enrollments (id, device_id, type, topic, push_magic, token_hex, last_seen_at)
VALUES ($1, $1, 'Device', 'topic', 'magic', 'token', CURRENT_TIMESTAMP)
ON CONFLICT DO NOTHING;`, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.db.ExecContext(ctx, `DELETE FROM devices WHERE id = $1;`, id) })

	commands := []struct {
		uuid                  string
		requestType           string
		isNotNow              bool
		wantIsActive          bool
		clearPreviousCommands bool
	}{
		{"CLEAR-OLD-PROFILE", "InstallProfile", false, false, false},
		{"CLEAR-NOT-NOW-PROFILE", "InstallProfile", true, false, false},
		{"CLEAR-APPLICATION", "InstallApplication", false, true, false},
		{"CLEAR-NOT-NOW-APPLICATION", "InstallApplication", true, true, false},
		{"CLEAR-SETTINGS", "Settings", false, true, false},
		{"CLEAR-NEW-PROFILE", "InstallProfile", false, true, true},
	}
	t.Cleanup(func() {
		for _, c := range commands {
			_, _ = s.db.ExecContext(ctx, `DELETE FROM commands WHERE command_uuid = $1;`, c.uuid)
		}
	})
	for _, c := range commands {
		cmd := &mdm.Command{CommandUUID: c.uuid, Raw: []byte("<?xml")}
		cmd.Command.RequestType = c.requestType
		if _, err = s.EnqueueCommand(ctx, []string{id}, cmd, c.clearPreviousCommands); err != nil {
			t.Fatal(err)
		}
		if !c.isNotNow {
			continue
		}
		_, err = s.db.ExecContext(ctx, `
INSERT INTO command_results (id, command_uuid, status, result) VALUES ($1, $2, 'NotNow', '<?xml');`, id, c.uuid)
		if err != nil {
			t.Fatal(err)
		}
	}

	for _, c := range commands {
		var isActive bool
		err = s.db.QueryRowContext(ctx,
			`SELECT active FROM enrollment_queue WHERE id = $1 AND command_uuid = $2;`, id, c.uuid,
		).Scan(&isActive)
		if err != nil {
			t.Fatal(err)
		}
		if isActive != c.wantIsActive {
			t.Errorf("command %s (%s): want active=%v, got %v", c.uuid, c.requestType, c.wantIsActive, isActive)
		}
	}
}
