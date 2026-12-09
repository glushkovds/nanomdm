package pgsql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/micromdm/nanomdm/mdm"

	"github.com/micromdm/nanolib/log/ctxlog"
)

func enqueue(ctx context.Context, tx *sql.Tx, ids []string, cmd *mdm.Command, clearPreviousCommands bool) error {
	if len(ids) < 1 {
		return errors.New("no id(s) supplied to queue command to")
	}

	if clearPreviousCommands {
		err := clearPreviousCommandsQueue(ctx, tx, ids, cmd.Command.RequestType)
		if err != nil {
			return err
		}
	}

	_, err := tx.ExecContext(
		ctx,
		`INSERT INTO commands (command_uuid, request_type, command) VALUES ($1, $2, $3) on conflict do nothing;`,
		cmd.CommandUUID, cmd.Command.RequestType, cmd.Raw,
	)
	if err != nil {
		return err
	}

	var query strings.Builder

	query.WriteString(`INSERT INTO enrollment_queue (id, command_uuid) VALUES `)
	args := make([]interface{}, len(ids)*2)
	for i, id := range ids {
		if i > 0 {
			query.WriteString(",")
		}
		ind := i * 2

		//previous: query += fmt.Sprintf("($%d, $%d)", ind+1, ind+2)
		query.WriteString("($")
		query.WriteString(strconv.Itoa(ind + 1))
		query.WriteString(", $")
		query.WriteString(strconv.Itoa(ind + 2))
		query.WriteString(")")

		args[ind] = id
		args[ind+1] = cmd.CommandUUID
	}
	query.WriteString(" on conflict do nothing;")

	_, err = tx.ExecContext(ctx, query.String(), args...)
	return err
}

func (s *PgSQLStorage) EnqueueCommand(ctx context.Context, ids []string, cmd *mdm.Command, clearPreviousCommands bool) (map[string]error, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	if err = enqueue(ctx, tx, ids, cmd, clearPreviousCommands); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			return nil, fmt.Errorf("rollback error: %w; while trying to handle error: %v", rbErr, err)
		}
		return nil, err
	}
	return nil, tx.Commit()
}

func (s *PgSQLStorage) deleteCommand(ctx context.Context, tx *sql.Tx, id, uuid string) error {
	_, err := tx.ExecContext(ctx, `
DELETE FROM enrollment_queue
WHERE id =$1 AND command_uuid =$2;`, id, uuid)
	if err != nil {
		return err
	}
	// delete command result (i.e. NotNows) and this queued command
	_, err = tx.ExecContext(ctx, `
DELETE FROM command_results
WHERE id =$1 AND command_uuid =$2;`, id, uuid)
	if err != nil {
		return err
	}

	// now delete the actual command if no enrollments have it queued
	// nor are there any results for it.
	_, err = tx.ExecContext(
		ctx, `
DELETE FROM commands
USING
        commands AS c
    LEFT JOIN enrollment_queue AS q
        ON q.command_uuid = c.command_uuid
    LEFT JOIN command_results AS r
        ON r.command_uuid = c.command_uuid
WHERE
    c.command_uuid =$1 AND
    q.command_uuid IS NULL AND
    r.command_uuid IS NULL AND
    commands.command_uuid = c.command_uuid;
`,
		uuid,
	)
	return err
}

func (s *PgSQLStorage) deleteCommandTx(r *mdm.Request, result *mdm.CommandResults) error {
	tx, err := s.db.BeginTx(r.Context(), nil)
	if err != nil {
		return err
	}
	if err = s.deleteCommand(r.Context(), tx, r.ID, result.CommandUUID); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			return fmt.Errorf("rollback error: %w; while trying to handle error: %v", rbErr, err)
		}
		return err
	}
	return tx.Commit()
}

func (s *PgSQLStorage) StoreCommandReport(r *mdm.Request, result *mdm.CommandResults) error {
	if err := s.updateLastSeen(r); err != nil {
		return err
	}
	if result.Status == "Idle" {
		return nil
	}
	if s.rm && result.Status != "NotNow" {
		return s.deleteCommandTx(r, result)
	}
	notNowConstants := "NULL, 0"
	notNowBumpTallySQL := ""
	// note that due to the "ON CONFLICT ON CONSTRAINT command_results_pkey" we don't UPDATE the
	// not_now_at field. thus it will only represent the first NotNow.
	if result.Status == "NotNow" {
		notNowConstants = "CURRENT_TIMESTAMP, 1"
		notNowBumpTallySQL = `, not_now_tally = command_results.not_now_tally + 1`
	}
	// the result is stored only while the command exists. a report for a deleted command
	// would violate the foreign key, and the device would resend it on every check-in
	// without ever getting the next command.
	res, err := s.db.ExecContext(
		r.Context(), `
INSERT INTO command_results
    (id, command_uuid, status, result, not_now_at, not_now_tally)
SELECT
    $1, command_uuid, $3, $4, `+notNowConstants+`
FROM commands
WHERE command_uuid = $2
ON CONFLICT ON CONSTRAINT command_results_pkey DO UPDATE
SET
    status = EXCLUDED.status,
    result = EXCLUDED.result`+notNowBumpTallySQL+`;`,
		r.ID,
		result.CommandUUID,
		result.Status,
		result.Raw,
	)
	if err != nil {
		return err
	}
	stored, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if stored == 0 {
		ctxlog.Logger(r.Context(), s.logger).Info(
			"msg", "command report for unknown command not stored",
			"command_uuid", result.CommandUUID,
		)
	}
	return nil
}

func (s *PgSQLStorage) RetrieveNextCommand(r *mdm.Request, skipNotNow bool) (*mdm.Command, error) {
	statusWhere := "status IS NULL"
	if !skipNotNow {
		statusWhere = `(` + statusWhere + ` OR status = 'NotNow')`
	}
	command := new(mdm.Command)
	err := s.db.QueryRowContext(
		r.Context(),
		`SELECT command_uuid, request_type, command FROM view_queue WHERE id = $1 AND active = TRUE AND `+statusWhere+` LIMIT 1;`,
		r.ID,
	).Scan(&command.CommandUUID, &command.Command.RequestType, &command.Raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return command, nil
}

func (s *PgSQLStorage) ClearQueue(r *mdm.Request) error {
	if r.ParentID != "" {
		return errors.New("can only clear a device channel queue")
	}
	// PostgreSQL UPDATE differs from MySQL, uses "FROM" specific
	// to pgsql extension
	_, err := s.db.ExecContext(
		r.Context(),
		`
UPDATE enrollment_queue
SET active = FALSE
FROM enrollment_queue  AS q
	INNER JOIN enrollments AS e
		ON q.id = e.id
	INNER JOIN commands AS c
		ON q.command_uuid = c.command_uuid
	LEFT JOIN command_results r
		ON r.command_uuid = q.command_uuid AND r.id = q.id
WHERE 
    e.device_id = $1 AND
    enrollment_queue.active = TRUE AND
    (r.status IS NULL OR r.status = 'NotNow') AND 
    enrollment_queue.id = q.id;`,
		r.ID)
	return err
}

// clearPreviousCommandsQueue deactivates the pending commands of requestType queued for the devices,
// e.g. a not yet delivered profile that a newer one replaces. Commands of other types stay queued.
func clearPreviousCommandsQueue(ctx context.Context, tx *sql.Tx, ids []string, requestType string) error {
	idsLen := len(ids)
	placeholders := make([]string, idsLen)
	args := make([]interface{}, idsLen+1)
	args[0] = requestType
	for i, id := range ids {
		placeholders[i] = "$" + strconv.Itoa(i+2)
		args[i+1] = id
	}

	_, err := tx.ExecContext(
		ctx,
		`
UPDATE enrollment_queue
SET active = FALSE
FROM enrollment_queue  AS q
	INNER JOIN enrollments AS e
		ON q.id = e.id
	INNER JOIN commands AS c
		ON q.command_uuid = c.command_uuid
	LEFT JOIN command_results r
		ON r.command_uuid = q.command_uuid AND r.id = q.id
WHERE 
    c.request_type = $1 AND
    e.device_id IN(`+strings.Join(placeholders, ",")+`) AND
    enrollment_queue.active = TRUE AND
    (r.status IS NULL OR r.status = 'NotNow') AND 
    enrollment_queue.id = q.id AND
    enrollment_queue.command_uuid = q.command_uuid;`,
		args...)
	return err
}
