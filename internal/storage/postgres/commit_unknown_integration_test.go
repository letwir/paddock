//go:build integration && paddock_test && commit_unknown

package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/letwir/paddock/internal/governance/application"
	"github.com/letwir/paddock/internal/governance/domain"
	"github.com/letwir/paddock/internal/governance/port"
)

// SOURCE ONLY until separate exact-target live-fault approval. Opt-in is not
// authorization. Never run alongside other DB tests. Minimal prerequisites are
// init.sql, governance_roles.sql, governance_domain_events_schema.sql and
// governance_safety_api.sql; this test applies no DDL/ACL and needs no other
// indexes/triggers. It does NOT call requireSchema/seedFixtures or reuse the
// historical M04-S02 synthetic-ack fixture (whose direct result decode is stale).
//
// A successful two-case run inserts two Bundles/Scopes/Roots and performs exactly
// one Stop and one signed cleanup Release per case: global SecurityEpoch +4,
// each Scope ActivationEpoch 0->1 on Release, Root AuthorizationEpoch unchanged.
// No reset/decrement. Receipt lookup can run the existing global <=1000 expiry
// sweep, requiring separate runtime approval even on a private quiescent cluster.
// Stop/Release each create one Receipt/Event/Outbox. The stale-new-ID negative
// control can create one REJECTED Receipt, never an Event/Outbox. Exact manifest
// deletion is a test-only exception, not a production retention policy.
//
// Independent operator pre/post catalog/ACL/system-identifier/quiescence checks
// are still required; app/migrator sessions cannot attest host/process isolation.
// Main must pin revision, source/binary/SQL hashes and actual exit/output hashes.
// Logs here contain fixed text plus numeric metadata only, never SQL, auth,
// response payloads, signatures, connection strings or raw driver errors.
const cuSocket = "/var/lib/postgresql/pdk-m04s05-20261028-01/socket"

func cuConfig(t *testing.T, variable, role string) *pgx.ConnConfig {
	t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv(variable))
	if err != nil || os.Getenv(variable) == "" {
		t.Fatal("fixture configuration refused")
	}
	if cfg.Database != "paddock_test" || cfg.User != role || cfg.Host != cuSocket || cfg.Port != 55485 || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 || len(cfg.RuntimeParams) != 0 || cfg.ValidateConnect != nil {
		t.Fatal("fixture endpoint refused")
	}
	cfg.ConnectTimeout = 5 * time.Second
	cfg.Tracer = nil
	return cfg
}

// cuApprovedPeer checks the established address only; it performs no I/O.
func cuApprovedPeer(remote net.Addr) bool {
	return remote != nil && remote.Network() == "unix" && remote.String() == cuSocket+"/.s.PGSQL.55485"
}

func TestCommitUnknownApprovedPeer(t *testing.T) {
	cases := []struct {
		name   string
		remote net.Addr
		want   bool
	}{
		{name: "nil"},
		{name: "tcp", remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55485}},
		{name: "exact_absolute", remote: &net.UnixAddr{Net: "unix", Name: cuSocket + "/.s.PGSQL.55485"}, want: true},
		{name: "relative", remote: &net.UnixAddr{Net: "unix", Name: ".s.PGSQL.55485"}},
		{name: "wrong_unix_path", remote: &net.UnixAddr{Net: "unix", Name: cuSocket + "-other/.s.PGSQL.55485"}},
		{name: "wrong_unix_port", remote: &net.UnixAddr{Net: "unix", Name: cuSocket + "/.s.PGSQL.5432"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cuApprovedPeer(tc.remote); got != tc.want {
				t.Fatalf("approved peer = %t, want %t", got, tc.want)
			}
		})
	}
}

func cuConnect(ctx context.Context, cfg *pgx.ConnConfig) (*pgx.Conn, error) {
	conn, err := pgx.ConnectConfig(ctx, cfg.Copy())
	if err != nil {
		return nil, cuFault
	}
	// Verify the established transport before querying as an ordinary role.
	// Privileged operator preflight must still check unix_socket_directories.
	remote := conn.PgConn().Conn().RemoteAddr()
	if !cuApprovedPeer(remote) {
		_ = conn.Close(ctx)
		return nil, cuFault
	}
	var ok bool
	err = conn.QueryRow(ctx, `SELECT current_database()='paddock_test' AND current_user=$1 AND session_user=$1
 AND current_setting('server_version_num')='180006' AND current_setting('listen_addresses')=''
 AND current_setting('port')='55485' AND NOT pg_is_in_recovery()`, cfg.User).Scan(&ok)
	if err != nil || !ok {
		_ = conn.Close(ctx)
		return nil, cuFault
	}
	return conn, nil
}
func cuClose(c *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.Close(ctx)
}

type cuBeginner struct {
	conn         *pgx.Conn
	wire         *cuConn
	mode         cuCut
	attempts     atomic.Int32
	driverFailed atomic.Bool
}

func (b *cuBeginner) Begin(ctx context.Context) (transaction, error) {
	b.attempts.Add(1)
	tx, err := b.conn.Begin(ctx)
	if err != nil {
		return nil, err
	}
	if b.wire == nil {
		return tx, nil
	}
	return &cuDriverTx{Tx: tx, b: b}, nil
}

type cuDriverTx struct {
	pgx.Tx
	b *cuBeginner
}

func (tx *cuDriverTx) Commit(ctx context.Context) error {
	// Drain pgx buffers and stop any background IO BEFORE activating the wrapper.
	// The service callback has already completed all state/receipt/event writes.
	if err := tx.Conn().PgConn().SyncConn(ctx); err != nil {
		return err
	}
	if err := tx.b.wire.arm(ctx, tx.b.mode); err != nil {
		return err
	}
	err := tx.Tx.Commit(ctx) // Actual pgx driver call, never a synthetic post-commit error.
	tx.b.driverFailed.Store(err != nil)
	return err
}

type cuRetryTransactor struct {
	inner     port.Transactor
	callbacks atomic.Int32
}

func (r *cuRetryTransactor) WithinTransaction(ctx context.Context, fn func(port.GovernanceTx) error) error {
	return application.Retry(ctx, r.inner, 3, 0, func(tx port.GovernanceTx) error { r.callbacks.Add(1); return fn(tx) })
}
func cuService(conn *pgx.Conn, wire *cuConn, mode cuCut, q domain.SafetyQuorum) (*application.SafetyService, *cuBeginner, *cuRetryTransactor) {
	b := &cuBeginner{conn: conn, wire: wire, mode: mode}
	tx := newTransactor(b)
	tx.safetyAPI = true
	retry := &cuRetryTransactor{inner: tx}
	return application.NewSafetyService(retry, q), b, retry
}

type cuManifest struct{ bundle, scope, root, stop, release, negative string }

func (m cuManifest) commands() []string { return []string{m.stop, m.release, m.negative} }
func (m cuManifest) events() []string {
	return []string{"safety/" + m.stop, "safety/" + m.release, "safety/" + m.negative}
}
func cuNewManifest(t *testing.T) cuManifest {
	t.Helper()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal("fixture identity generation failed")
	}
	prefix := "m04_s06_" + hex.EncodeToString(nonce[:])
	digest := sha256.Sum256(nonce[:])
	return cuManifest{hex.EncodeToString(digest[:]), prefix + "_scope", prefix + "_root", prefix + "_stop", prefix + "_release", prefix + "_negative"}
}
func cuCollision(ctx context.Context, c *pgx.Conn, m cuManifest) (int, error) {
	var n int
	err := c.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM raw.policy_bundles WHERE bundle_digest=$1)+
 (SELECT count(*) FROM raw.policy_scopes WHERE scope_id=$2)+
 (SELECT count(*) FROM raw.roots WHERE root_id=$3)+
 (SELECT count(*) FROM raw.command_receipts WHERE command_id=ANY($4::text[]))+
 (SELECT count(*) FROM raw.domain_events WHERE event_id=ANY($5::text[]))+
 (SELECT count(*) FROM raw.event_outbox WHERE event_id=ANY($5::text[]))`, m.bundle, m.scope, m.root, m.commands(), m.events()).Scan(&n)
	if err != nil {
		return 0, cuFault
	}
	return n, nil
}
func cuSeed(ctx context.Context, c *pgx.Conn, m cuManifest) error {
	tx, err := c.Begin(ctx)
	if err != nil {
		return cuFault
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `INSERT INTO raw.policy_bundles(bundle_digest,canonical_bytes,schema_version,signer_key_id,signature) VALUES($1,$2,'integration','fixture-only',$3)`, m.bundle, []byte("fixture-only, not a verified policy"), []byte{1}); err != nil {
		return cuFault
	}
	if _, err = tx.Exec(ctx, `INSERT INTO raw.policy_scopes(scope_id,activation_epoch,baseline_bundle_digest,mode) VALUES($1,0,$2,'ACTIVE')`, m.scope, m.bundle); err != nil {
		return cuFault
	}
	if _, err = tx.Exec(ctx, `INSERT INTO raw.roots(root_id,scope_id,authorization_epoch,effective_bundle_digest,safe_baseline) VALUES($1,$2,0,$3,false)`, m.root, m.scope, m.bundle); err != nil {
		return cuFault
	}
	if err = tx.Commit(ctx); err != nil {
		return cuFault
	}
	return nil
}

type cuState struct {
	mode                            string
	baseline, effective             string
	safeBaseline                    bool
	activation, security, rootEpoch int64
	receipts, events, outbox        int
	response                        []byte
	digest, status                  string
}

func cuObserve(ctx context.Context, cfg *pgx.ConnConfig, m cuManifest) (cuState, error) {
	// A new, non-faulted session for EVERY observation, not the driver's connection.
	c, err := cuConnect(ctx, cfg)
	if err != nil {
		return cuState{}, cuFault
	}
	defer cuClose(c)
	var s cuState
	err = c.QueryRow(ctx, `SELECT s.mode,s.activation_epoch,g.security_epoch,r.authorization_epoch,
 s.baseline_bundle_digest::text,r.effective_bundle_digest::text,r.safe_baseline,
 (SELECT count(*) FROM raw.command_receipts WHERE command_id=$3),
 (SELECT count(*) FROM raw.domain_events WHERE aggregate_kind='scope' AND aggregate_id=$1),
 (SELECT count(*) FROM raw.event_outbox o JOIN raw.domain_events e USING(event_id) WHERE e.aggregate_kind='scope' AND e.aggregate_id=$1),
 COALESCE((SELECT response_bytes FROM raw.command_receipts WHERE command_id=$3),''::bytea),
 COALESCE((SELECT request_digest::text FROM raw.command_receipts WHERE command_id=$3),''),
 COALESCE((SELECT status FROM raw.command_receipts WHERE command_id=$3),'')
 FROM raw.policy_scopes s JOIN raw.roots r ON r.scope_id=s.scope_id
 CROSS JOIN raw.security_generation g WHERE s.scope_id=$1 AND r.root_id=$2 AND g.singleton_id=true`, m.scope, m.root, m.stop).Scan(&s.mode, &s.activation, &s.security, &s.rootEpoch, &s.baseline, &s.effective, &s.safeBaseline, &s.receipts, &s.events, &s.outbox, &s.response, &s.digest, &s.status)
	if err != nil {
		return cuState{}, cuFault
	}
	return s, nil
}
func cuBackendGone(ctx context.Context, cfg *pgx.ConnConfig, pid uint32, start time.Time) error {
	observer, err := cuConnect(ctx, cfg)
	if err != nil {
		return cuFault
	}
	defer cuClose(observer)
	// This is termination observation, not a timed COMMIT cut. No backend kill.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var gone bool
		err = observer.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM pg_stat_activity WHERE pid=$1 AND (backend_start=$2 OR backend_start IS NULL))`, pid, start).Scan(&gone)
		if err != nil {
			return cuFault
		}
		if gone {
			return nil
		}
		select {
		case <-ctx.Done():
			return cuFault
		case <-ticker.C:
		}
	}
}
func cuQuorum(t *testing.T) ([]ed25519.PrivateKey, []domain.SafetySigner, domain.SafetyQuorum) {
	t.Helper()
	keys := make([]ed25519.PrivateKey, 3)
	signers := make([]domain.SafetySigner, 3)
	for i, id := range []string{"fixture-a", "fixture-b", "fixture-c"} {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal("fixture key generation failed")
		}
		keys[i] = key
		signers[i] = domain.SafetySigner{ID: id, PublicKey: pub}
	}
	q, err := domain.NewSafetyQuorum(signers)
	if err != nil {
		t.Fatal("fixture quorum failed")
	}
	return keys, signers, q
}
func cuSign(t *testing.T, keys []ed25519.PrivateKey, signers []domain.SafetySigner, action domain.SafetyAction, scope domain.ScopeID, epoch domain.Epoch, id, nonce string, activation *domain.AuthorityState) []domain.SafetySignature {
	t.Helper()
	var msg []byte
	var err error
	if activation == nil {
		msg, err = domain.SafetyApprovalMessage(action, scope, epoch, id, nonce)
	} else {
		digest, e := domain.ActivationDigest(*activation)
		if e != nil {
			t.Fatal("fixture activation failed")
		}
		msg, err = domain.SafetyApprovalMessage(action, scope, epoch, id, nonce, digest)
	}
	if err != nil {
		t.Fatal("fixture signing failed")
	}
	return []domain.SafetySignature{{SignerID: signers[0].ID, Signature: ed25519.Sign(keys[0], msg)}, {SignerID: signers[1].ID, Signature: ed25519.Sign(keys[1], msg)}}
}
func cuDecode(t *testing.T, s cuState) domain.SafetyTransitionResult {
	t.Helper()
	var envelope application.CommandResponse
	var result domain.SafetyTransitionResult
	if _, err := domain.ParseDigest(s.digest); err != nil {
		t.Fatal("fixture receipt digest refused")
	}
	if json.Unmarshal(s.response, &envelope) != nil || envelope.SchemaVersion != application.CommandResponseSchema || envelope.Kind != "SUCCEEDED" || envelope.Code != "SUCCEEDED" || s.status != "SUCCEEDED" || json.Unmarshal(envelope.Result, &result) != nil || result.State.Validate() != nil {
		t.Fatal("fixture receipt envelope refused")
	}
	return result
}
func cuRequireState(t *testing.T, s cuState, mode string, epoch int64, rows int) {
	t.Helper()
	if s.mode != mode || s.activation != 0 || s.rootEpoch != 0 || s.security != epoch || s.receipts != rows || s.events != rows || s.outbox != rows || s.safeBaseline || s.baseline == "" || s.baseline != s.effective {
		t.Fatal("fixture independent state mismatch")
	}
}

func TestCommitUnknownUnixSocketIntegration(t *testing.T) {
	if os.Getenv("PADDOCK_COMMIT_UNKNOWN_INTEGRATION") != "approved-private-fixture" {
		t.Skip("fixture requires separate explicit live-fault approval")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	admin := cuConfig(t, "PADDOCK_DB_URL", "paddock_migrator")
	app := cuConfig(t, "PADDOCK_APP_DB_URL", "paddock_app")
	setup, err := cuConnect(ctx, admin)
	if err != nil {
		t.Fatal("fixture setup connection failed")
	}
	// Fail closed on occupied/nonempty target before any insert. Full catalog/ACL
	// and system-identifier verification belongs to the separately approved operator.
	var quiescent bool
	err = setup.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid())
 AND NOT EXISTS(SELECT FROM pg_prepared_xacts WHERE database=current_database())
 AND NOT EXISTS(SELECT FROM raw.command_receipts) AND NOT EXISTS(SELECT FROM raw.domain_events)
 AND NOT EXISTS(SELECT FROM raw.event_outbox) AND NOT EXISTS(SELECT FROM raw.policy_scopes)
 AND NOT EXISTS(SELECT FROM raw.roots)`).Scan(&quiescent)
	if err != nil || !quiescent {
		cuClose(setup)
		t.Fatal("fixture quiescence refused")
	}
	cuClose(setup)
	for _, mode := range []cuCut{cuBefore, cuResponse} {
		if !t.Run(map[cuCut]string{cuBefore: "before-forward", cuResponse: "response-loss"}[mode], func(t *testing.T) { cuRunCase(t, ctx, admin, app, mode) }) {
			return
		}
	}
}
func cuRunCase(t *testing.T, ctx context.Context, admin, app *pgx.ConnConfig, mode cuCut) {
	t.Helper()
	m := cuNewManifest(t)
	keys, signers, q := cuQuorum(t)
	setup, err := cuConnect(ctx, admin)
	if err != nil {
		t.Fatal("fixture setup failed")
	}
	n, err := cuCollision(ctx, setup, m)
	if err != nil || n != 0 {
		cuClose(setup)
		t.Fatal("fixture collision refused")
	}
	if cuSeed(ctx, setup, m) != nil {
		cuClose(setup)
		t.Fatal("fixture seed failed; preserve target for reconciliation")
	}
	cuClose(setup)
	// Cleanup is deliberately registered only after ownership is proven. It refuses
	// deletion if abort/commit cannot be established or a signed Release fails.
	safeToClean := false
	var releaseResult domain.SafetyTransitionResult
	t.Cleanup(func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 20*time.Second)
		defer stop()
		if !safeToClean {
			t.Error("fixture unresolved; preserve exact manifest for operator reconciliation")
			return
		}
		if cuCleanup(cleanupCtx, admin, m, releaseResult.State.SecurityEpoch) != nil {
			t.Error("fixture cleanup/readback failed; preserve target")
		}
	})
	before, err := cuObserve(ctx, admin, m)
	if err != nil {
		t.Fatal("fixture baseline unavailable")
	}
	cuRequireState(t, before, "ACTIVE", before.security, 0)
	cfg := app.Copy()
	var wire *cuConn
	cfg.DialFunc = func(dialCtx context.Context, network, address string) (net.Conn, error) {
		// Do not create secondary cancellation/recovery sockets through this seam.
		if network != "unix" || address != cuSocket+"/.s.PGSQL.55485" || wire != nil {
			return nil, cuFault
		}
		raw, e := (&net.Dialer{}).DialContext(dialCtx, network, address)
		if e != nil {
			return nil, cuFault
		}
		wire = cuWrap(raw)
		return wire, nil
	}
	faultConn, err := cuConnect(ctx, cfg)
	if err != nil {
		t.Fatal("fixture fault connection failed")
	}
	defer cuClose(faultConn)
	// Read own backend_start as app; cross-role activity may hide it from migrator.
	var backendStart time.Time
	if faultConn.QueryRow(ctx, `SELECT backend_start FROM pg_stat_activity WHERE pid=pg_backend_pid()`).Scan(&backendStart) != nil {
		t.Fatal("fixture backend identity unavailable")
	}
	pid := faultConn.PgConn().PID()
	service, beg, retry := cuService(faultConn, wire, mode, q)
	const nonce = "m04-s06-fixed-intent"
	scope := domain.ScopeID(m.scope)
	expected := domain.Epoch(before.security)
	signatures := cuSign(t, keys, signers, domain.SafetyActionStop, scope, expected, m.stop, nonce, nil)
	type outcome struct {
		result domain.SafetyTransitionResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, e := service.Stop(ctx, scope, expected, m.stop, nonce, signatures)
		done <- outcome{result, e}
	}()
	select {
	case <-wire.reached:
	case <-ctx.Done():
		_ = wire.Close()
		<-done
		t.Fatal("fixture commit barrier unavailable")
	}
	close(wire.release) // Deterministic COMMIT-only barrier, never sleep near COMMIT.
	var first outcome
	select {
	case first = <-done:
	case <-ctx.Done():
		_ = wire.Close()
		<-done
		t.Fatal("fixture commit completion unavailable")
	}
	var failure *application.CommandFailure
	if first.result.CommandID != "" || !errors.Is(first.err, port.ErrCommitOutcomeUnknown) || !errors.As(first.err, &failure) || failure.Kind != application.FailureUnknownCommit || !beg.driverFailed.Load() || beg.attempts.Load() != 1 || retry.callbacks.Load() != 1 {
		t.Fatal("fixture actual driver uncertainty/retry invariant failed")
	}
	if wire.forwarded.Load() != (mode == cuResponse) || wire.verified.Load() != (mode == cuResponse) {
		t.Fatal("fixture transport phase mismatch")
	}
	// Explicitly model an unavailable independent observer using a closed session,
	// not a real database outage. No recovery command is issued in this branch.
	unavailable, err := cuConnect(ctx, admin)
	if err != nil {
		t.Fatal("fixture unavailable-control setup failed")
	}
	cuClose(unavailable)
	var ignored int
	unavailableErr := unavailable.QueryRow(ctx, `SELECT 1`).Scan(&ignored)
	if unavailableErr == nil {
		t.Fatal("fixture unavailable observer control failed")
	}
	recoveryCalls := 0
	if cuRecoveryReady(unavailableErr, true) {
		recoveryCalls++
	}
	if recoveryCalls != 0 {
		t.Fatal("fixture unavailable recovery was not unresolved")
	}
	// An absent Receipt is not rollback evidence until the original backend is gone.
	termCtx, termCancel := context.WithTimeout(ctx, 10*time.Second)
	err = cuBackendGone(termCtx, admin, pid, backendStart)
	termCancel()
	if err != nil {
		t.Fatal("fixture backend termination unresolved")
	}
	durable, err := cuObserve(ctx, admin, m)
	if err != nil {
		t.Fatal("fixture durable observation unavailable")
	}
	if mode == cuBefore {
		cuRequireState(t, durable, "ACTIVE", before.security, 0)
	} else {
		cuRequireState(t, durable, "SAFE_STOPPED", before.security+1, 1)
	}
	// Both outcomes now permit an EXPLICIT identical-ID/request reconciliation.
	// This is not automatic Retry and does not change nonce, signatures or epochs.
	recovered, err := cuConnect(ctx, app)
	if err != nil {
		t.Fatal("fixture recovery unavailable; no replacement ID")
	}
	defer cuClose(recovered)
	recoverService, _, _ := cuService(recovered, nil, mode, q)
	result, err := recoverService.Stop(ctx, scope, expected, m.stop, nonce, signatures)
	if err != nil {
		t.Fatal("fixture same-command reconciliation failed")
	}
	if mode == cuResponse && !reflect.DeepEqual(result, cuDecode(t, durable)) {
		t.Fatal("fixture replay differs from recorded response")
	}
	after, err := cuObserve(ctx, admin, m)
	if err != nil {
		t.Fatal("fixture recovery readback unavailable")
	}
	cuRequireState(t, after, "SAFE_STOPPED", before.security+1, 1)
	recorded := cuDecode(t, after)
	if !reflect.DeepEqual(result, recorded) || recorded.CommandID != m.stop {
		t.Fatal("fixture recovery receipt mismatch")
	}
	replay, err := recoverService.Stop(ctx, scope, expected, m.stop, nonce, signatures)
	if err != nil || !reflect.DeepEqual(replay, recorded) {
		t.Fatal("fixture repeated replay failed")
	}
	// Same ID but changed nonce changes the canonical request digest. No payload
	// mutation is allowed to pass merely because a Receipt exists.
	_, err = recoverService.Stop(ctx, scope, expected, m.stop, nonce+"-changed", signatures)
	response := application.CommandErrorResponse(err)
	if err == nil || response.Code != "COMMAND_ID_CONFLICT" {
		t.Fatal("fixture changed-digest conflict missing")
	}
	// Negative control ONLY: stale original intent under a replacement ID, with
	// signatures still binding the original ID. The server cannot recognize ALL
	// semantically duplicate new IDs: freshly signed/current-epoch requests are
	// not prevented by command-ID idempotency. Recovery above never uses new IDs.
	_, err = recoverService.Stop(ctx, scope, expected, m.negative, nonce, signatures)
	if err == nil {
		t.Fatal("fixture stale replacement-ID control accepted")
	}
	stable, err := cuObserve(ctx, admin, m)
	if err != nil {
		t.Fatal("fixture control readback unavailable")
	}
	if !reflect.DeepEqual(stable, after) {
		t.Fatal("fixture replay/control changed stop state or receipt")
	}
	if cuCheckNegative(ctx, admin, m) != nil {
		t.Fatal("fixture negative-control effects mismatch")
	}
	// Replay must happen before Release: authority changes supersede old success.
	activation := recorded.State
	activation.Mode = domain.ScopeActive
	activation.ScopeActivationEpoch++
	activation.SecurityEpoch++
	releaseSigs := cuSign(t, keys, signers, domain.SafetyActionRelease, scope, recorded.State.SecurityEpoch, m.release, nonce, &activation)
	releaseResult, err = recoverService.Release(ctx, scope, recorded.State.SecurityEpoch, m.release, nonce, activation, releaseSigs)
	if err != nil || releaseResult.State.SecurityEpoch != expected+2 || releaseResult.State.ScopeActivationEpoch != 1 || releaseResult.State.Mode != domain.ScopeActive {
		t.Fatal("fixture signed cleanup Release failed")
	}
	if cuCheckRelease(ctx, admin, m, before.security+2) != nil {
		t.Fatal("fixture Release readback failed")
	}
	safeToClean = true
	phase := 0
	if mode == cuResponse {
		phase = 1
	}
	t.Logf("fixture phase=%d backend_pid=%d backend_gone=1 driver_failed=1 callbacks=1 attempts=1 security_before=%d security_after=%d activation_before=0 activation_after=1 stop_receipts=1 stop_events=1 stop_outbox=1", phase, pid, before.security, before.security+2)
}

func cuCheckNegative(ctx context.Context, cfg *pgx.ConnConfig, m cuManifest) error {
	c, err := cuConnect(ctx, cfg)
	if err != nil {
		return cuFault
	}
	defer cuClose(c)
	var ok bool
	err = c.QueryRow(ctx, `SELECT (SELECT count(*)=1 FROM raw.command_receipts WHERE command_id=$1 AND status='REJECTED')
 AND NOT EXISTS(SELECT FROM raw.domain_events WHERE event_id=$2)
 AND NOT EXISTS(SELECT FROM raw.event_outbox WHERE event_id=$2)`, m.negative, "safety/"+m.negative).Scan(&ok)
	if err != nil || !ok {
		return cuFault
	}
	return nil
}
func cuCheckRelease(ctx context.Context, cfg *pgx.ConnConfig, m cuManifest, epoch int64) error {
	c, err := cuConnect(ctx, cfg)
	if err != nil {
		return cuFault
	}
	defer cuClose(c)
	var ok bool
	err = c.QueryRow(ctx, `SELECT (SELECT mode='ACTIVE' AND activation_epoch=1 FROM raw.policy_scopes WHERE scope_id=$1)
 AND (SELECT security_epoch=$2 FROM raw.security_generation WHERE singleton_id=true)
 AND (SELECT authorization_epoch=0 AND NOT safe_baseline AND effective_bundle_digest=$3 FROM raw.roots WHERE root_id=$4)
 AND (SELECT count(*)=2 FROM raw.command_receipts WHERE command_id=ANY($5::text[]) AND status='SUCCEEDED')
 AND (SELECT count(*)=2 FROM raw.domain_events WHERE event_id=ANY($6::text[]))
 AND (SELECT count(*)=2 FROM raw.event_outbox WHERE event_id=ANY($6::text[]))`, m.scope, epoch, m.bundle, m.root, []string{m.stop, m.release}, []string{"safety/" + m.stop, "safety/" + m.release}).Scan(&ok)
	if err != nil || !ok {
		return cuFault
	}
	return nil
}
func cuCleanup(ctx context.Context, cfg *pgx.ConnConfig, m cuManifest, epoch domain.Epoch) error {
	if cuCheckRelease(ctx, cfg, m, int64(epoch)) != nil {
		return cuFault
	}
	c, err := cuConnect(ctx, cfg)
	if err != nil {
		return cuFault
	}
	defer cuClose(c)
	tx, err := c.Begin(ctx)
	if err != nil {
		return cuFault
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM raw.event_outbox WHERE event_id=ANY($1::text[])`, []any{m.events()}},
		{`DELETE FROM raw.domain_events WHERE event_id=ANY($1::text[])`, []any{m.events()}},
		{`DELETE FROM raw.command_receipts WHERE command_id=ANY($1::text[])`, []any{m.commands()}},
		{`DELETE FROM raw.roots WHERE root_id=$1 AND scope_id=$2`, []any{m.root, m.scope}},
		{`DELETE FROM raw.policy_scopes WHERE scope_id=$1`, []any{m.scope}},
		{`DELETE FROM raw.policy_bundles WHERE bundle_digest=$1`, []any{m.bundle}},
	} {
		if _, err = tx.Exec(ctx, step.sql, step.args...); err != nil {
			return cuFault
		}
	}
	if tx.Commit(ctx) != nil {
		return cuFault
	}
	// Fresh independent session after cleanup; no SecurityEpoch reset or hidden sweep.
	fresh, err := cuConnect(ctx, cfg)
	if err != nil {
		return cuFault
	}
	defer cuClose(fresh)
	n, err := cuCollision(ctx, fresh, m)
	if err != nil || n != 0 {
		return cuFault
	}
	var observed int64
	if fresh.QueryRow(ctx, `SELECT security_epoch FROM raw.security_generation WHERE singleton_id=true`).Scan(&observed) != nil || observed != int64(epoch) {
		return cuFault
	}
	return nil
}
