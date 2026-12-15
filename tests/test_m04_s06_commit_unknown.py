"""Offline source-boundary checks, not PostgreSQL/driver execution evidence."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TRANSPORT = ROOT / "internal/storage/postgres/commit_unknown_transport_test.go"
INTEGRATION = ROOT / "internal/storage/postgres/commit_unknown_integration_test.go"


class CommitUnknownSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.transport = TRANSPORT.read_text(encoding="utf-8")
        cls.integration = INTEGRATION.read_text(encoding="utf-8")

    def test_build_and_explicit_opt_in(self):
        self.assertTrue(self.integration.startswith(
            "//go:build integration && paddock_test && commit_unknown\n"))
        self.assertIn('os.Getenv("PADDOCK_COMMIT_UNKNOWN_INTEGRATION")', self.integration)
        self.assertIn('"approved-private-fixture"', self.integration)
        self.assertIn('t.Skip("fixture requires separate explicit live-fault approval")', self.integration)
        self.assertNotIn("//go:build", self.transport)

    def test_real_driver_failure_and_no_synthetic_error(self):
        self.assertIn("cfg.DialFunc =", self.integration)
        self.assertIn("DialContext(dialCtx, network, address)", self.integration)
        self.assertIn("PgConn().SyncConn(ctx)", self.integration)
        self.assertIn("tx.Tx.Commit(ctx)", self.integration)
        self.assertIn("driverFailed.Store(err != nil)", self.integration)
        self.assertIn("return err", self.integration)
        self.assertIn("port.ErrCommitOutcomeUnknown", self.integration)
        self.assertIn("application.FailureUnknownCommit", self.integration)
        self.assertIn("application.Retry(ctx, r.inner, 3, 0", self.integration)
        self.assertIn("retry.callbacks.Load() != 1", self.integration)
        self.assertNotIn("errSimulated", self.integration)

    def test_deterministic_bounded_transport(self):
        for needle in ("cuMaxFrame", "io.ReadFull", "binary.BigEndian.Uint32",
                       "close(c.reached)", "c.wait()", "close(c.writeReady)",
                       '"COMMIT\\x00"', "c.verified.Store(true)", "clear(scratch[:k])"):
            self.assertIn(needle, self.transport)
        self.assertNotIn("time.Sleep", self.integration + self.transport)
        self.assertNotIn("net.Listen", self.integration + self.transport)
        self.assertNotIn("net.Pipe", re.sub(r"//[^\n]*", "", self.transport))
        self.assertIn('os.Getenv("PADDOCK_COMMIT_UNKNOWN_SYNTHETIC")', self.transport)
        self.assertIn('passfile=" + os.DevNull', self.transport)
        self.assertIn("cfg.LookupFunc =", self.transport)
        self.assertIn("lookups.Load() == 0", self.transport)
        self.assertIn("conn.PgConn().CleanupDone()", self.transport)
        self.assertNotIn("net.Dial", re.sub(r"//[^\n]*", "", self.transport))
        for name in ("Framing", "Response", "Cancellation", "RecoveryUnavailable", "DriverCommit"):
            self.assertIn("func TestCommitUnknownTransport" + name, self.transport)

    def test_independent_readback_termination_and_unavailable(self):
        self.assertIn("func cuObserve", self.integration)
        self.assertIn("cuConnect(ctx, cfg)", self.integration)
        self.assertIn("cuBackendGone(termCtx, admin, pid, backendStart)", self.integration)
        # Restricted cross-role backend_start must never imply termination.
        self.assertIn("backend_start=$2 OR backend_start IS NULL", self.integration)
        self.assertIn("cuRecoveryReady(unavailableErr, true)", self.integration)
        self.assertIn('"fixture recovery unavailable; no replacement ID"', self.integration)
        self.assertIn("cuRequireState(t, durable, \"ACTIVE\", before.security, 0)", self.integration)
        self.assertIn('cuRequireState(t, durable, "SAFE_STOPPED", before.security+1, 1)', self.integration)

    def test_receipt_envelope_identity_and_controls(self):
        for needle in ("application.CommandResponseSchema", "envelope.Result",
                       'response.Code != "COMMAND_ID_CONFLICT"',
                       "reflect.DeepEqual(stable, after)", "cuCheckNegative(ctx, admin, m)",
                       "signatures still binding the original ID", "semantically duplicate new IDs"):
            self.assertIn(needle, self.integration)
        # Only the explicitly labelled negative control may use replacement ID.
        self.assertEqual(self.integration.count("expected, m.negative, nonce, signatures"), 1)
        self.assertGreaterEqual(self.integration.count("expected, m.stop, nonce, signatures"), 3)

    def test_exact_manifest_cleanup_and_monotonic_epochs(self):
        for needle in ("cuCollision(ctx, setup, m)", "cuCollision(ctx, fresh, m)",
                       "safeToClean := false", "if !safeToClean", "cuCheckRelease",
                       "releaseResult.State.SecurityEpoch != expected+2", "global SecurityEpoch +4"):
            self.assertIn(needle, self.integration)
        deletes = re.findall(r"DELETE FROM raw\.(\w+)", self.integration)
        self.assertEqual(deletes, ["event_outbox", "domain_events", "command_receipts",
                                   "roots", "policy_scopes", "policy_bundles"])
        self.assertNotRegex(self.integration, r"(?i)\b(?:TRUNCATE|DROP|ALTER|GRANT|REVOKE)\s+(?:TABLE|SCHEMA|ROLE)\b")
        self.assertNotIn("UPDATE raw.security_generation", self.integration)
        self.assertNotRegex(self.integration, r"(?i)DELETE[^`]*\bLIKE\b")
        self.assertNotIn("pg_terminate_backend", self.integration)
        self.assertNotIn("pg_cancel_backend", self.integration)

    def test_minimal_dependencies_and_fixed_output(self):
        code = re.sub(r"//[^\n]*", "", self.integration)
        for forbidden in ("requireSchema(", "seedFixtures(", "cleanupFixtures(",
                          "readM04CommandReceipt(", "newM04SafetyQuorum(",
                          "makeM04SafetySignatures(", "exec.Command", "os.Setenv"):
            self.assertNotIn(forbidden, code)
        self.assertIn('cfg.Host != cuSocket', self.integration)
        self.assertIn('cfg.Port != 55485', self.integration)
        self.assertIn('cfg.Tracer = nil', self.integration)
        self.assertNotRegex(code, r't\.(?:Fatal|Error|Log)\(\s*(?:err|first|response|cfg|signatures)\b')
        self.assertNotRegex(code, r't\.(?:Fatalf|Errorf|Logf)\([^\n]*%[+]?v')
        self.assertNotIn("fmt.Print", code)

    def test_established_unix_endpoint_verified_before_query(self):
        connect = self.integration.split("func cuConnect(", 1)[1].split("\nfunc cuClose(", 1)[0]
        remote = "remote := conn.PgConn().Conn().RemoteAddr()"
        guard = ('if !cuApprovedPeer(remote) {\n'
                 '\t\t_ = conn.Close(ctx)\n'
                 '\t\treturn nil, cuFault\n'
                 '\t}')
        # Nil, TCP and every non-exact socket path must close/refuse before SQL.
        self.assertIn(remote, connect)
        self.assertIn(guard, connect)
        self.assertLess(connect.index("pgx.ConnectConfig("), connect.index(remote))
        self.assertLess(connect.index(remote), connect.index(guard))
        self.assertLess(connect.index(guard), connect.index("conn.QueryRow("))
        self.assertIn('const cuSocket = "/var/lib/postgresql/pdk-m04s05-20261028-01/socket"',
                      self.integration)

    def test_pure_peer_predicate_and_offline_table_cases(self):
        helper = self.integration.split("func cuApprovedPeer(", 1)[1].split(
            "\nfunc TestCommitUnknownApprovedPeer(", 1)[0]
        self.assertEqual(helper, '''remote net.Addr) bool {
\treturn remote != nil && remote.Network() == "unix" && remote.String() == cuSocket+"/.s.PGSQL.55485"
}
''')
        table = self.integration.split("func TestCommitUnknownApprovedPeer(", 1)[1].split(
            "\nfunc cuConnect(", 1)[0]
        for row in (
                '{name: "nil"}',
                '{name: "tcp", remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55485}}',
                '{name: "exact_absolute", remote: &net.UnixAddr{Net: "unix", Name: cuSocket + "/.s.PGSQL.55485"}, want: true}',
                '{name: "relative", remote: &net.UnixAddr{Net: "unix", Name: ".s.PGSQL.55485"}}',
                '{name: "wrong_unix_path", remote: &net.UnixAddr{Net: "unix", Name: cuSocket + "-other/.s.PGSQL.55485"}}',
                '{name: "wrong_unix_port", remote: &net.UnixAddr{Net: "unix", Name: cuSocket + "/.s.PGSQL.5432"}}'):
            self.assertIn(row, table)
        self.assertIn("if got := cuApprovedPeer(tc.remote); got != tc.want {", table)
        for forbidden in ("cuConfig(", "cuConnect(", "os.Getenv(", "net.Dial", "pgx."):
            self.assertNotIn(forbidden, table)

    def test_validate_connect_refused_in_config_before_connect(self):
        config = self.integration.split("func cuConfig(", 1)[1].split(
            "\n// cuApprovedPeer", 1)[0]
        self.assertIn('len(cfg.RuntimeParams) != 0 || cfg.ValidateConnect != nil {\n'
                      '\t\tt.Fatal("fixture endpoint refused")\n\t}', config)
        self.assertLess(config.index("cfg.ValidateConnect != nil"), config.index("return cfg"))
        self.assertNotIn("pgx.ConnectConfig(", config)
        self.assertNotIn("cfg.ValidateConnect =", self.integration)

    def test_ordinary_role_identity_query_preserves_server_guards(self):
        connect = self.integration.split("func cuConnect(", 1)[1].split("\nfunc cuClose(", 1)[0]
        query = re.search(r'conn\.QueryRow\(ctx, `(.*?)`, cfg\.User\)\.Scan\(&ok\)',
                          connect, re.DOTALL)
        self.assertIsNotNone(query)
        self.assertEqual(query.group(1), """SELECT current_database()='paddock_test' AND current_user=$1 AND session_user=$1
 AND current_setting('server_version_num')='180006' AND current_setting('listen_addresses')=''
 AND current_setting('port')='55485' AND NOT pg_is_in_recovery()""")
        self.assertIn('if err != nil || !ok {\n\t\t_ = conn.Close(ctx)\n'
                      '\t\treturn nil, cuFault\n\t}', connect)
        for check in ('cfg.Database != "paddock_test"', 'cfg.User != role',
                      'cfg.Host != cuSocket', 'cfg.Port != 55485',
                      'cfg.TLSConfig != nil', 'len(cfg.Fallbacks) != 0',
                      'len(cfg.RuntimeParams) != 0', 'cfg.ValidateConnect != nil'):
            self.assertIn(check, self.integration)

    def test_privileged_operator_preflight_remains_separate(self):
        self.assertIn('Privileged operator preflight must still check unix_socket_directories.',
                      self.integration)
        self.assertIn('Independent operator pre/post catalog/ACL/system-identifier/quiescence checks',
                      self.integration)
        self.assertNotIn("current_setting('unix_socket_directories')", self.integration)
        self.assertNotRegex(self.integration, r'(?i)\b(?:GRANT|ALTER ROLE)\b[^\n]*pg_read_all_settings')

    def test_product_contract_still_used(self):
        transactor = (ROOT / "internal/storage/postgres/transactor.go").read_text(encoding="utf-8")
        retry = (ROOT / "internal/governance/application/retry.go").read_text(encoding="utf-8")
        self.assertIn("errors.Join(port.ErrCommitOutcomeUnknown, err)", transactor)
        self.assertIn("if unknownCommit(err)", retry)
        self.assertIn("v5 v5.11.0", (ROOT / "go.mod").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
