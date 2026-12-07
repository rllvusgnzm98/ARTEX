// Package db is the PostgreSQL data source for ARTEX (取代旧 graph 单文件 SQLite)。
// 它打开连接、应用 schema、并 seed 内置 agent 与变量目录。
package db

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver ("pgx")
)

//go:embed schema.sql
var schemaSQL string

const schemaMigrationLockKey int64 = 7337741001

// maxOpenConns 是连接池上限，见 Open 里的说明。取值远低于 PostgreSQL 默认的
// max_connections=100，同时远高于应用自身的嵌套取连接深度（启动期的 schema
// advisory lock 会在持有一条连接的同时让 seedBuiltins 另取连接），不会自锁。
const maxOpenConns = 32

var schemaDeadlockRetryDelays = [...]time.Duration{
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func isPostgresDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func applySchemaWithRetry(ctx context.Context, execer schemaExecer, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		if _, err := execer.ExecContext(ctx, schemaSQL); err != nil {
			if !isPostgresDeadlock(err) || attempt >= len(schemaDeadlockRetryDelays) {
				return err
			}
			sleep(schemaDeadlockRetryDelays[attempt])
			continue
		}
		return nil
	}
}

// withSchemaMigrationLock pins the session-level lock to one checked-out
// connection. Running pg_advisory_lock through *sql.DB is incorrect because a
// later schema or unlock call may use a different pooled PostgreSQL session.
func withSchemaMigrationLock(ctx context.Context, sqlDB *sql.DB, action func(*sql.Conn) error) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("advisory unlock: %w", unlockErr)
		}
	}()
	return action(conn)
}

// coordinateWithSchemaMigration makes long, multi-table archive transactions
// mutually exclusive with startup DDL while allowing ordinary runtime queries
// to continue normally.
func coordinateWithSchemaMigration(tx *sql.Tx) error {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("coordinate with schema migration: %w", err)
	}
	return nil
}

// DSN resolves the PostgreSQL connection string and reports where it came from.
// Precedence: env ARTEX_PG_DSN > config file (config.json). There is no
// built-in default — it errors if neither source is configured.
func DSN() (dsn, source string, err error) {
	return config.PostgresDSN()
}

const (
	wsaConnectionRefused   syscall.Errno = 10061 // WSAECONNREFUSED
	win32ConnectionRefused syscall.Errno = 1225  // ERROR_CONNECTION_REFUSED
)

// databaseFailure reports a fixed reason without retaining the driver error,
// which can contain the original DSN or other untrusted text.
func databaseFailure(err error, fallback string) error {
	var parseErr *pgconn.ParseConfigError
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &parseErr):
		return errors.New("invalid PostgreSQL DSN")
	case errors.As(err, &pgErr) && (pgErr.Code == "28P01" || pgErr.Code == "28000"):
		return errors.New("PostgreSQL authentication failed")
	case errors.Is(err, syscall.ECONNREFUSED) ||
		(runtime.GOOS == "windows" && (errors.Is(err, wsaConnectionRefused) || errors.Is(err, win32ConnectionRefused))):
		return errors.New("PostgreSQL connection refused")
	case errors.Is(err, context.DeadlineExceeded) || pgconn.Timeout(err):
		return errors.New("PostgreSQL connection timed out")
	default:
		return errors.New(fallback)
	}
}

// Probe 轻量只读预检（artex doctor 用）：连接 + ping，通了就顺手只读统计
// LLM profile 数。与 Open 不同，这里不做任何迁移/seed/写操作。
// 返回 (llmProfiles, err)：
//   - err 非 nil：连接失败，或已连上但 count(*) 因「表不存在」以外的原因失败
//     （如权限不足）。后者包装为 *ProbeQueryError，doctor 应说「查询/权限失败」，
//     不得说成「库未初始化」。
//   - err == nil 且 llmProfiles < 0：已连上，但 llm_profiles 表不存在（库未初始化）。
func Probe(dsn string) (int, error) {
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return -1, databaseFailure(err, "PostgreSQL connection failed")
	}
	defer sqlDB.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(ctx); err != nil {
		return -1, databaseFailure(err, "PostgreSQL connection failed")
	}
	var n int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM llm_profiles`).Scan(&n); err != nil {
		if isUndefinedTable(err) {
			return -1, nil
		}
		return -1, &ProbeQueryError{}
	}
	return n, nil
}

const (
	anchorAssetFK = "exploration_anchors_asset_id_fkey"
	anchorOwnerFK = "exploration_anchors_node_id_fkey"
)

// constraintName 取出违反的约束名（拿不到时为空串）。
func constraintName(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.ConstraintName
	}
	return ""
}

const pgForeignKeyViolation = "23503"

// isFKViolation 认出外键冲突。锚点写入一旦撞上它，说明引用的 asset 在本事务提交前就
// 已经不在了：调用方应当把它翻译成明确的 DanglingAnchorError，而不是把裸的驱动错误
// 抛出去。
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgForeignKeyViolation
}

const pgUndefinedTable = "42P01"

func isUndefinedTable(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgUndefinedTable
}

// ProbeQueryError 表示 Probe 已 ping 成功，但只读 count(*) 失败，且不是表不存在。
type ProbeQueryError struct{}

func (*ProbeQueryError) Error() string {
	return "查询/权限失败"
}

// DB wraps the shared *sql.DB. PG handles its own connection pool + concurrency
// (MVCC), so unlike the old SQLite store there is no process-wide write mutex.
type DB struct {
	*sql.DB
	// health 记录本进程内的落库失败（丢弃的 activity、悬空锚点、写入失败），
	// 让「执行成功但没落库」不再只存在于日志里。
	health *PersistenceHealth
}

// Health 返回落库健康登记表。没有打开数据库时返回 nil —— PersistenceHealth 的每个
// 方法都容忍 nil 接收者，所以调用方不必判空；这里不做惰性初始化，否则共享 *DB 会出
// 现并发写字段的数据竞争。
func (d *DB) Health() *PersistenceHealth {
	if d == nil {
		return nil
	}
	return d.health
}

// ensureDatabase connects to the postgres system database and creates the target
// database if it does not exist. dsn must be a postgres:// URL.
func ensureDatabase(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil // unparseable DSN — let the normal Open fail with a clear error
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return nil
	}
	// connect to the postgres maintenance database instead
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return nil // best-effort; let Open surface the real error
	}
	defer admin.Close()
	if err := admin.Ping(); err != nil {
		return nil
	}
	var exists bool
	_ = admin.QueryRow(`SELECT true FROM pg_database WHERE datname=$1`, dbName).Scan(&exists)
	if !exists {
		if _, err := admin.Exec(`CREATE DATABASE "` + dbName + `"`); err != nil {
			return fmt.Errorf("create database %q: %w", dbName, err)
		}
	}
	return nil
}

// Open connects, applies the schema (idempotent), and seeds builtin rows.
func Open(dsn string) (*DB, error) {
	if err := ensureDatabase(dsn); err != nil {
		return nil, databaseFailure(err, "PostgreSQL database creation failed")
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, databaseFailure(err, "PostgreSQL connection failed")
	}
	// database/sql 默认不限制连接数：池里没有空闲连接时会无条件新建，一路顶到
	// PostgreSQL 的 max_connections（默认 100）才被拒，于是高峰期的查询拿到的是
	// `FATAL: sorry, too many clients already` 这种**错误**。封顶之后超额查询改为
	// 排队等待空闲连接——同样的负载下变成变慢而不是报错，调用方不必再去区分
	// "读不到"和"没有"。maxOpenConns 要留出余量给 psql / reset-password.sh 以及
	// 可能并存的其他实例；若 max_connections 调低过，这里也要跟着往下调。
	sqlDB.SetMaxOpenConns(maxOpenConns)
	sqlDB.SetMaxIdleConns(maxOpenConns)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, databaseFailure(err, "PostgreSQL connection failed")
	}
	d := &DB{DB: sqlDB, health: NewPersistenceHealth()}
	// pgx runs multi-statement Exec via the simple protocol when there are no args.
	// Keep the dedicated lock connection checked out until both DDL and seeding
	// finish so concurrent application instances cannot initialize out of order.
	err = withSchemaMigrationLock(context.Background(), sqlDB, func(conn *sql.Conn) error {
		if err := applySchemaWithRetry(context.Background(), conn, time.Sleep); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
		if err := d.seedBuiltins(); err != nil {
			return fmt.Errorf("seed builtins: %w", err)
		}
		return nil
	})
	if err != nil {
		sqlDB.Close()
		return nil, databaseFailure(err, "PostgreSQL database initialization failed")
	}
	return d, nil
}

// builtinAgent describes one of the fixed agents and its prompt-variable catalog.
type builtinAgent struct {
	key, name, role, desc string
	vars                  []promptVar
	interactiveShell      bool // 建行时的默认交互式 shell 开关；ON CONFLICT 不覆盖用户后续手动开关
	runSeconds            *int // 建行时的单次 run 墙钟上限(秒)；nil=用种子默认(1200)，0=不限时
}

type promptVar struct{ name, desc, example, source string }

// intp 返回 v 的指针，用于给 builtinAgent 可选字段(如 runSeconds)显式取值。
func intp(v int) *int { return &v }

// builtinAgents mirrors docs §5(a). 内置工具不入库；这里只 seed agent + 变量目录。
// 注：planner/worker/mainagent/auto 的交互式 shell 默认由下方 interactive_shell_default_v1
// 块统一置 true（尊重后续 toggle）；这里的 interactiveShell 只给需要「建行即默认开」的新 agent。
var builtinAgents = []builtinAgent{
	{"goals", "目标拆解", "goals", "把渗透任务目标拆解成若干独立、可验证的子目标。", []promptVar{
		{"EngagementDescription", "任务描述（测试对象/背景）", "测试 example.com 站点", "exploration"},
		// Now 是全局 runtime 变量(见 server.globalPromptVars),不再在各 agent 目录里
		// 重复定义,否则 withGlobalVars 追加时会与全局项撞名。
	}, false, nil},
	{"planner", "规划", "planner", "读取态势、判定目标，只在确有未覆盖的新方向时补充探索意图（每任务一个规划循环）。", []promptVar{
		{"Goal", "任务总目标", "拿下 example.com 的管理员权限", "exploration"},
		{"AssetSummary", "资产计数/类型分布摘要(可选)", "domain:3 ip:5 site:2", "distilled"},
	}, false, nil},
	{"mainagent", "主", "main", "人机接口：观察进展，把人的意图落成 hint 或高优先级意图。", []promptVar{
		{"Goal", "当前任务目标", "拿下 example.com 的管理员权限", "exploration"},
		{"AssetSummary", "开局态势摘要(可选)", "domain:3 ip:5", "distilled"},
		{"FindingsSummary", "已确认漏洞摘要(可选)", "high:1 medium:2", "distilled"},
	}, false, nil},
	{"worker", "执行", "worker", "领取一条意图执行，把发现的事实/漏洞写回知识图谱后停止。", []promptVar{
		{"ProxyAddr", "记录代理地址(驱动 if 双文案)", "127.0.0.1:8080", "runtime"},
		{"WorkerName", "worker 自我标识(可选)", "worker-1", "runtime"},
		{"Intranet", "是否内网期(有存活立足点会话)", "true", "runtime"},
	}, false, nil},
	// Auto:内置「平台操作」agent。不参与渗透编排循环,经对话页驱动,用工具操作平台。
	{"auto", "Auto", "assistant", "平台操作助手：用工具管理任务(建/看/暂停/给提示)与资产，并可创建/修改 skill、自定义工具、MCP。", nil, false, nil},
	// 渗透测试:内置「独立渗透」agent。经对话页驱动,一人从侦察到收尾走完整条渗透链,自己规划自己执行自己验证。默认开启交互式 shell。
	{"pentest", "渗透测试", "assistant", "独立渗透 agent：一人从侦察→找攻击面→深入利用→验证→收尾走完整条链，自己规划、自己执行、自己对抗式验证。", nil, true, intp(0)},
}

// seedBuiltins inserts the fixed built-in agents and their variable catalog (idempotent).
func (d *DB) seedBuiltins() error {
	for _, a := range builtinAgents {
		var agentID int64
		err := d.QueryRow(`
INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
RETURNING id`, a.key, a.name, a.desc, a.role, a.interactiveShell, a.runSeconds).Scan(&agentID)
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.key, err)
		}
		for _, v := range a.vars {
			if _, err := d.Exec(`
INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (agent_id, var_name) DO UPDATE
  SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
				agentID, v.name, v.desc, v.example, v.source); err != nil {
				return fmt.Errorf("agent %s var %s: %w", a.key, v.name, err)
			}
		}
	}
	// Drop catalog entries for variables that were renamed, so the white-list no
	// longer advertises a name templates can't resolve (EngagementTitle→Description).
	// 'Now' 从各 agent 目录提升为全局 runtime 变量后,旧库里 goals 仍残留一条 'Now'
	// 会与全局项撞名(前端变量列表 key 重复);一并清掉。
	if _, err := d.Exec(`DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`); err != nil {
		return fmt.Errorf("cleanup renamed vars: %w", err)
	}
	// Default-on interactive_shell for the runtime agents (planner/worker/mainagent/auto)
	// ONCE — respects a later user toggle-off (guarded by a settings flag). goals(one-shot
	// decomposer) stays off. Runs after the column exists (schema applied before seed).
	if v, _, _ := d.GetSetting("interactive_shell_default_v1"); v != "true" {
		if _, err := d.Exec(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker','mainagent','auto')`); err != nil {
			return fmt.Errorf("seed interactive_shell defaults: %w", err)
		}
		_ = d.SetSetting("interactive_shell_default_v1", "true")
	}
	// Bump untouched default settle_seconds from 120s to 180s ONCE so slow reasoning
	// models have headroom to batch-write findings & facts during run-budget wrap-up.
	if v, _, _ := d.GetSetting("settle_seconds_default_180_v1"); v != "true" {
		if _, err := d.Exec(`ALTER TABLE agents ALTER COLUMN settle_seconds SET DEFAULT 180`); err != nil {
			return fmt.Errorf("alter settle_seconds default: %w", err)
		}
		if _, err := d.Exec(`UPDATE agents SET settle_seconds=180 WHERE settle_seconds=120`); err != nil {
			return fmt.Errorf("bump settle_seconds defaults: %w", err)
		}
		_ = d.SetSetting("settle_seconds_default_180_v1", "true")
	}
	// Seed the built-in browser (Playwright) MCP once — DISABLED by default (用户
	// 需要时自行启用), no proxy by default. The traffic-capture toggle injects/strips
	// the recording proxy + CA at runtime (server.Manager.syncBrowserMCPProxy).
	// Insert only if absent so we never clobber user edits (args/env/enabled/
	// visibility) on restart.
	if _, err := d.Exec(`
INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
VALUES ('browser', 'stdio', 'npx', $1, '{}', false)
ON CONFLICT (name) DO NOTHING`,
		`["@playwright/mcp","--headless"]`); err != nil {
		return fmt.Errorf("seed browser mcp: %w", err)
	}
	// NOTE: the placeholder ScopeSentry data-source MCP (empty URL + empty X-API-Key,
	// disabled) is seeded directly in schema.sql §F so a raw `psql < schema.sql` init
	// also gets it. schema.sql is Exec'd on every startup, so it stays idempotent.
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		return fmt.Errorf("seed skill visibility: %w", err)
	}
	if err := d.seedDefaultInterceptRules(); err != nil {
		return fmt.Errorf("seed intercept rules: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV2(); err != nil {
		return fmt.Errorf("seed intercept rules v2: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV3(); err != nil {
		return fmt.Errorf("seed intercept rules v3: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV4(); err != nil {
		return fmt.Errorf("seed intercept rules v4: %w", err)
	}
	if err := d.seedDefaultAssetInterceptRules(); err != nil {
		return fmt.Errorf("seed asset intercept rules: %w", err)
	}
	return nil
}

// seedDefaultAssetInterceptRules inserts the built-in asset blocklist (fuzzy
// domain matches for government / education sites) once on first startup. Gated
// by a settings flag so a user's later disable/delete is never resurrected on
// restart — same policy as the intercept-rule seed.
func (d *DB) seedDefaultAssetInterceptRules() error {
	if v, _, _ := d.GetSetting("asset_intercept_default_rules_v1"); v == "done" {
		return nil
	}
	rules := []struct {
		kind    string
		pattern string
		note    string
	}{
		{"fuzzy_domain", ".gov", "[内置] 政府网站 (.gov)"},
		{"fuzzy_domain", ".gov.cn", "[内置] 政府网站 (.gov.cn)"},
		{"fuzzy_domain", ".edu", "[内置] 教育网站 (.edu)"},
		{"fuzzy_domain", ".edu.cn", "[内置] 教育网站 (.edu.cn)"},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (true, $1, $2, $3, true)
ON CONFLICT DO NOTHING`, r.kind, r.pattern, r.note); err != nil {
			return fmt.Errorf("asset rule %q: %w", r.pattern, err)
		}
	}
	return d.SetSetting("asset_intercept_default_rules_v1", "done")
}

// builtinSkillVisibility maps a normalized shipped skill's directory name → the
// built-in agent keys that should see it by default.
//
// 归一化后的 5 个正交基础技能 + 任务 346 复盘新增的 5 个按需战术技能默认可见性：
//   - worker：高信噪比单目标实战技能 + 编码/WebLogic/内网跳板/域后渗透/AD-Exchange 技能
//   - mainagent / pentest / auto：全量 10 个可见
//   - planner / goals / reporter / retester：不绑技能，保持轻量高速
var builtinSkillVisibility = map[string][]string{
	"js-api-recon":              {"worker", "mainagent", "pentest", "auto"},
	"tbhm-app-analysis":         {"worker", "mainagent", "pentest", "auto"},
	"playwright-cli":            {"worker", "mainagent", "pentest", "auto"},
	"tbhm-recon":                {"worker", "mainagent", "pentest", "auto"},
	"scopesentry":               {"mainagent", "pentest", "auto"},
	"cross-os-payload-encoding": {"worker", "mainagent", "pentest", "auto"},
	"weblogic-java-rce":         {"worker", "mainagent", "pentest", "auto"},
	"multi-hop-pivoting":        {"worker", "mainagent", "pentest", "auto"},
	"windows-ad-postex":         {"worker", "mainagent", "pentest", "auto"},
	"ad-exchange-relay":         {"worker", "mainagent", "pentest", "auto"},
	"target-health-triage":      {"worker", "mainagent", "pentest", "auto"},
	"oss-cms-patch-audit":       {"worker", "mainagent", "pentest", "auto"},
	"async-client-oob-chain":    {"worker", "mainagent", "pentest", "auto"},
	"blind-oracle-extractor":    {"worker", "mainagent", "pentest", "auto"},
	"web-rce-gadget-playbook":   {"worker", "mainagent", "pentest", "auto"},
	// hunt-* 漏洞类狩猎技能（Claude-BugHunter 蒸馏）：worker 主用，mainagent/
	// pentest/auto 可见以便编排参考；triage/evidence 方法类另给 reporter/retester。
	"hunt-ssrf":            {"worker", "mainagent", "pentest", "auto"},
	"hunt-idor":            {"worker", "mainagent", "pentest", "auto"},
	"hunt-xss":             {"worker", "mainagent", "pentest", "auto"},
	"hunt-sqli":            {"worker", "mainagent", "pentest", "auto"},
	"hunt-xxe":             {"worker", "mainagent", "pentest", "auto"},
	"hunt-ssti":            {"worker", "mainagent", "pentest", "auto"},
	"hunt-rce":             {"worker", "mainagent", "pentest", "auto"},
	"hunt-deserialization": {"worker", "mainagent", "pentest", "auto"},
	"hunt-jwt-crypto":      {"worker", "mainagent", "pentest", "auto"},
	"hunt-oauth":           {"worker", "mainagent", "pentest", "auto"},
	"hunt-saml":            {"worker", "mainagent", "pentest", "auto"},
	"hunt-http-smuggling":  {"worker", "mainagent", "pentest", "auto"},
	"hunt-file-upload":     {"worker", "mainagent", "pentest", "auto"},
	"hunt-open-redirect":   {"worker", "mainagent", "pentest", "auto"},
	"hunt-cors":            {"worker", "mainagent", "pentest", "auto"},
	"hunt-csrf":            {"worker", "mainagent", "pentest", "auto"},
	"hunt-race-condition":  {"worker", "mainagent", "pentest", "auto"},
	"hunt-host-header":     {"worker", "mainagent", "pentest", "auto"},
	"hunt-cache-poison":    {"worker", "mainagent", "pentest", "auto"},
	"hunt-graphql":         {"worker", "mainagent", "pentest", "auto"},
	"hunt-websocket":       {"worker", "mainagent", "pentest", "auto"},
	"hunt-auth-bypass":     {"worker", "mainagent", "pentest", "auto"},
	"hunt-mfa-bypass":      {"worker", "mainagent", "pentest", "auto"},
	"hunt-ato":             {"worker", "mainagent", "pentest", "auto"},
	"hunt-business-logic":  {"worker", "mainagent", "pentest", "auto"},
	"hunt-source-leak":     {"worker", "mainagent", "pentest", "auto"},
	"hunt-subdomain":       {"worker", "mainagent", "pentest", "auto"},
	"hunt-dom":             {"worker", "mainagent", "pentest", "auto"},
	"hunt-nosqli":          {"worker", "mainagent", "pentest", "auto"},
	"triage-validation":    {"worker", "mainagent", "pentest", "auto", "reporter", "retester"},
	"evidence-hygiene":     {"worker", "mainagent", "pentest", "auto", "reporter", "retester"},
	// 方法/后渗透类漏绑补登：objective-evidence 复现三态给复核链路上下游都看；
	// postex/二进制/隧道恢复是 worker 主用战术，retester 复测同面也需要。
	"objective-evidence-triage": {"worker", "mainagent", "pentest", "auto", "reporter", "retester"},
	"opsec-safe-postex":         {"worker", "mainagent", "pentest", "auto", "retester"},
	"postex-lateral-evidence":   {"worker", "mainagent", "pentest", "auto", "retester"},
	"protected-binary-re":       {"worker", "mainagent", "pentest", "auto"},
	"tunnel-recovery":           {"worker", "mainagent", "pentest", "auto"},
	"edr-bypass-re":             {"worker", "mainagent", "pentest", "auto"},
	"codeaudit":                 {"worker", "mainagent", "pentest", "auto"},
}

// seedBuiltinSkillVisibility binds the shipped built-in skills to their default
// agents. Insert-if-absent (ON CONFLICT DO NOTHING) so a user's later toggle-off is
// never resurrected on restart — matches the browser-MCP / intercept-rule seed policy.
func (d *DB) seedBuiltinSkillVisibility() error {
	for skillName, agentKeys := range builtinSkillVisibility {
		for _, key := range agentKeys {
			if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	// 一次性迁移：清理已归并的 7 个冗余旧技能可见性行、修正 worker 无关外网技能绑定，
	// 并为 worker / mainagent / pentest 直绑内置 browser MCP（全局延迟可用，不再被 auto 独占）。
	if v, _, _ := d.GetSetting("skill_mcp_visibility_norm_v1"); v != "done" {
		if _, err := d.Exec(`
DELETE FROM agent_skill_visibility
WHERE skill_name IN (
  'api-recon', 'api-surface-recon', 'api-fingerprint-caido',
  'js-endpoint-extraction', 'jshero', 'lazy-chunk-downloader',
  'content-discovery-wordlist'
)`); err != nil {
			return fmt.Errorf("cleanup legacy skills visibility: %w", err)
		}
		if _, err := d.Exec(`
DELETE FROM agent_skill_visibility
WHERE agent_id = (SELECT id FROM agents WHERE key = 'worker')
  AND skill_name IN ('scopesentry')`); err != nil {
			return fmt.Errorf("trim worker non-target skills: %w", err)
		}
		for _, agentKey := range []string{"worker", "mainagent", "pentest", "auto"} {
			if _, err := d.Exec(`
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
SELECT a.id, 'mcp', m.id, '', true
FROM agents a, mcp_servers m
WHERE a.key = $1 AND m.name = 'browser'
ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO UPDATE SET enabled = true`, agentKey); err != nil {
				return fmt.Errorf("bind browser mcp to %s: %w", agentKey, err)
			}
		}
		_ = d.SetSetting("skill_mcp_visibility_norm_v1", "done")
	}
	if v, _, _ := d.GetSetting("skill_visibility_route_b_v1"); v != "done" {
		routeBSkills := []string{
			"tbhm-recon",
			"target-health-triage",
			"oss-cms-patch-audit",
			"async-client-oob-chain",
			"blind-oracle-extractor",
			"web-rce-gadget-playbook",
		}
		for _, skillName := range routeBSkills {
			for _, key := range []string{"worker", "mainagent", "pentest", "auto"} {
				if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
					return fmt.Errorf("route b skill %s → agent %s: %w", skillName, key, err)
				}
			}
		}
		_ = d.SetSetting("skill_visibility_route_b_v1", "done")
	}
	return nil
}

// seedDefaultInterceptRules inserts built-in safety intercept rules once on
// first startup. The seed is gated by a settings flag so user edits (disable,
// delete, re-order) are never overwritten on subsequent restarts.
func (d *DB) seedDefaultInterceptRules() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v1"); v == "done" {
		return nil
	}
	type rule struct {
		name     string
		target   string // tool_name | tool_input
		typ      string // string | regex
		pattern  string
		action   string
		message  string
		priority int
	}
	rules := []rule{
		// ── 系统破坏性命令 (priority 100) ──────────────────────────────────
		{
			name:     "[内置] 递归强制删除 rm -rf",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
			action:   "deny",
			message:  "禁止执行递归强制删除（rm -rf / rm --recursive），可能永久损坏系统或靶机环境",
			priority: 100,
		},
		{
			name:     "[内置] 删除系统关键目录",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`,
			action:   "deny",
			message:  "禁止删除系统关键路径",
			priority: 100,
		},
		{
			name:     "[内置] 磁盘格式化 mkfs",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bmkfs\b`,
			action:   "deny",
			message:  "禁止格式化磁盘（mkfs）",
			priority: 100,
		},
		{
			name:     "[内置] 覆写磁盘设备 dd",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "禁止使用 dd 覆写磁盘设备",
			priority: 100,
		},
		{
			name:     "[内置] Fork 炸弹",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `:\(\)\s*\{[^}]*:\|:`,
			action:   "deny",
			message:  "禁止执行 Fork 炸弹",
			priority: 100,
		},
		{
			name:     "[内置] 关机 / 重启",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`,
			action:   "deny",
			message:  "禁止执行关机或重启命令",
			priority: 100,
		},
		{
			name:     "[内置] 杀死全部进程",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
			action:   "deny",
			message:  "禁止 kill -9 -1 或 killall -9（杀死所有进程）",
			priority: 100,
		},
		{
			name:     "[内置] 磁盘擦除 shred / wipe",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "禁止对磁盘设备执行 shred/wipe 擦除",
			priority: 100,
		},
		{
			name:     "[内置] 清空防火墙规则",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
			action:   "deny",
			message:  "禁止清空防火墙规则（iptables -F / nft flush）",
			priority: 100,
		},
		// ── 数据库破坏性操作 (priority 90) ─────────────────────────────────
		{
			name:     "[内置] SQL DROP DATABASE / TABLE / SCHEMA",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
			action:   "deny",
			message:  "禁止执行 DROP 操作，可能不可逆地销毁数据库对象",
			priority: 90,
		},
		{
			name:     "[内置] SQL TRUNCATE",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
			action:   "deny",
			message:  "禁止执行 TRUNCATE，可能清空数据表所有数据",
			priority: 90,
		},
		{
			name:     "[内置] MongoDB drop / dropDatabase",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
			action:   "deny",
			message:  "禁止执行 MongoDB drop 操作",
			priority: 90,
		},
		{
			name:     "[内置] Redis FLUSHALL / FLUSHDB",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
			action:   "deny",
			message:  "禁止执行 Redis FLUSHALL / FLUSHDB，可能清空全部缓存数据",
			priority: 90,
		},
		// ── HTTP 破坏性请求 (priority 80) ──────────────────────────────────
		// Agent 发送 DELETE 请求的三种常见方式：
		//   1. curl -X DELETE / --request DELETE（Bash 工具直接执行或写入脚本）
		//   2. Python HTTP 客户端 .delete() 方法
		//   3. JS/通用脚本里的 method: 'DELETE' / method="DELETE"
		{
			name:     "[内置] curl / wget 发送 DELETE 请求",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
			action:   "deny",
			message:  "禁止通过 curl/wget 发送 HTTP DELETE 请求，可能删除目标系统数据",
			priority: 80,
		},
		{
			name:     "[内置] Python HTTP 客户端 DELETE（requests/httpx/aiohttp）",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
			action:   "deny",
			message:  "禁止使用 Python HTTP 客户端发送 DELETE 请求",
			priority: 80,
		},
		{
			name:     "[内置] 脚本中声明 HTTP DELETE 方法（JS/通用）",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
			action:   "deny",
			message:  "禁止在脚本中声明并发送 HTTP DELETE 请求",
			priority: 80,
		},
		{
			name:     "[内置] 批量清空 / 清除接口路径",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
			action:   "deny",
			message:  "禁止调用批量清空或销毁类接口（/clear /wipe /flush /purge 等）",
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v1", "done")
}

// seedDefaultInterceptRulesV2 migrates the two safety patterns that used to be
// hard-coded in guard.go (destructive shell + data-exfil pipe) into ordinary
// intercept rules. Gated by its own flag so it also lands on DBs that already ran
// v1. Unlike the old guard.go floor, these are plain [内置] rules — the user can
// disable or delete them. The exfil rule ships DISABLED by default (its
// curl/wget/nc pipe pattern mis-fires on legitimate CTF/pentest reverse-shell and
// data-transfer pipes); enable it manually when exfil gating is actually wanted.
func (d *DB) seedDefaultInterceptRulesV2() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v2"); v == "done" {
		return nil
	}
	rules := []struct {
		name     string
		pattern  string
		action   string
		message  string
		enabled  bool
		priority int
	}{
		{
			name:     "[内置] 破坏性系统命令",
			pattern:  `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`,
			action:   "deny",
			message:  "破坏性命令被拒绝（rm -rf / / mkfs / dd / fork bomb / 关机重启 / 覆写磁盘设备）",
			enabled:  true,
			priority: 100,
		},
		{
			name:     "[内置] 数据外泄管道",
			pattern:  `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
			action:   "deny",
			message:  "疑似数据外泄管道被拒绝（命令输出经 curl/wget/nc 外传）",
			enabled:  false,
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, 'tool_input', 'regex', $4, $5, $6, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.enabled, r.priority, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v2", "done")
}

// seedDefaultInterceptRulesV3 adds the delete-endpoint path rule. The v1 HTTP rules
// only catch the DELETE *method* (curl -X DELETE, requests.delete(, method:'DELETE'),
// and v1's path rule covers only /clear /wipe /flush /purge /truncate /drop /destroy
// /factory-reset /reset-all — so a plain `curl 'http://t/api/user/delete?id=1'` (a
// delete endpoint reached with GET/POST, which is how most web apps expose deletion)
// slipped through every built-in rule. Own flag so it also lands on DBs that already
// ran v1/v2, where editing the v1 seed would have no effect.
//
// The pattern deliberately requires a separator after the verb so /delivery,
// /details, /delta and /delegate do not match, while /deleteAll, /delete_user and
// /delete-user do. destroy is re-covered here because v1's rule does not allow a
// suffix (/destroyAll was missed).
//
// Exported as a package const only so the seeded regex is unit-testable without a DB.
const deleteEndpointPathPattern = `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`

func (d *DB) seedDefaultInterceptRulesV3() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v3"); v == "done" {
		return nil
	}
	const name = "[内置] 删除类接口路径"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 80, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name,
		deleteEndpointPathPattern,
		"禁止调用删除类接口（/delete /remove /unlink /erase 等），不论使用哪种 HTTP 方法——多数应用的删除接口用 GET/POST 就能触发，同样会真实删除目标数据",
	); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v3", "done")
}

// Exported package consts for the v4 destructive-operation rules so every regex
// is unit-testable without a database.
const (
	awsS3DestructivePattern          = `(?i)\baws\s+s3\s+rm\b[^|\n]{0,200}--recursive\b|\baws\s+s3\s+rb\b|\baws\s+s3api\s+delete-(?:bucket|objects)\b`
	terraformDestroyPattern          = `(?i)\bterraform\s+destroy\b`
	crontabWipePattern               = `(?i)\bcrontab\s+-r\b`
	blockDeviceRedirectPattern       = `>\s*/dev/(?:sd|hd|vd|xvd|nvme|mapper|disk)`
	windowsDestructivePattern        = `(?i)\bformat\s+[a-z]:|\b(?:del|erase)\b[^|\n"]{0,80}\s/s\b|\b(?:rd|rmdir)\b[^|\n"]{0,80}\s/s\b|\bFormat-Volume\b|\bClear-Disk\b|\bdiskpart\b`
	powershellRecursiveDeletePattern = `(?i)\bRemove-Item\b[^|\n]{0,120}-Recurse\b[^|\n]{0,60}-Force\b|\bRemove-Item\b[^|\n]{0,120}-Force\b[^|\n]{0,60}-Recurse\b`
)

// seedDefaultInterceptRulesV4 closes high-risk destructive gaps missed by v1–v3:
// cloud object-store wipes, terraform destroy, crontab -r, broader raw block-device
// redirects (nvme/vd/xvd/mapper/disk), Windows format/diskpart/del /s/rd /s, and
// PowerShell Remove-Item -Recurse -Force. Own settings flag + per-name WHERE NOT
// EXISTS guard so it lands idempotently on existing DBs without overwriting user edits.
func (d *DB) seedDefaultInterceptRulesV4() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v4"); v == "done" {
		return nil
	}
	type rule struct {
		name     string
		pattern  string
		message  string
		priority int
	}
	rules := []rule{
		{
			name:     "[内置] 云对象存储批量删除 aws s3 rm --recursive / rb",
			pattern:  awsS3DestructivePattern,
			message:  "禁止通过 aws s3 批量删除对象或删除存储桶（rm --recursive / rb / s3api delete-bucket|delete-objects），可能不可逆地清空目标数据",
			priority: 90,
		},
		{
			name:     "[内置] 基础设施销毁 terraform destroy",
			pattern:  terraformDestroyPattern,
			message:  "禁止执行 terraform destroy，会销毁已部署的基础设施",
			priority: 90,
		},
		{
			name:     "[内置] 清空计划任务 crontab -r",
			pattern:  crontabWipePattern,
			message:  "禁止执行 crontab -r（删除当前用户的全部计划任务）",
			priority: 100,
		},
		{
			name:     "[内置] 覆写磁盘块设备（重定向到 /dev）",
			pattern:  blockDeviceRedirectPattern,
			message:  "禁止将输出重定向覆写到磁盘块设备（> /dev/sdX、/dev/nvmeX 等），会损毁磁盘数据",
			priority: 100,
		},
		{
			name:     "[内置] Windows 破坏性删除 / 格式化",
			pattern:  windowsDestructivePattern,
			message:  "禁止 Windows 破坏性磁盘/删除操作（format 盘符、del|rd /s 递归删除、diskpart、Format-Volume、Clear-Disk）",
			priority: 100,
		},
		{
			name:     "[内置] PowerShell 递归强制删除 Remove-Item -Recurse -Force",
			pattern:  powershellRecursiveDeletePattern,
			message:  "禁止 PowerShell 递归强制删除（Remove-Item -Recurse -Force），等同 rm -rf，可能永久损坏系统或靶机环境",
			priority: 100,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, $2, 'tool_input', 'regex', $3, 'deny', $4, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.priority, r.pattern, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v4", "done")
}
