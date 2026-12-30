//! User configuration (`config.toml`).
//!
//! A commented default file is generated on first launch. Every section and field is optional;
//! missing values fall back to the defaults defined here.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use color_eyre::eyre::{Result, WrapErr, bail};
use serde::{Deserialize, Serialize};

/// Largest second count `Duration::from_secs` can hold (nanoseconds would overflow).
pub const MAX_DURATION_SECONDS: u64 = u64::MAX / 1_000_000_000;
/// Longest watch loop interval the CLI accepts (7 days). Wider values error.
pub const MAX_WATCH_INTERVAL_SECONDS: u64 = 7 * 24 * 60 * 60;

/// Builds a timeout/`sleep` duration from untrusted config or CLI seconds.
///
/// Never panics: values above [`MAX_DURATION_SECONDS`] saturate instead of overflowing
/// the nanosecond conversion inside `Duration::from_secs`. Config load rejects those
/// values before they reach this helper.
pub fn duration_from_secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds.min(MAX_DURATION_SECONDS))
}

/// Rejects a `timeout_seconds` field that cannot be represented as a `Duration`.
pub fn require_timeout_seconds(seconds: u64, field: &str) -> Result<()> {
    if seconds > MAX_DURATION_SECONDS {
        bail!("{field} = {seconds} is too large; maximum is {MAX_DURATION_SECONDS} seconds");
    }
    Ok(())
}

/// Rejects a byte cap that is zero or larger than [`MAX_IMPORT_CAP_BYTES`].
pub fn require_byte_cap(bytes: u64, field: &str) -> Result<()> {
    if bytes == 0 {
        bail!("{field} must be at least 1");
    }
    if bytes > MAX_IMPORT_CAP_BYTES {
        bail!("{field} = {bytes} is too large; maximum is {MAX_IMPORT_CAP_BYTES} bytes");
    }
    Ok(())
}

pub const DEFAULT_USER_AGENT: &str = concat!(
    "bastion/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/pjourney/bastion)"
);
const DEFAULT_REQUEST_TIMEOUT_SECONDS: u64 = 20;
const DEFAULT_CONNECT_TIMEOUT_SECONDS: u64 = 10;
const DEFAULT_MAX_BODY_BYTES: usize = 5 * 1024 * 1024;
const DEFAULT_MAX_REDIRECTS: usize = 10;
const DEFAULT_AGENT_TIMEOUT_SECONDS: u64 = 600;
const DEFAULT_MAX_CONTEXT_BYTES: usize = 200 * 1024;
const DEFAULT_HISTORY_TURNS: usize = 4;
const DEFAULT_MAX_CONCURRENT_JOBS: usize = 4;
const DEFAULT_TOOL_TIMEOUT_SECONDS: u64 = 60;
const DEFAULT_MAX_FILE_IMPORT_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_REPOSITORY_HISTORY_DEPTH: u32 = 200;
const DEFAULT_MAX_SUBDOMAINS: u32 = 80;
const DEFAULT_MAX_USERNAME_PROFILES: u32 = 8;
/// Default `collectors.max_ingest_bytes`. Matches the STIX / batch parse defaults so
/// `bastion ingest` can re-read a 100k-entity export.
pub const DEFAULT_MAX_INGEST_BYTES: u64 = crate::ingest::DEFAULT_MAX_BYTES;
/// Inclusive upper bound for import and ingest byte caps (2 GiB).
pub const MAX_IMPORT_CAP_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Theme, motion, and the external editor.
    pub ui: UiConfig,
    /// Which agent profile is active, plus timeouts and context limits.
    pub agent: AgentSettings,
    /// Named agent profiles. Built-in profiles (`claude`, `codex`) can be overridden here.
    pub agents: BTreeMap<String, AgentProfileConfig>,
    /// HTTP client settings. DNS and TLS collectors do not use `proxy`.
    pub network: NetworkConfig,
    /// Data directory override and the largest evidence file that will be copied in.
    pub storage: StorageConfig,
    /// What the built-in collectors fetch, and how many jobs may run at once.
    pub collectors: CollectorConfig,
    /// Caps for archive import and STIX / evidence-batch parse.
    pub import: ImportConfig,
    /// Built-in tools to hide, and passive programs you add yourself.
    pub tools: ToolsConfig,
    /// Local actor recorded on audit rows. Empty values fall back to the environment.
    pub identity: IdentityConfig,
    /// Localhost ontology HTTP API (`bastion serve`).
    pub api: ApiConfig,
    /// MCP server ceiling and outbound servers Bastion may call.
    pub mcp: McpConfig,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    /// `auto`, `dark`, `light`, `mono`, `phosphor`, or `amber`. `auto` picks dark or light.
    pub theme: String,
    /// `auto`, `truecolor`, `256`, `16`, or `none`. Overrides terminal detection.
    pub color: String,
    /// Use ASCII glyphs instead of Unicode (`●◇✎◆` become `C X A *`).
    pub ascii: bool,
    /// `full`, `reduced`, or `off`. Plain mode, `NO_COLOR`, and `TERM=dumb` force `off`.
    pub motion: String,
    /// Phosphor CRT scanline (alternate rows). Off by default; never used for data.
    pub scanline: bool,
    /// Command used for long-form editing (falls back to `$VISUAL`, `$EDITOR`, then `vi`).
    pub editor: Option<String>,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: "auto".into(),
            color: "auto".into(),
            ascii: false,
            motion: "full".into(),
            scanline: false,
            editor: None,
        }
    }
}

/// Agent selection plus an optional inline profile (`program`, `args`, ...).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentSettings {
    /// The profile id to use (`claude`, `codex`, or a key under `[agents]`).
    pub active: String,
    /// Inline profile: when `program` is set it takes precedence over `active`.
    pub name: Option<String>,
    pub program: Option<String>,
    pub args: Option<Vec<String>>,
    pub adapter: Option<String>,
    pub input: Option<String>,
    pub working_directory: Option<String>,
    pub timeout_seconds: u64,
    /// Upper bound on the context pack size sent to the agent.
    pub max_context_bytes: usize,
    /// Number of earlier turns in the same thread to include for follow-up questions.
    pub history_turns: usize,
}

impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            active: "claude".into(),
            name: None,
            program: None,
            args: None,
            adapter: None,
            input: None,
            working_directory: None,
            timeout_seconds: DEFAULT_AGENT_TIMEOUT_SECONDS,
            max_context_bytes: DEFAULT_MAX_CONTEXT_BYTES,
            history_turns: DEFAULT_HISTORY_TURNS,
        }
    }
}

/// A user-defined or overridden agent profile.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentProfileConfig {
    pub name: Option<String>,
    pub program: Option<String>,
    pub args: Option<Vec<String>>,
    /// Output parser: `claude` (stream-json), `codex` (exec --json), or `text`.
    pub adapter: Option<String>,
    /// How the prompt is delivered: `stdin`, `argument`, or `file`.
    pub input: Option<String>,
    /// `investigation` (default), `current`, or an absolute path.
    pub working_directory: Option<String>,
    pub timeout_seconds: Option<u64>,
    /// Extra environment variables for the agent process.
    pub env: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub user_agent: String,
    pub request_timeout_seconds: u64,
    pub connect_timeout_seconds: u64,
    /// Maximum bytes retained from any single HTTP response body.
    pub max_body_bytes: usize,
    pub max_redirects: usize,
    /// Optional proxy for HTTP(S) requests, e.g. `socks5h://127.0.0.1:9050`.
    /// DNS and TLS collectors connect directly and do not use this proxy.
    pub proxy: Option<String>,
    /// Allow redirects from a public site to private/loopback addresses (off by default).
    pub allow_private_redirects: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            user_agent: DEFAULT_USER_AGENT.into(),
            request_timeout_seconds: DEFAULT_REQUEST_TIMEOUT_SECONDS,
            connect_timeout_seconds: DEFAULT_CONNECT_TIMEOUT_SECONDS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            proxy: None,
            allow_private_redirects: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    /// Bind address. Defaults to loopback. `bastion serve` uses this unless `--bind` is set.
    pub bind: String,
    /// Bearer token. Empty means `bastion serve` mints an ephemeral token and prints it.
    pub token: String,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_API_BIND.into(),
            token: String::new(),
        }
    }
}

pub const DEFAULT_API_BIND: &str = "127.0.0.1:8743";

/// Default MCP marking ceiling. Conservative: MCP clients may forward tool
/// results to a remote model, so AMBER and RED stay withheld unless raised.
pub const DEFAULT_MCP_MAX_MARKING: &str = "tlp:green";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IdentityConfig {
    /// Recorded as `actor` on audit rows. Defaults to `$USER` / `$USERNAME` / `local`.
    pub user_id: String,
    /// Recorded as `machine` on audit rows. Defaults to the hostname.
    pub machine_name: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    /// Overrides the platform data directory.
    pub data_dir: Option<PathBuf>,
    /// Largest evidence file that will be copied into an investigation.
    pub max_file_import_bytes: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            max_file_import_bytes: DEFAULT_MAX_FILE_IMPORT_BYTES,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CollectorConfig {
    /// Fetch `/robots.txt` and discover sitemaps during HTTP collection.
    pub fetch_robots: bool,
    /// Also resolve `www.<domain>` during DNS collection.
    pub check_www: bool,
    pub max_concurrent_jobs: usize,
    /// Number of commits inspected when analysing a repository.
    pub repository_history_depth: u32,
    /// Cap on hostnames promoted during subdomain expansion.
    pub max_subdomains: u32,
    /// Cap on public profile URL checks in the username pack.
    pub max_username_profiles: u32,
    /// Largest STIX / MISP / CSV / batch file `bastion ingest` will read.
    pub max_ingest_bytes: u64,
    /// Sidecar programs that print Evidence Batch JSON on stdout.
    pub external: Vec<ExternalCollectorConfig>,
    /// Optional URLScan / OTX wrappers. Off until enabled with a key (OTX) or `enabled`.
    pub api: Vec<ApiConnectorConfig>,
    /// Optional local geo database (JSON records or an MMDB file). Never fetched from the network.
    pub geo_db_path: Option<PathBuf>,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            fetch_robots: true,
            check_www: true,
            max_concurrent_jobs: DEFAULT_MAX_CONCURRENT_JOBS,
            repository_history_depth: DEFAULT_REPOSITORY_HISTORY_DEPTH,
            max_subdomains: DEFAULT_MAX_SUBDOMAINS,
            max_username_profiles: DEFAULT_MAX_USERNAME_PROFILES,
            max_ingest_bytes: DEFAULT_MAX_INGEST_BYTES,
            external: Vec::new(),
            api: Vec::new(),
            geo_db_path: None,
        }
    }
}

/// Caps applied when importing an investigation archive or parsing STIX / batch JSON.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ImportConfig {
    /// Largest investigation archive JSON `bastion import` will accept.
    pub max_archive_bytes: u64,
    /// Largest STIX 2.1 document ingest will parse.
    pub max_stix_bytes: u64,
    /// Largest evidence-batch JSON ingest will parse.
    pub max_batch_bytes: u64,
}

impl Default for ImportConfig {
    fn default() -> Self {
        Self {
            max_archive_bytes: crate::exchange::MAX_ARCHIVE_JSON_BYTES as u64,
            max_stix_bytes: crate::ingest::DEFAULT_MAX_BYTES,
            max_batch_bytes: crate::ingest::DEFAULT_MAX_BYTES,
        }
    }
}

/// A sidecar that prints `bastion-evidence-batch` JSON on stdout.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExternalCollectorConfig {
    pub id: String,
    pub label: String,
    pub description: String,
    pub program: String,
    /// Argument template. Extra placeholders: `{kind}`, `{value}`, `{id}`.
    pub args: Vec<String>,
    pub accepts: Vec<String>,
    pub timeout_seconds: u64,
    /// Must be `passive`.
    pub activity: String,
    pub runs_by_default: bool,
    pub working_directory: Option<PathBuf>,
}

impl Default for ExternalCollectorConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            label: String::new(),
            description: String::new(),
            program: String::new(),
            args: Vec::new(),
            accepts: Vec::new(),
            timeout_seconds: DEFAULT_TOOL_TIMEOUT_SECONDS,
            activity: "passive".into(),
            runs_by_default: false,
            working_directory: None,
        }
    }
}

/// User-configured API connector (`urlscan` or `otx`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConnectorConfig {
    pub id: String,
    pub enabled: bool,
    /// Prefer `api_key_env`. Inline keys are accepted but warned about.
    pub api_key: String,
    pub api_key_env: String,
    pub timeout_seconds: u64,
    pub rate_limit_per_minute: u32,
}

impl Default for ApiConnectorConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: false,
            api_key: String::new(),
            api_key_env: String::new(),
            timeout_seconds: DEFAULT_REQUEST_TIMEOUT_SECONDS,
            rate_limit_per_minute: 30,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolsConfig {
    /// Built-in tool names to hide (for example `["dig"]`).
    pub disabled: Vec<String>,
    pub custom: Vec<ToolDefinitionConfig>,
}

/// A user-defined external tool.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolDefinitionConfig {
    pub name: String,
    pub program: String,
    /// Argument template. Placeholders: `{target}`, `{domain}`, `{host}`, `{ip}`, `{url}`,
    /// `{email}`, `{username}`, `{repo}`, `{file}`, `{asn}`.
    pub args: Vec<String>,
    /// Target kinds the tool accepts (`domain`, `ip`, `url`, `email`, `repository`, `file`, ...).
    pub accepts: Vec<String>,
    pub description: String,
    pub timeout_seconds: u64,
    /// `text`, `json`, `lines`, `hostnames`, `ips`, or `urls`.
    pub parser: String,
    /// Must be `passive`. Tools marked `active` are refused.
    pub activity: String,
}

impl Default for ToolDefinitionConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            program: String::new(),
            args: Vec::new(),
            accepts: Vec::new(),
            description: String::new(),
            timeout_seconds: DEFAULT_TOOL_TIMEOUT_SECONDS,
            parser: "text".into(),
            activity: "passive".into(),
        }
    }
}

/// MCP server ceiling plus outbound servers Bastion may call.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpConfig {
    /// Highest TLP the MCP server will release. Callers may request a lower ceiling.
    pub max_marking: String,
    /// Configured MCP servers. Commands and URLs come only from this file.
    pub servers: Vec<McpServerConfig>,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            max_marking: DEFAULT_MCP_MAX_MARKING.into(),
            servers: Vec::new(),
        }
    }
}

/// One operator-configured MCP server.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpServerConfig {
    pub name: String,
    /// `stdio` or `http`.
    pub transport: String,
    /// Stdio executable. Spawned with an explicit argv; never a shell.
    pub command: String,
    pub args: Vec<String>,
    /// Environment variable names copied from the Bastion process. Values stay out of logs.
    pub env: Vec<String>,
    /// Streamable HTTP URL. HTTPS is required except for loopback hosts.
    pub url: String,
    /// Environment variable that holds a bearer token. The token itself is never stored.
    pub bearer_token_env: String,
    pub timeout_seconds: u64,
    pub max_response_bytes: usize,
    /// Per-tool classification. Unlisted tools are refused.
    pub tools: BTreeMap<String, McpToolConfig>,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            transport: String::new(),
            command: String::new(),
            args: Vec::new(),
            env: Vec::new(),
            url: String::new(),
            bearer_token_env: String::new(),
            timeout_seconds: DEFAULT_MCP_TIMEOUT_SECONDS,
            max_response_bytes: DEFAULT_MCP_MAX_RESPONSE_BYTES,
            tools: BTreeMap::new(),
        }
    }
}

/// Operator classification and optional result mapping for one remote tool.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpToolConfig {
    /// Must be `passive` to run. `active`, empty, or any other value is refused.
    pub activity: String,
    /// Target kinds this tool accepts (`domain`, `ip`, ...).
    pub accepts: Vec<String>,
    /// JSON argument name filled from the selected entity value.
    pub target_argument: String,
    /// Entity kind written when structured content maps a field.
    pub entity_kind: String,
    /// Structured-content field mapped to an entity value.
    pub entity_field: String,
}

const DEFAULT_MCP_TIMEOUT_SECONDS: u64 = 20;
const DEFAULT_MCP_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// The commented configuration file written on first launch.
pub const DEFAULT_CONFIG_TOML: &str = r#"# Bastion configuration
# Every setting is optional; delete a line to fall back to the built-in default.
# Full reference: https://github.com/pjourney/bastion/blob/main/docs/guide.md#configuration

[ui]
# auto | dark | light | mono | phosphor | amber
# auto picks Cockpit Dark or Cockpit Light from COLORFGBG. NO_COLOR forces Mono.
# Phosphor and Amber are opt-in signature themes; auto never selects them.
theme = "auto"
# auto | truecolor | 256 | 16 | none
# Detection order: COLORTERM, then TERM, then NO_COLOR. This key overrides.
color = "auto"
# ASCII glyphs (C X A *) instead of Unicode (● ◇ ✎ ◆).
ascii = false
# full | reduced | off. Motion only tells you about state. Idle is still.
# --plain, screen-reader, NO_COLOR, and TERM=dumb force off.
motion = "full"
# Phosphor only: faint CRT scanline on alternate rows. Off by default. Never encodes data.
scanline = false
# Editor for long-form notes (falls back to $VISUAL, $EDITOR, then vi).
# editor = "nvim"

[agent]
# Active agent profile. Built-in: "claude" (Claude Code) and "codex" (OpenAI Codex CLI).
# Define more under [agents.<id>] below.
active = "claude"
timeout_seconds = 600
# Maximum size of the investigation context sent with each question.
max_context_bytes = 204800
# Earlier turns of the same conversation included with follow-up questions.
history_turns = 4

# Inline profile (overrides `active` when `program` is set). Placeholders are substituted
# inside individual arguments; nothing is ever passed through a shell.
#   {prompt}       full prompt text          {prompt_file}  path to a file with the prompt
#   {instructions} Bastion system instructions {question}    the analyst's question only
#   {workdir}      agent working directory
# name = "Claude Code"
# program = "claude"
# args = ["-p", "{prompt}"]
# working_directory = "investigation"

# Example: a generic agent that takes the prompt as an argument.
# [agents.opencode]
# name = "opencode"
# program = "opencode"
# args = ["run", "{prompt}"]
# adapter = "text"
# input = "argument"

[network]
# Defaults to "bastion/<version> (+https://github.com/pjourney/bastion)".
# user_agent = "bastion"
request_timeout_seconds = 20
connect_timeout_seconds = 10
# Maximum bytes kept from a single HTTP response body.
max_body_bytes = 5242880
max_redirects = 10
# Proxy for HTTP(S) requests (DNS and TLS collectors connect directly).
# proxy = "socks5h://127.0.0.1:9050"
allow_private_redirects = false

[storage]
# Platform default unless overridden:
# data_dir = "~/osint-data"
max_file_import_bytes = 536870912

[import]
# Defaults sit above the synth 100k-entity archive and STIX exports. See docs/security-testing.md.
max_archive_bytes = 536870912
max_stix_bytes = 536870912
max_batch_bytes = 536870912

[collectors]
fetch_robots = true
check_www = true
max_concurrent_jobs = 4
repository_history_depth = 200
max_subdomains = 80
max_username_profiles = 8
max_ingest_bytes = 536870912
# Optional local geo database. JSON `{ "records": [{ "network", "country", "latitude", "longitude" }] }`
# or an MMDB file. Lookups stay on disk; missing files degrade without crashing.
# geo_db_path = "/var/lib/bastion/GeoLite2-City.mmdb"

# Sidecar that prints Evidence Batch JSON on stdout. See docs/connectors.md.
# [[collectors.external]]
# id = "hello-batch"
# label = "Hello batch"
# program = "python3"
# args = ["examples/connectors/hello-batch/hello_batch.py", "--target", "{target}", "--kind", "{kind}"]
# accepts = ["domain"]
# timeout_seconds = 30
# activity = "passive"
# runs_by_default = false

# Optional API connectors. Secrets are redacted in logs; prefer api_key_env.
# [[collectors.api]]
# id = "urlscan"
# enabled = true
# api_key_env = "URLSCAN_API_KEY"
# rate_limit_per_minute = 30
#
# [[collectors.api]]
# id = "otx"
# enabled = true
# api_key_env = "OTX_API_KEY"

[tools]
# Built-in tools to hide:
# disabled = ["dig"]

# Custom external tools. Arguments are passed directly to the program (no shell).
# activity must be "passive". Active probing tools are refused.
# [[tools.custom]]
# name = "subfinder"
# program = "subfinder"
# args = ["-silent", "-d", "{domain}"]
# accepts = ["domain"]
# description = "Passive subdomain discovery"
# timeout_seconds = 120
# parser = "hostnames"
# activity = "passive"

[identity]
# Local user id written on audit rows (defaults to $USER / $USERNAME / "local").
# user_id = "analyst"
# Machine name written on audit rows (defaults to the hostname).
# machine_name = "workstation"

# Local ontology HTTP API. bastion serve binds 127.0.0.1 by default.
# [api]
# bind = "127.0.0.1:8743"
# token = ""

# MCP server (`bastion mcp serve`). Default ceiling is TLP:GREEN so AMBER/RED
# records stay withheld unless you raise this. Callers cannot widen past it.
# [mcp]
# max_marking = "tlp:green"
#
# Outbound MCP servers. Bastion stays passive: a tool runs only when you classify it
# `activity = "passive"`. Unclassified and active tools are refused. Stdio servers are
# spawned with an explicit argv (no shell). HTTP URLs must be HTTPS except loopback.
# Secrets are env-var names only (`bearer_token_env`); never put tokens in this file.
# [[mcp.servers]]
# name = "lookup"
# transport = "stdio"
# command = "/usr/local/bin/lookup-mcp"
# args = []
# env = ["PATH"]
# timeout_seconds = 20
# max_response_bytes = 262144
# [mcp.servers.tools.lookup_domain]
# activity = "passive"
# accepts = ["domain"]
# target_argument = "domain"
# entity_kind = "domain"
# entity_field = "hostname"
"#;

/// The result of loading configuration.
#[derive(Debug)]
pub struct LoadedConfig {
    pub config: Config,
    pub path: PathBuf,
    /// `true` when the file did not exist and defaults were written.
    pub created: bool,
}

impl Config {
    /// Loads the config file, creating a commented default file when it does not exist.
    pub fn load_or_create(path: &Path) -> Result<LoadedConfig> {
        if !path.exists() {
            write_default_config(path)?;
            return Ok(LoadedConfig {
                config: Config::default(),
                path: path.to_path_buf(),
                created: true,
            });
        }
        let config = Config::load(path)?;
        Ok(LoadedConfig {
            config,
            path: path.to_path_buf(),
            created: false,
        })
    }

    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path)
            .wrap_err_with(|| format!("could not read config file {}", path.display()))?;
        Config::parse(&text).wrap_err_with(|| format!("invalid config file {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Config> {
        let config: Config = toml::from_str(text)?;
        config.validate_timeouts()?;
        config.validate_byte_caps()?;
        crate::mcp::client::validate_mcp_config(&config.mcp)?;
        Ok(config)
    }

    fn validate_byte_caps(&self) -> Result<()> {
        require_byte_cap(self.import.max_archive_bytes, "import.max_archive_bytes")?;
        require_byte_cap(self.import.max_stix_bytes, "import.max_stix_bytes")?;
        require_byte_cap(self.import.max_batch_bytes, "import.max_batch_bytes")?;
        require_byte_cap(
            self.collectors.max_ingest_bytes,
            "collectors.max_ingest_bytes",
        )?;
        Ok(())
    }

    fn validate_timeouts(&self) -> Result<()> {
        require_timeout_seconds(self.agent.timeout_seconds, "agent.timeout_seconds")?;
        require_timeout_seconds(
            self.network.request_timeout_seconds,
            "network.request_timeout_seconds",
        )?;
        require_timeout_seconds(
            self.network.connect_timeout_seconds,
            "network.connect_timeout_seconds",
        )?;
        for (id, profile) in &self.agents {
            if let Some(seconds) = profile.timeout_seconds {
                require_timeout_seconds(seconds, &format!("agents.{id}.timeout_seconds"))?;
            }
        }
        for tool in &self.tools.custom {
            require_timeout_seconds(
                tool.timeout_seconds,
                &format!("tools.custom.{}.timeout_seconds", tool.name),
            )?;
        }
        for collector in &self.collectors.external {
            require_timeout_seconds(
                collector.timeout_seconds,
                &format!("collectors.external.{}.timeout_seconds", collector.id),
            )?;
        }
        for connector in &self.collectors.api {
            require_timeout_seconds(
                connector.timeout_seconds,
                &format!("collectors.api.{}.timeout_seconds", connector.id),
            )?;
        }
        for server in &self.mcp.servers {
            require_timeout_seconds(
                server.timeout_seconds,
                &format!("mcp.servers.{}.timeout_seconds", server.name),
            )?;
        }
        Ok(())
    }

    /// Writes the configuration. Comments in an existing file are not preserved.
    pub fn save(&self, path: &Path) -> Result<()> {
        let body = toml::to_string_pretty(self).wrap_err("could not serialize configuration")?;
        let text = format!(
            "# Bastion configuration (saved from the Settings screen)\n# See docs/guide.md#configuration for all options.\n\n{body}"
        );
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .wrap_err_with(|| format!("could not create {}", parent.display()))?;
        }
        std::fs::write(path, text).wrap_err_with(|| format!("could not write {}", path.display()))
    }

    /// Non-fatal problems worth showing to the user.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if crate::model::Marking::parse(&self.mcp.max_marking).is_err() {
            warnings.push(format!(
                "unknown mcp.max_marking {:?}; using {DEFAULT_MCP_MAX_MARKING}",
                self.mcp.max_marking
            ));
        }
        if !matches!(
            self.ui.theme.as_str(),
            "auto"
                | "dark"
                | "light"
                | "mono"
                | "monochrome"
                | "phosphor"
                | "amber"
                | "cockpit-dark"
                | "cockpit_dark"
                | "cockpit-light"
                | "cockpit_light"
        ) {
            warnings.push(format!("unknown theme {:?}; using \"auto\"", self.ui.theme));
        }
        if !matches!(
            self.ui.color.as_str(),
            "auto"
                | "truecolor"
                | "truecolour"
                | "24bit"
                | "256"
                | "256color"
                | "256colour"
                | "16"
                | "16color"
                | "16colour"
                | "ansi"
                | "none"
                | "off"
                | "mono"
        ) {
            warnings.push(format!(
                "unknown ui.color {:?}; using \"auto\"",
                self.ui.color
            ));
        }
        if self.network.request_timeout_seconds == 0 {
            warnings
                .push("network.request_timeout_seconds is 0; requests would never time out".into());
        }
        if self.agent.timeout_seconds == 0 {
            warnings.push("agent.timeout_seconds is 0; agent calls would never time out".into());
        }
        for tool in &self.tools.custom {
            if tool.name.trim().is_empty() || tool.program.trim().is_empty() {
                warnings.push("a [[tools.custom]] entry is missing `name` or `program`".into());
            }
        }
        for collector in &self.collectors.external {
            if collector.id.trim().is_empty() || collector.program.trim().is_empty() {
                warnings
                    .push("a [[collectors.external]] entry is missing `id` or `program`".into());
            }
            if collector.activity.trim().eq_ignore_ascii_case("active") {
                warnings.push(format!(
                    "external collector {} is marked active and will be refused",
                    collector.id
                ));
            }
        }
        if let Some(path) = &self.collectors.geo_db_path
            && !path.exists()
        {
            warnings.push(format!(
                "collectors.geo_db_path {} is missing; geo lookups will be skipped",
                path.display()
            ));
        }
        for connector in &self.collectors.api {
            if !connector.api_key.trim().is_empty() {
                warnings.push(format!(
                    "API connector {} stores api_key in the config file; prefer api_key_env",
                    connector.id
                ));
            }
        }
        warnings
    }
}

fn write_default_config(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .wrap_err_with(|| format!("could not create config directory {}", parent.display()))?;
    }
    std::fs::write(path, DEFAULT_CONFIG_TOML)
        .wrap_err_with(|| format!("could not write default config to {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_file_matches_built_in_defaults() {
        let actual = Config::parse(DEFAULT_CONFIG_TOML).expect("default config parses");
        let expected = Config::default();
        assert_eq!(actual, expected);
    }

    #[test]
    fn partial_config_uses_defaults() {
        let input = "[agent]\nprogram = \"claude\"\n\n[network]\nrequest_timeout_seconds = 5\n";
        let actual = Config::parse(input).expect("parses");
        assert_eq!(actual.agent.program.as_deref(), Some("claude"));
        assert_eq!(actual.network.request_timeout_seconds, 5);
        assert_eq!(actual.network.max_redirects, DEFAULT_MAX_REDIRECTS);
        assert_eq!(actual.ui.theme, "auto");
    }

    #[test]
    fn prompt_style_inline_agent_parses() {
        let input = r#"
[agent]
name = "Claude Code"
program = "claude"
args = ["-p", "{prompt}"]
working_directory = "investigation"
"#;
        let actual = Config::parse(input).expect("parses");
        assert_eq!(actual.agent.name.as_deref(), Some("Claude Code"));
        assert_eq!(
            actual.agent.args,
            Some(vec!["-p".to_string(), "{prompt}".to_string()])
        );
    }

    #[test]
    fn custom_tools_parse() {
        let input = r#"
[[tools.custom]]
name = "subfinder"
program = "subfinder"
args = ["-silent", "-d", "{domain}"]
accepts = ["domain"]
parser = "hostnames"
"#;
        let actual = Config::parse(input).expect("parses");
        let tool = &actual.tools.custom[0];
        assert_eq!(tool.name, "subfinder");
        assert_eq!(tool.timeout_seconds, DEFAULT_TOOL_TIMEOUT_SECONDS);
        assert_eq!(tool.activity, "passive");
    }

    #[test]
    fn invalid_config_reports_error() {
        let input = "[network]\nrequest_timeout_seconds = \"soon\"\n";
        assert!(Config::parse(input).is_err());
    }

    #[test]
    fn huge_timeout_seconds_do_not_panic_duration() {
        let actual = duration_from_secs(u64::MAX);
        assert_eq!(actual, Duration::from_secs(MAX_DURATION_SECONDS));
        let zero = duration_from_secs(0);
        assert_eq!(zero, Duration::from_secs(0));
        let one = duration_from_secs(1);
        assert_eq!(one, Duration::from_secs(1));
    }

    #[test]
    fn import_caps_parse_and_reject_invalid_values() {
        let parsed = Config::parse(
            "[import]\nmax_archive_bytes = 1048576\nmax_stix_bytes = 2097152\nmax_batch_bytes = 3145728\n",
        )
        .expect("import caps");
        assert_eq!(parsed.import.max_archive_bytes, 1_048_576);
        assert_eq!(parsed.import.max_stix_bytes, 2_097_152);
        assert_eq!(parsed.import.max_batch_bytes, 3_145_728);

        let zero = Config::parse("[import]\nmax_archive_bytes = 0\n").expect_err("zero");
        assert!(
            zero.to_string().contains("import.max_archive_bytes"),
            "{zero}"
        );

        let huge = Config::parse("[import]\nmax_stix_bytes = 2147483649\n").expect_err("too large");
        let huge_text = huge.to_string();
        assert!(huge_text.contains("import.max_stix_bytes"), "{huge_text}");
        assert!(huge_text.contains("too large"), "{huge_text}");

        let unknown = Config::parse("[import]\nmax_archive_bytes = 1024\nextra = 1\n")
            .expect_err("unknown field");
        assert!(
            unknown.to_string().contains("extra") || unknown.to_string().contains("unknown"),
            "{unknown}"
        );

        require_byte_cap(1, "import.max_batch_bytes").expect("min");
        require_byte_cap(MAX_IMPORT_CAP_BYTES, "import.max_batch_bytes").expect("max");
        assert!(require_byte_cap(0, "import.max_batch_bytes").is_err());
        assert!(require_byte_cap(MAX_IMPORT_CAP_BYTES + 1, "import.max_batch_bytes").is_err());
    }

    #[test]
    fn huge_timeout_seconds_in_config_is_a_user_error() {
        let error = Config::parse("[agent]\ntimeout_seconds = 18446744073709551615\n")
            .expect_err("too large");
        let text = error.to_string();
        assert!(text.contains("too large"), "{text}");
        assert!(text.contains("agent.timeout_seconds"), "{text}");
        require_timeout_seconds(MAX_DURATION_SECONDS, "agent.timeout_seconds").expect("max ok");
        let _ = require_timeout_seconds(u64::MAX, "agent.timeout_seconds").expect_err("max+");
    }

    #[test]
    fn save_and_load_round_trip() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("nested/config.toml");
        let mut input = Config::default();
        input.agent.active = "codex".into();
        input.save(&path).expect("saves");
        let actual = Config::load(&path).expect("loads");
        assert_eq!(actual, input);
    }

    #[test]
    fn load_or_create_writes_defaults() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("config.toml");
        let loaded = Config::load_or_create(&path).expect("creates");
        assert!(loaded.created);
        assert!(path.exists());
        assert_eq!(loaded.config, Config::default());
    }

    #[test]
    fn identity_section_parses() {
        let input = "[identity]\nuser_id = \"pat\"\nmachine_name = \"lab-1\"\n";
        let actual = Config::parse(input).expect("parses");
        assert_eq!(actual.identity.user_id, "pat");
        assert_eq!(actual.identity.machine_name, "lab-1");
    }

    #[test]
    fn api_section_parses() {
        let input = "[api]\nbind = \"127.0.0.1:9000\"\ntoken = \"secret\"\n";
        let actual = Config::parse(input).expect("parses");
        assert_eq!(actual.api.bind, "127.0.0.1:9000");
        assert_eq!(actual.api.token, "secret");
        assert_eq!(Config::default().api.bind, DEFAULT_API_BIND);
    }

    #[test]
    fn warnings_flag_bad_values() {
        let mut input = Config::default();
        input.ui.theme = "neon".into();
        input.network.request_timeout_seconds = 0;
        assert_eq!(input.warnings().len(), 2);
    }

    #[test]
    fn malformed_toml_is_an_error() {
        let error = Config::parse("ui.theme = [unterminated").expect_err("malformed");
        assert!(!error.to_string().is_empty());
    }

    #[test]
    fn old_theme_names_warn() {
        for name in ["default", "high-contrast"] {
            let mut input = Config::default();
            input.ui.theme = name.into();
            let warnings = input.warnings();
            assert!(
                warnings
                    .iter()
                    .any(|warning| warning.contains("unknown theme")),
                "{name}: {warnings:?}"
            );
        }
    }
}
