use crate::cli::HookAgent;
use crate::storage;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceAgent {
    Claude,
    Codex,
    Cursor,
    Wrapper,
    Unknown,
}

impl SourceAgent {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Wrapper => "wrapper",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_str(value: &str) -> Self {
        match value {
            "claude" => Self::Claude,
            "codex" => Self::Codex,
            "cursor" => Self::Cursor,
            "wrapper" => Self::Wrapper,
            _ => Self::Unknown,
        }
    }
}

impl From<HookAgent> for SourceAgent {
    fn from(value: HookAgent) -> Self {
        match value {
            HookAgent::Claude => Self::Claude,
            HookAgent::Codex => Self::Codex,
            HookAgent::Cursor => Self::Cursor,
            HookAgent::Wrapper => Self::Wrapper,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    Hook,
    Fsevents,
    Git,
    Pty,
    Scanner,
    Wrapper,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    SessionStart,
    SessionEnd,
    UserPrompt,
    ToolCallStart,
    ToolCallEnd,
    CommandStart,
    CommandEnd,
    FileCreated,
    FileModified,
    FileDeleted,
    GitDiff,
    SecretCandidate,
    PackageChange,
    NetworkCandidate,
    RevertPlanCreated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawEventRecord {
    pub raw_event_id: String,
    pub received_at: DateTime<Utc>,
    pub source_agent: SourceAgent,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedEvent {
    pub event_id: String,
    pub session_id: String,
    pub timestamp: DateTime<Utc>,
    pub source_agent: SourceAgent,
    pub source_type: SourceType,
    pub cwd: Option<String>,
    pub process_id: Option<u32>,
    pub parent_process_id: Option<u32>,
    pub event_type: EventType,
    pub confidence: Confidence,
    pub payload: Value,
    pub redactions: Vec<String>,
    pub raw_event_ref: Option<String>,
}

pub fn new_raw_event(source_agent: SourceAgent, payload: Value) -> RawEventRecord {
    RawEventRecord {
        raw_event_id: Uuid::new_v4().to_string(),
        received_at: storage::now(),
        source_agent,
        payload,
    }
}

pub fn extract_provider_session_id(raw: &Value) -> Option<String> {
    first_string(raw, &["session_id", "sessionId", "thread_id", "threadId"])
}

pub fn event_name(raw: &Value) -> Option<String> {
    first_string(
        raw,
        &[
            "hook_event_name",
            "hookEventName",
            "event_name",
            "eventName",
            "event",
            "type",
        ],
    )
}

pub fn cwd(raw: &Value) -> Option<String> {
    first_string(raw, &["cwd", "working_directory", "workingDirectory"])
}

pub fn transcript_path(raw: &Value) -> Option<String> {
    first_string(raw, &["transcript_path", "transcriptPath"])
}

pub fn normalize_hook_event(raw_record: &RawEventRecord, session_id: &str) -> NormalizedEvent {
    let raw = &raw_record.payload;
    let name = event_name(raw).unwrap_or_else(|| "unknown".to_string());
    let tool_name = first_string(raw, &["tool_name", "toolName"]);
    let event_type = match (name.as_str(), tool_name.as_deref()) {
        ("SessionStart", _) | ("session_start", _) => EventType::SessionStart,
        ("SessionEnd", _) | ("session_end", _) => EventType::SessionEnd,
        ("Stop", _) | ("stop", _) => EventType::SessionEnd,
        ("UserPromptSubmit", _) | ("user_prompt_submit", _) => EventType::UserPrompt,
        ("PreToolUse", Some("Bash")) | ("pre_tool_use", Some("Bash")) => EventType::CommandStart,
        ("PostToolUse", Some("Bash")) | ("post_tool_use", Some("Bash")) => EventType::CommandEnd,
        ("PreToolUse", _) | ("pre_tool_use", _) => EventType::ToolCallStart,
        ("PostToolUse", _) | ("post_tool_use", _) => EventType::ToolCallEnd,
        ("FileChanged", _) | ("file_changed", _) => EventType::FileModified,
        _ => EventType::ToolCallStart,
    };

    NormalizedEvent {
        event_id: Uuid::new_v4().to_string(),
        session_id: session_id.to_string(),
        timestamp: raw_record.received_at,
        source_agent: raw_record.source_agent.clone(),
        source_type: SourceType::Hook,
        cwd: cwd(raw),
        process_id: numeric_u32(raw, &["pid", "process_id", "processId"]),
        parent_process_id: numeric_u32(raw, &["ppid", "parent_process_id", "parentProcessId"]),
        event_type,
        confidence: Confidence::High,
        payload: normalized_payload(raw, &name, tool_name.as_deref()),
        redactions: Vec::new(),
        raw_event_ref: Some(raw_record.raw_event_id.clone()),
    }
}

pub fn fs_event(
    session_id: &str,
    source_agent: SourceAgent,
    cwd: Option<String>,
    event_type: EventType,
    path: String,
    confidence: Confidence,
) -> NormalizedEvent {
    NormalizedEvent {
        event_id: Uuid::new_v4().to_string(),
        session_id: session_id.to_string(),
        timestamp: storage::now(),
        source_agent,
        source_type: SourceType::Fsevents,
        cwd,
        process_id: None,
        parent_process_id: None,
        event_type,
        confidence,
        payload: json!({ "path": path }),
        redactions: Vec::new(),
        raw_event_ref: None,
    }
}

fn normalized_payload(raw: &Value, name: &str, tool_name: Option<&str>) -> Value {
    let command = raw
        .pointer("/tool_input/command")
        .and_then(Value::as_str)
        .or_else(|| raw.pointer("/toolInput/command").and_then(Value::as_str));
    let exit_code = [
        "/tool_response/exit_code",
        "/tool_response/exitCode",
        "/toolResponse/exit_code",
        "/toolResponse/exitCode",
    ]
    .iter()
    .find_map(|pointer| raw.pointer(pointer).and_then(Value::as_i64));

    json!({
        "hook_event_name": name,
        "tool_name": tool_name,
        "command": command,
        "exit_code": exit_code,
        "summary": first_string(raw, &["message", "prompt", "reason"]),
    })
}

fn first_string(raw: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = raw.get(*key).and_then(Value::as_str) {
            return Some(value.to_string());
        }
    }
    None
}

fn numeric_u32(raw: &Value, keys: &[&str]) -> Option<u32> {
    for key in keys {
        if let Some(value) = raw.get(*key) {
            if let Some(n) = value.as_u64() {
                return u32::try_from(n).ok();
            }
            if let Some(s) = value.as_str() {
                if let Ok(n) = s.parse::<u32>() {
                    return Some(n);
                }
            }
        }
    }
    None
}
