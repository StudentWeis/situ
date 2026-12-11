//! Wire contract shared by native, Lua and JSON-over-stdio extensions.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum TypedValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<TypedValue>),
    Object(BTreeMap<String, TypedValue>),
    Null,
    /// Raw byte array (e.g. macOS plist `<data>`).
    Data(Vec<u8>),
    /// RFC 3339 timestamp string (e.g. macOS plist `<date>`).
    Date(String),
    RegDword(u32),
    RegQword(u64),
    RegExpandSz(String),
    RegMultiSz(Vec<String>),
    RegBinary(Vec<u8>),
    Gvariant {
        signature: String,
        text: String,
    },
    Record {
        primary_key: String,
        fields: BTreeMap<String, TypedValue>,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Origin {
    pub file: String,
    pub line: usize,
    pub column: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Warning {
    pub code: String,
    pub message: String,
    pub origin: Option<Origin>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Concurrency {
    Atomic,
    Quiescence,
    BestEffort,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Files,
    Stores,
    Activate,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnknownRecovery {
    #[default]
    Block,
    DedupOpId,
    OverlapSafe,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Capabilities {
    pub read: bool,
    pub apply: bool,
    #[serde(default)]
    pub unset: bool,
    #[serde(default)]
    pub pull: bool,
    /// When true, the host may group multiple keys into one `read_batch` / `apply_batch` call.
    #[serde(default)]
    pub batch: bool,
    /// When true, the host may call `discover` during pull to find undeclared local keys.
    #[serde(default)]
    pub discover: bool,
    pub stage: Stage,
    pub concurrency: Concurrency,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Claim {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Description {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default)]
    pub params_schema: Value,
    pub claims: Vec<Claim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Capabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_recovery: Option<UnknownRecovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_version: Option<String>,
    #[serde(default)]
    pub health: bool,
    #[serde(default)]
    pub sandbox_read_paths: Vec<String>,
    #[serde(default)]
    pub dynamic_paths: bool,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Activation {
    #[default]
    Active,
    PendingActivation,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ReadItem {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ReadBatchRequest {
    pub items: Vec<ReadItem>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObservationOutcome {
    Committed,
    NotCommitted,
    #[default]
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Observation {
    pub key: String,
    pub value: Option<TypedValue>,
    #[serde(default)]
    pub activation: Activation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    #[serde(default)]
    pub outcome: ObservationOutcome,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct WriteIntent {
    pub op_id: String,
    pub key: String,
    pub expected: Option<TypedValue>,
    pub value: Option<TypedValue>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ApplyBatchRequest {
    pub items: Vec<WriteIntent>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DiscoverRequest {
    #[serde(default)]
    pub declared_keys: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DiscoveredItem {
    pub key: String,
    pub value: TypedValue,
    #[serde(default)]
    pub activation: Activation,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CommitOutcome {
    Committed {
        #[serde(default)]
        activation: Activation,
    },
    NotCommitted,
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct WriteResult {
    pub key: String,
    pub op_id: String,
    #[serde(flatten)]
    pub outcome: CommitOutcome,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Batch<T> {
    pub items: Vec<T>,
    #[serde(default)]
    pub warnings: Vec<Warning>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Dispatch {
    pub attempt_id: String,
    pub receipt: Value,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PreviousAttempt {
    Settled,
    NotCommitted,
    InFlight,
    #[default]
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TargetState {
    Ok,
    Pending,
    Activating,
    Deferred,
    Skipped,
    Blocked,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct InspectRequest {
    pub params: Value,
    pub watch_resolved: Vec<String>,
    pub input_hash: String,
    pub last_input_hash: Option<String>,
    pub input_changed: bool,
    pub in_progress: bool,
    pub attempt_hash: Option<String>,
    pub pending_dispatches: Vec<Dispatch>,
    pub home: String,
    pub isolated_home: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct InspectResponse {
    pub status: TargetState,
    #[serde(default)]
    pub previous_attempt: PreviousAttempt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Value>,
    #[serde(default)]
    pub warnings: Vec<Warning>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ApplyResponse {
    pub committed: bool,
    #[serde(default)]
    pub settled: bool,
    #[serde(default)]
    pub receipt: Value,
    #[serde(default)]
    pub warnings: Vec<Warning>,
}
pub trait Store {
    type Error;
    fn describe(&self) -> Result<Description, Self::Error>;
    fn read_batch(
        &self,
        params: &Value,
        items: &[ReadItem],
    ) -> Result<Batch<Observation>, Self::Error>;
    fn apply_batch(
        &self,
        params: &Value,
        items: &[WriteIntent],
    ) -> Result<Batch<WriteResult>, Self::Error>;
    fn watch_targets(&self, params: &Value) -> Result<Vec<Value>, Self::Error>;
    fn discover(
        &self,
        params: &Value,
        declared_keys: &[String],
    ) -> Result<Batch<DiscoveredItem>, Self::Error>;
}
pub trait Effector {
    type Error;
    fn describe(&self) -> Result<Description, Self::Error>;
    fn inspect(&self, req: &InspectRequest) -> Result<InspectResponse, Self::Error>;
    fn apply(
        &self,
        req: &InspectRequest,
        attempt_id: &str,
        checkpoint: &mut dyn FnMut(Value) -> Result<(), Self::Error>,
    ) -> Result<ApplyResponse, Self::Error>;
    fn cleanup(&self, params: &Value, receipt: &Value) -> Result<ApplyResponse, Self::Error>;
}
pub fn schema() -> Value {
    serde_json::json!({
        "typed_value": schemars::schema_for!(TypedValue),
        "describe": schemars::schema_for!(Description),
        "read_batch_request": schemars::schema_for!(ReadBatchRequest),
        "read_response": schemars::schema_for!(Batch<Observation>),
        "apply_batch_request": schemars::schema_for!(ApplyBatchRequest),
        "apply_batch_response": schemars::schema_for!(Batch<WriteResult>),
        "discover_request": schemars::schema_for!(DiscoverRequest),
        "discover_response": schemars::schema_for!(Batch<DiscoveredItem>),
        "inspect_request": schemars::schema_for!(InspectRequest),
        "inspect_response": schemars::schema_for!(InspectResponse),
        "apply_response": schemars::schema_for!(ApplyResponse),
    })
}
