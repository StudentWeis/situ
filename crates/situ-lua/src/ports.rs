use super::*;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use situ_protocol::*;

/// Bind one namespaced export and its already-approved execution context to a protocol port.
pub struct Port<'a> {
    pub runtime: &'a RuntimePath,
    pub name: &'a str,
    pub context: &'a Context<'a>,
}
impl Port<'_> {
    fn invoke<T: DeserializeOwned>(
        &self,
        m: Method,
        req: impl Serialize,
        cb: Option<&mut dyn FnMut(Json) -> Result<()>>,
    ) -> Result<T> {
        let v = self
            .runtime
            .call(self.name, m, &serde_json::to_value(req)?, self.context, cb)?;
        serde_json::from_value(v).context("invalid Lua plugin response")
    }
}
impl Store for Port<'_> {
    type Error = anyhow::Error;
    fn describe(&self) -> Result<Description> {
        self.invoke(Method::Describe, Json::Null, None)
    }
    fn read_batch(&self, params: &Json, items: &[ReadItem]) -> Result<Batch<Observation>> {
        self.invoke(
            Method::ReadBatch,
            json!({"params":params,"items":items}),
            None,
        )
    }
    fn apply_batch(&self, params: &Json, items: &[WriteIntent]) -> Result<Batch<WriteResult>> {
        self.invoke(
            Method::ApplyBatch,
            json!({"params":params,"items":items}),
            None,
        )
    }
    fn watch_targets(&self, params: &Json) -> Result<Vec<Json>> {
        self.invoke(Method::WatchTargets, json!({"params":params}), None)
    }
    fn discover(&self, params: &Json, declared_keys: &[String]) -> Result<Batch<DiscoveredItem>> {
        self.invoke(
            Method::Discover,
            json!({"params":params,"declared_keys":declared_keys}),
            None,
        )
    }
}
impl Effector for Port<'_> {
    type Error = anyhow::Error;
    fn describe(&self) -> Result<Description> {
        self.invoke(Method::Describe, Json::Null, None)
    }
    fn inspect(&self, req: &InspectRequest) -> Result<InspectResponse> {
        self.invoke(Method::Inspect, req, None)
    }
    fn apply(
        &self,
        req: &InspectRequest,
        id: &str,
        cb: &mut dyn FnMut(Json) -> Result<()>,
    ) -> Result<ApplyResponse> {
        let mut r = serde_json::to_value(req)?;
        r["attempt_id"] = id.into();
        self.invoke(Method::Apply, r, Some(cb))
    }
    fn cleanup(&self, params: &Json, receipt: &Json) -> Result<ApplyResponse> {
        self.invoke(
            Method::Cleanup,
            json!({"params":params,"receipt":receipt}),
            None,
        )
    }
}
