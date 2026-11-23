//! NVIDIA trial provider for the manual CI fixtures (issue #857).
//! Depends-on: crates=[async-trait, humaux-adapters, serde_json, tokio]; services=[NVIDIA]; env=[HUMAUX_LIVE_PROVIDER, NVIDIA_API_KEY, NVIDIA_CHAT_URL, NVIDIA_MODEL, NVIDIA_CALL_LIMIT, NVIDIA_AUDIT]; modules=[adapters::byok, adapters::byok::ssrf]
//! Called-by: [private-worker::tests::derived_dispatch_e2e, private-worker::tests::distill_hop_e2e, private-worker::tests::m29_attribution_e2e, consolidation-worker::tests::consolidation_hop_e2e]
//! Spec: ADR-0039; issue #857

use std::io::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use humaux_adapters::byok::{
    CredentialDecryptor, EgressHttpTransport, OpenAiCompatTransport, OpenAiCompatibleProvider,
    OpenAiHttpOutcome, OpenAiHttpRequest, ReasoningCapability, ReasoningProviderDescriptor,
    ReasoningProviderError, ssrf,
};
use tokio::sync::Mutex;

const ENDPOINT: &str = "https://integrate.api.nvidia.com/v1/chat/completions";
const MODEL: &str = "nvidia/nemotron-3.5-lightning-30b-a3b";
const MAX_CALLS: u32 = 40;

fn select(
    selection: Option<&str>,
    key: impl FnOnce() -> Option<String>,
) -> Result<Option<String>, &'static str> {
    match selection {
        None => Ok(None),
        Some("nvidia") => key()
            .filter(|value| !value.trim().is_empty())
            .map(Some)
            .ok_or("NVIDIA_API_KEY required when NVIDIA is selected"),
        Some(_) => Err("unknown HUMAUX_LIVE_PROVIDER"),
    }
}

pub fn selected_key() -> Option<String> {
    let selection = match std::env::var("HUMAUX_LIVE_PROVIDER") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => panic!("invalid HUMAUX_LIVE_PROVIDER"),
    };
    select(selection.as_deref(), || {
        std::env::var("NVIDIA_API_KEY").ok()
    })
    .expect("NVIDIA live fixture configuration")
}

pub fn descriptor(mut base: ReasoningProviderDescriptor) -> ReasoningProviderDescriptor {
    let url = std::env::var("NVIDIA_CHAT_URL").expect("NVIDIA_CHAT_URL required");
    let model = std::env::var("NVIDIA_MODEL").expect("NVIDIA_MODEL required");
    assert!(url == ENDPOINT, "NVIDIA chat endpoint is outside the trial");
    assert!(model == MODEL, "NVIDIA model is outside the trial");
    base.provider_id = "nvidia".to_owned();
    base.model_id = model;
    base.custom_endpoint = Some(url);
    if base.model_revision.is_some() {
        base.capabilities = vec![
            ReasoningCapability::Text,
            ReasoningCapability::StructuredOutput,
            ReasoningCapability::ToolCalls,
            ReasoningCapability::TokenUsage,
        ];
        let mut caps: Vec<_> = base.capabilities.iter().map(|c| c.as_str()).collect();
        caps.sort_unstable();
        base.model_revision = Some(format!("caps-{}", caps.join(".")));
    }
    base.request_extras.insert(
        "chat_template_kwargs".to_owned(),
        serde_json::json!({"enable_thinking": false}),
    );
    base
}

#[derive(Default)]
struct State {
    audit: Option<std::fs::File>,
    sent: u32,
    stopped: bool,
}

pub struct TrialTransport<T> {
    inner: T,
    limit: u32,
    state: Mutex<State>,
}

impl<T> TrialTransport<T> {
    fn new(inner: T, limit: u32, audit: Option<std::fs::File>) -> Self {
        assert!(
            (1..=MAX_CALLS).contains(&limit),
            "invalid NVIDIA call budget"
        );
        Self {
            inner,
            limit,
            state: Mutex::new(State {
                audit,
                ..State::default()
            }),
        }
    }
}

pub fn provider<D: CredentialDecryptor>(
    descriptor: ReasoningProviderDescriptor,
    key: D,
    timeout: Duration,
) -> OpenAiCompatibleProvider<TrialTransport<EgressHttpTransport>, D> {
    let limit = std::env::var("NVIDIA_CALL_LIMIT")
        .expect("NVIDIA_CALL_LIMIT required")
        .parse()
        .expect("numeric NVIDIA_CALL_LIMIT");
    let audit = std::fs::OpenOptions::new()
        .append(true)
        .open(std::env::var_os("NVIDIA_AUDIT").expect("NVIDIA_AUDIT required"))
        .expect("NVIDIA audit file");
    let resolver = Arc::new(ssrf::SystemDnsResolver);
    let inner =
        EgressHttpTransport::with_resolver(timeout, resolver.clone()).expect("NVIDIA transport");
    let endpoint = descriptor.custom_endpoint.clone().expect("NVIDIA endpoint");
    OpenAiCompatibleProvider::new(
        descriptor,
        endpoint,
        TrialTransport::new(inner, limit, Some(audit)),
        key,
        ssrf::CustomEndpointPolicy::default(),
        resolver.as_ref(),
    )
    .expect("checked NVIDIA endpoint")
}

#[async_trait::async_trait]
impl<T: OpenAiCompatTransport> OpenAiCompatTransport for TrialTransport<T> {
    async fn send(
        &self,
        request: OpenAiHttpRequest,
        policy: &ssrf::CustomEndpointPolicy,
    ) -> Result<OpenAiHttpOutcome, ReasoningProviderError> {
        assert!(request.url == ENDPOINT, "NVIDIA endpoint changed");
        let mut state = self.state.lock().await;
        if state.stopped || state.sent >= self.limit {
            if let Some(audit) = &mut state.audit {
                writeln!(audit, "TRIAL_BLOCKED class=STOPPED_OR_CALL_LIMIT")
                    .expect("record NVIDIA trial stop");
            }
            return Err(ReasoningProviderError::Transport(
                "NVIDIA trial stopped".into(),
            ));
        }
        state.sent += 1;
        if let Some(audit) = &mut state.audit {
            writeln!(audit, "TRIAL_SENT").expect("count outbound call");
        }
        let start = Instant::now();
        let result = self.inner.send(request, policy).await;
        let elapsed_ms = start.elapsed().as_millis();
        state.stopped = !matches!(&result, Ok(reply) if reply.status == 200);
        let Some(out) = &mut state.audit else {
            return result;
        };
        match &result {
            Ok(reply) => {
                let usage = if reply.status == 200 {
                    serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap_or_default()
                } else {
                    serde_json::Value::Null
                };
                let input = usage["usage"]["prompt_tokens"].as_u64().unwrap_or_default();
                let output = usage["usage"]["completion_tokens"]
                    .as_u64()
                    .unwrap_or_default();
                writeln!(
                    out,
                    "TRIAL_HTTP status={} input={input} output={output} elapsed_ms={elapsed_ms}",
                    reply.status
                )
            }
            Err(error) => {
                writeln!(
                    out,
                    "TRIAL_TRANSPORT class={} elapsed_ms={elapsed_ms}",
                    error.class()
                )
            }
        }
        .expect("record NVIDIA transport status");
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn unselected_provider_keeps_minimax() {
        assert_eq!(select(None, || Some("unused".into())), Ok(None));
    }

    #[test]
    fn selected_nvidia_requires_a_key() {
        assert_eq!(
            select(Some("nvidia"), || None),
            Err("NVIDIA_API_KEY required when NVIDIA is selected")
        );
        assert!(select(Some("nvidia"), || Some(" ".into())).is_err());
    }

    struct FakeTransport {
        calls: AtomicU32,
        status: u16,
    }

    #[async_trait::async_trait]
    impl OpenAiCompatTransport for FakeTransport {
        async fn send(
            &self,
            _request: OpenAiHttpRequest,
            _policy: &ssrf::CustomEndpointPolicy,
        ) -> Result<OpenAiHttpOutcome, ReasoningProviderError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(OpenAiHttpOutcome {
                status: self.status,
                retry_after: None,
                body: Vec::new(),
            })
        }
    }

    async fn send(
        transport: &TrialTransport<FakeTransport>,
    ) -> Result<OpenAiHttpOutcome, ReasoningProviderError> {
        transport
            .send(
                OpenAiHttpRequest {
                    url: ENDPOINT.to_owned(),
                    headers: Vec::new(),
                    body: Vec::new(),
                },
                &ssrf::CustomEndpointPolicy::default(),
            )
            .await
    }

    #[tokio::test]
    async fn forty_calls_block_the_forty_first() {
        let transport = TrialTransport::new(
            FakeTransport {
                calls: AtomicU32::new(0),
                status: 200,
            },
            MAX_CALLS,
            None,
        );
        for _ in 0..MAX_CALLS {
            assert_eq!(send(&transport).await.unwrap().status, 200);
        }
        let _ = send(&transport).await;
        assert_eq!(transport.inner.calls.load(Ordering::Relaxed), 40);
    }

    #[tokio::test]
    async fn rate_limit_stops_later_calls() {
        let transport = TrialTransport::new(
            FakeTransport {
                calls: AtomicU32::new(0),
                status: 429,
            },
            MAX_CALLS,
            None,
        );
        assert_eq!(send(&transport).await.unwrap().status, 429);
        let _ = send(&transport).await;
        assert_eq!(transport.inner.calls.load(Ordering::Relaxed), 1);
    }
}
