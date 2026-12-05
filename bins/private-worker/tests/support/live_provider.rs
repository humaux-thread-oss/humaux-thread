//! `private-worker::tests::support::live_provider` — one live OpenAI-compatible reasoning provider a test can
//!   bind a Profile to: endpoint, hosts, model, declared capabilities, request extras, the NAME of its key
//!   variable, region, recipient and DNS pins. The second provider is read from the environment only.
//! Depends-on: crates=[async-trait, humaux-adapters, serde_json, tokio, uuid]; services=[HTTP(NVIDIA)]; env=[HUMAUX_LIVE_P2_BASE_URL,
//!   HUMAUX_LIVE_P2_CAPABILITIES, HUMAUX_LIVE_P2_DNS_PINS, HUMAUX_LIVE_P2_EGRESS_PROCESSOR_ID, HUMAUX_LIVE_P2_HOSTS,
//!   HUMAUX_LIVE_P2_KEY_ENV, HUMAUX_LIVE_P2_MODEL, HUMAUX_LIVE_P2_PROVIDER_ID, HUMAUX_LIVE_P2_REGION,
//!   HUMAUX_LIVE_P2_REQUEST_EXTRAS, HUMAUX_REQUIRE_SECOND_PROVIDER, HUMAUX_LIVE_PROVIDER, NVIDIA_API_KEY,
//!   NVIDIA_CHAT_URL, NVIDIA_MODEL, NVIDIA_CALL_LIMIT, NVIDIA_AUDIT]; modules=[adapters::byok, adapters::byok::ssrf]
//! Called-by: [consolidation-worker::tests::consolidation_hop_e2e, private-worker::tests::derived_dispatch_e2e, private-worker::tests::distill_hop_e2e,
//!   private-worker::tests::distill_semantic_atomicity, private-worker::tests::m29_attribution_e2e, private-worker::tests::support::live_minimax]
//! Invariants: [no vendor name, endpoint or model literal for the second provider (ADR-0060 research amendment 5);
//!   a key is read only from the variable a profile names and never printed; with
//!   HUMAUX_REQUIRE_SECOND_PROVIDER=1 a missing variable panics, it is never a skip]
//! Spec: ADR-0039; ADR-0060 D-B; ADR-0060 D-L; ADR-0060 research amendment 5; issue #857
//!
//! `live_minimax.rs` is the first provider's instance of [`LiveProfile`]; the second is
//! [`LiveProfile::second_provider`], whose nine required `HUMAUX_LIVE_P2_*` names plus the optional
//! `HUMAUX_LIVE_P2_DNS_PINS` are the canonical set the main line exports (values are not secrets; the
//! key stays in the variable `_KEY_ENV` names). `HUMAUX_LIVE_P2_HOSTS` is `|`-separated, the separator
//! `HUMAUX_PRIVATE_WORKER_EGRESS_RECIPIENTS` uses inside one recipient, so it is pasted there as is.

use humaux_adapters::byok::ReasoningCapability;
use uuid::Uuid;

/// One live provider a Profile can be bound to.
#[derive(Debug, Clone)]
pub struct LiveProfile {
    pub provider_id: String,
    pub chat_url: String,
    /// The hosts its recipient may dial (`HUMAUX_PRIVATE_WORKER_EGRESS_RECIPIENTS`, ADR-0060 D-L).
    pub hosts: Vec<String>,
    pub model_id: String,
    pub capabilities: Vec<ReasoningCapability>,
    /// The Profile's `request_extras` (ADR-0060 research amendment 1).
    pub request_extras: serde_json::Map<String, serde_json::Value>,
    /// The NAME of the variable holding its key.
    pub key_env: String,
    pub region: String,
    /// Its egress recipient uuid, when the deployment fixes one (`None`: the test picks one).
    pub egress_processor_id: Option<Uuid>,
    /// `host=ip[|ip],...` pins for hosts this node resolves into a forbidden range; empty = none.
    pub dns_pins: String,
}

/// `HUMAUX_LIVE_P2_*` — the nine required names (ADR-0060 research amendment 5).
const P2: [&str; 9] = [
    "HUMAUX_LIVE_P2_BASE_URL",
    "HUMAUX_LIVE_P2_HOSTS",
    "HUMAUX_LIVE_P2_MODEL",
    "HUMAUX_LIVE_P2_CAPABILITIES",
    "HUMAUX_LIVE_P2_REQUEST_EXTRAS",
    "HUMAUX_LIVE_P2_KEY_ENV",
    "HUMAUX_LIVE_P2_PROVIDER_ID",
    "HUMAUX_LIVE_P2_REGION",
    "HUMAUX_LIVE_P2_EGRESS_PROCESSOR_ID",
];
/// Optional: absent or empty = no pin (the system resolver is trusted for the hosts).
const P2_DNS_PINS: &str = "HUMAUX_LIVE_P2_DNS_PINS";

impl LiveProfile {
    /// The second provider, from `HUMAUX_LIVE_P2_*` only. `None` when one is missing and
    /// `HUMAUX_REQUIRE_SECOND_PROVIDER` is not `1`; a panic naming the variable when it is.
    pub fn second_provider() -> Option<Self> {
        Self::second_provider_from(
            |name| std::env::var(name).ok(),
            std::env::var("HUMAUX_REQUIRE_SECOND_PROVIDER").as_deref() == Ok("1"),
        )
    }

    /// [`Self::second_provider`] over `lookup` (the environment in production use).
    pub fn second_provider_from(
        lookup: impl Fn(&str) -> Option<String>,
        require: bool,
    ) -> Option<Self> {
        let mut values = Vec::new();
        for name in P2 {
            match lookup(name).filter(|v| !v.is_empty()) {
                Some(v) => values.push(v),
                None if require => panic!(
                    "missing object: {name} (HUMAUX_REQUIRE_SECOND_PROVIDER=1, ADR-0060 amendment 5)"
                ),
                None => {
                    eprintln!("SKIP: {name} unset — the second live provider is not configured");
                    return None;
                }
            }
        }
        let [
            url,
            hosts,
            model,
            caps,
            extras,
            key_env,
            provider,
            region,
            egress,
        ] = <[String; 9]>::try_from(values).expect("nine values");
        assert!(
            !hosts.contains(','),
            "HUMAUX_LIVE_P2_HOSTS is `|`-separated (one recipient's hosts), not comma-separated"
        );
        let capabilities = caps
            .split(',')
            .map(|c| {
                ReasoningCapability::parse(c.trim()).unwrap_or_else(|| {
                    panic!("HUMAUX_LIVE_P2_CAPABILITIES: {c:?} is outside §11.2")
                })
            })
            .collect();
        let request_extras = match serde_json::from_str(&extras) {
            Ok(serde_json::Value::Object(map)) => map,
            _ => panic!("HUMAUX_LIVE_P2_REQUEST_EXTRAS must be a JSON object"),
        };
        Some(Self {
            provider_id: provider,
            chat_url: url,
            hosts: hosts.split('|').map(str::to_owned).collect(),
            model_id: model,
            capabilities,
            request_extras,
            key_env,
            region,
            egress_processor_id: Some(
                egress
                    .parse()
                    .expect("HUMAUX_LIVE_P2_EGRESS_PROCESSOR_ID must be a uuid"),
            ),
            dns_pins: lookup(P2_DNS_PINS).unwrap_or_default(),
        })
    }

    /// The key from the variable this profile names (never printed). `None` when unset or empty.
    pub fn key(&self) -> Option<String> {
        std::env::var(&self.key_env).ok().filter(|v| !v.is_empty())
    }
}

/// Finding 4 (card 33b review pass 2): `HUMAUX_LIVE_P2_DNS_PINS` is optional and `HUMAUX_LIVE_P2_HOSTS`
/// is `|`-separated. Fault: make the pins mandatory again → `None` without them.
#[test]
fn second_provider_pins_are_optional_and_hosts_are_pipe_separated() {
    let lookup = |name: &str| {
        Some(
            match name {
                "HUMAUX_LIVE_P2_HOSTS" => "a.example|b.example",
                "HUMAUX_LIVE_P2_CAPABILITIES" => "TEXT,STRUCTURED_OUTPUT",
                "HUMAUX_LIVE_P2_REQUEST_EXTRAS" => "{}",
                "HUMAUX_LIVE_P2_EGRESS_PROCESSOR_ID" => "00000000-0000-4000-8000-000000000001",
                "HUMAUX_LIVE_P2_DNS_PINS" => return None,
                _ => "x",
            }
            .to_owned(),
        )
    };
    let p2 = LiveProfile::second_provider_from(lookup, false).expect("configured without pins");
    assert_eq!(p2.hosts, ["a.example", "b.example"]);
    assert!(p2.dns_pins.is_empty(), "absent pins = no pin");
}

pub mod nvidia {
    use std::io::Write as _;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use humaux_adapters::byok::{
        CredentialDecryptor, EgressHttpTransport, OpenAiCompatibleProvider,
        PrivateInferenceContext, ReasoningCapability, ReasoningProviderDescriptor,
        ReasoningProviderError, StructuredReasoningRequest, StructuredReasoningResponse,
        UserReasoningProvider, VisionReasoningRequest, VisionReasoningResponse, ssrf,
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

    pub struct Trial<P> {
        inner: P,
        limit: u32,
        state: Mutex<State>,
    }

    impl<P> Trial<P> {
        fn new(inner: P, limit: u32, audit: Option<std::fs::File>) -> Self {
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

        async fn attempt(
            &self,
            call: impl Future<Output = Result<StructuredReasoningResponse, ReasoningProviderError>>,
        ) -> Result<StructuredReasoningResponse, ReasoningProviderError> {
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
                writeln!(audit, "TRIAL_SENT").expect("count outbound attempt");
            }
            let start = Instant::now();
            let result = call.await;
            let elapsed_ms = start.elapsed().as_millis();
            state.stopped = !matches!(
                &result,
                Ok(_) | Err(ReasoningProviderError::FailedOutputSchema { .. })
            );
            let Some(audit) = &mut state.audit else {
                return result;
            };
            match &result {
            Ok(reply) => {
                let input = reply.usage.input_tokens.unwrap_or_default();
                let output = reply.usage.output_tokens.unwrap_or_default();
                writeln!(audit, "TRIAL_PROVIDER status=SUCCEEDED input={input} output={output} elapsed_ms={elapsed_ms}")
            }
            Err(ReasoningProviderError::FailedOutputSchema { .. }) => {
                writeln!(audit, "TRIAL_SCHEMA class=FAILED_OUTPUT_SCHEMA elapsed_ms={elapsed_ms}")
            }
            Err(error) => {
                let class = match error {
                    ReasoningProviderError::ProviderPermanent { message }
                        if message.split_whitespace().take(3).eq(["unexpected", "status", "402"]) => "PAYMENT_REQUIRED",
                    _ => error.class(),
                };
                writeln!(audit, "TRIAL_PROVIDER_ERROR class={class} elapsed_ms={elapsed_ms}")
            }
        }.expect("record NVIDIA provider status");
            result
        }
    }

    pub fn provider<D: CredentialDecryptor>(
        descriptor: ReasoningProviderDescriptor,
        key: D,
        timeout: Duration,
    ) -> Trial<OpenAiCompatibleProvider<EgressHttpTransport, D>> {
        let limit = std::env::var("NVIDIA_CALL_LIMIT")
            .expect("NVIDIA_CALL_LIMIT required")
            .parse()
            .expect("numeric NVIDIA_CALL_LIMIT");
        let audit = std::fs::OpenOptions::new()
            .append(true)
            .open(std::env::var_os("NVIDIA_AUDIT").expect("NVIDIA_AUDIT required"))
            .expect("NVIDIA audit file");
        let endpoint = descriptor.custom_endpoint.clone().expect("NVIDIA endpoint");
        // dep: HTTP(NVIDIA) — checked free trial endpoint for issue #857
        let inner = OpenAiCompatibleProvider::with_egress_transport(
            descriptor,
            endpoint,
            timeout,
            key,
            ssrf::CustomEndpointPolicy::default(),
            Arc::new(ssrf::SystemDnsResolver),
        )
        .expect("checked NVIDIA endpoint");
        Trial::new(inner, limit, Some(audit))
    }

    #[async_trait::async_trait]
    impl<P: UserReasoningProvider> UserReasoningProvider for Trial<P> {
        fn descriptor(&self) -> &ReasoningProviderDescriptor {
            self.inner.descriptor()
        }

        fn endpoint_ref(&self) -> &str {
            self.inner.endpoint_ref()
        }

        fn model_revision(&self) -> Option<&str> {
            self.inner.model_revision()
        }

        async fn complete_structured(
            &self,
            ctx: &PrivateInferenceContext,
            request: StructuredReasoningRequest,
        ) -> Result<StructuredReasoningResponse, ReasoningProviderError> {
            self.attempt(self.inner.complete_structured(ctx, request))
                .await
        }

        async fn analyze_vision(
            &self,
            _ctx: &PrivateInferenceContext,
            _request: VisionReasoningRequest,
        ) -> Result<VisionReasoningResponse, ReasoningProviderError> {
            Err(ReasoningProviderError::UnsupportedCapability(
                ReasoningCapability::Vision,
            ))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use humaux_adapters::byok::{
            OpenAiCompatTransport, OpenAiHttpOutcome, OpenAiHttpRequest, classify_http_status,
        };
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
            trial: &Trial<FakeTransport>,
        ) -> Result<StructuredReasoningResponse, ReasoningProviderError> {
            trial
                .attempt(async {
                    let reply = trial
                        .inner
                        .send(
                            OpenAiHttpRequest {
                                url: ENDPOINT.to_owned(),
                                headers: Vec::new(),
                                body: Vec::new(),
                            },
                            &ssrf::CustomEndpointPolicy::default(),
                        )
                        .await?;
                    if let Some(error) = classify_http_status(reply.status, reply.retry_after) {
                        return Err(error);
                    }
                    Ok(StructuredReasoningResponse {
                        json: String::new(),
                        usage: Default::default(),
                        channel_fallback: false,
                    })
                })
                .await
        }

        #[tokio::test]
        async fn forty_calls_block_the_forty_first() {
            let transport = Trial::new(
                FakeTransport {
                    calls: AtomicU32::new(0),
                    status: 200,
                },
                MAX_CALLS,
                None,
            );
            for _ in 0..MAX_CALLS {
                assert!(send(&transport).await.is_ok());
            }
            let _ = send(&transport).await;
            assert_eq!(transport.inner.calls.load(Ordering::Relaxed), 40);
        }

        #[tokio::test]
        async fn rate_limit_stops_later_calls() {
            let transport = Trial::new(
                FakeTransport {
                    calls: AtomicU32::new(0),
                    status: 429,
                },
                MAX_CALLS,
                None,
            );
            assert!(matches!(
                send(&transport).await,
                Err(ReasoningProviderError::RetryWait { .. })
            ));
            let _ = send(&transport).await;
            assert_eq!(transport.inner.calls.load(Ordering::Relaxed), 1);
        }
    }
}
