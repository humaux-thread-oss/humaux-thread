//! `adapters::email::smtp` — the SMTP reference adapter for [`super::EmailProvider`] (§74.6: "Reference adapters:
//!   SMTP / SES / Postmark / Resend 等, 不写死供应商").
//! Depends-on: crates=[async-trait, lettre]; services=[]; env=[]; modules=[adapters::email]
//! Called-by: []
//! Invariants: [configuration comes only from the SmtpConfig parameter, never from env; an SMTP refusal is
//!   EmailError::Rejected, a 4xx is Transport, any other failure is SubmissionUnknown; nothing is retried here;
//!   the deterministic Message-ID is always set]
//! Spec: none

use async_trait::async_trait;
use lettre::message::{Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use super::{EmailError, EmailProvider, OutboundEmail, ProviderMessageId};

#[derive(Debug, Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    /// §78.1: select STARTTLS or implicit TLS explicitly because port numbers do not establish the deployment's TLS mode.
    pub implicit_tls: bool,
}

pub struct SmtpEmailProvider {
    transport: AsyncSmtpTransport<Tokio1Executor>,
}

impl SmtpEmailProvider {
    pub fn new(config: &SmtpConfig) -> Result<Self, EmailError> {
        let creds = Credentials::new(config.username.clone(), config.password.clone());
        let builder = if config.implicit_tls {
            AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host)
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)
        }
        .map_err(|e| EmailError::Transport(format!("invalid SMTP host {}: {e}", config.host)))?;
        let transport = builder.port(config.port).credentials(creds).build();
        Ok(Self { transport })
    }
}

#[async_trait]
impl EmailProvider for SmtpEmailProvider {
    fn name(&self) -> &str {
        "smtp"
    }

    async fn send(&self, mail: OutboundEmail) -> Result<ProviderMessageId, EmailError> {
        let to: Mailbox = mail
            .to
            .parse()
            .map_err(|e| EmailError::Rejected(format!("invalid recipient {}: {e}", mail.to)))?;
        let from: Mailbox = mail.from.parse().map_err(|e| {
            EmailError::Transport(format!("invalid from address {}: {e}", mail.from))
        })?;

        let builder = Message::builder()
            .to(to)
            .from(from)
            .subject(mail.subject)
            .message_id(Some(mail.message_id));
        let message = match mail.body_html {
            Some(html) => builder
                .multipart(MultiPart::alternative_plain_html(mail.body_text, html))
                .map_err(|e| EmailError::Rejected(format!("message build failed: {e}")))?,
            None => builder
                .singlepart(SinglePart::plain(mail.body_text))
                .map_err(|e| EmailError::Rejected(format!("message build failed: {e}")))?,
        };

        let response = self.transport.send(message).await.map_err(|e| {
            // M02 D10: without a definite SMTP reply, DATA may already have been accepted and retry could duplicate it.
            if e.is_permanent() {
                EmailError::Rejected(e.to_string())
            } else if e.is_transient() {
                EmailError::Transport(e.to_string())
            } else {
                EmailError::SubmissionUnknown(e.to_string())
            }
        })?;
        if !response.is_positive() {
            return Err(EmailError::Rejected(format!(
                "SMTP server rejected message: {:?}",
                response.message().collect::<Vec<_>>()
            )));
        }
        // §74.6: SMTP has no provider message ID, so the relay's response supplies the correlation value.
        let id = response
            .message()
            .next()
            .map(str::to_string)
            .unwrap_or_else(|| format!("{:?}", response.code()));
        Ok(ProviderMessageId(id))
    }
}
