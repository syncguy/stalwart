// SMTP-GREET-01: session adapter.
mod decision;
use crate::core::Session;
use common::{config::server::ServerProtocol, network::SessionStream};
use compact_str::CompactString;
pub(crate) use decision::GreetingPolicy;
use std::time::Duration;
use std::time::Instant;
use trc::SmtpEvent;

impl<T: SessionStream> Session<T> {
    pub(crate) fn greeting_policy_for_session(&self) -> GreetingPolicy {
        if self.instance.protocol != ServerProtocol::Smtp {
            return GreetingPolicy::Disabled;
        }
        let Some(config) = &self.server.core.smtp.session.ehlo.greeting_policy else {
            return GreetingPolicy::Invalid;
        };
        if !config.applies_to(&self.instance.id) {
            return GreetingPolicy::Disabled;
        }
        GreetingPolicy::Ready {
            bare: config.reject_bare_ip,
            bracketed: config.reject_bracketed_ip,
            delay: Duration::from_secs(u64::from(config.tarpit_seconds)),
        }
    }

    // One call from EHLO/HELO before any changes to accepted SMTP state.
    // Ok(true) means a rejection has already been written; Err closes.
    pub(crate) async fn reject_ip_greeting(&mut self, domain: &str) -> Result<bool, ()> {
        if self.instance.protocol != ServerProtocol::Smtp {
            return Ok(false);
        }
        let policy = self.params.greeting_policy;
        let mut allowed = false;
        let rejected = policy.rejection(domain, || {
            allowed = self
                .server
                .inner
                .shared_core
                .load()
                .network
                .security
                .is_explicit_greeting_ip_allowed(self.data.remote_ip);
            allowed
        });
        if let Some((reason, delay, reply)) = rejected {
            trc::event!(
                Smtp(SmtpEvent::InvalidEhlo),
                SpanId = self.data.session_id,
                RemoteIp = self.data.remote_ip,
                Domain = CompactString::from(domain),
                Details = reason,
                Elapsed = delay,
            );
            self.write_greeting_rejection(reply, delay).await?;
            Ok(true)
        } else {
            if allowed {
                // Existing evaluation trace event, not a new mandatory
                // info-level event on all accepted greetings.
                trc::event!(
                    Eval(trc::EvalEvent::Result),
                    SpanId = self.data.session_id,
                    Details = "explicit-allowed-ip-greeting-policy",
                    RemoteIp = self.data.remote_ip,
                );
            }
            Ok(false)
        }
    }

    async fn write_greeting_rejection(&mut self, reply: &[u8], delay: Duration) -> Result<(), ()> {
        let deadline = self.data.valid_until;
        let mut shutdown = self.instance.shutdown_rx.clone();
        match wait_for_rejection(deadline, delay, self.params.timeout, &mut shutdown).await {
            BeforeWrite::Expired => Err(()),
            BeforeWrite::Shutdown => {
                // Before starting the rejection write we may send one 421.
                let _ = tokio::time::timeout_at(
                    deadline.into(),
                    self.write(b"421 4.3.0 Server shutting down.\r\n"),
                )
                .await;
                Err(())
            }
            BeforeWrite::Reject => bounded_write(deadline, &mut shutdown, self.write(reply)).await,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum BeforeWrite {
    Expired,
    Shutdown,
    Reject,
}

fn shutting_down(shutdown: &tokio::sync::watch::Receiver<bool>) -> bool {
    *shutdown.borrow() || shutdown.has_changed().unwrap_or(true)
}

async fn wait_for_rejection(
    deadline: Instant,
    delay: Duration,
    write_timeout: Duration,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> BeforeWrite {
    let now = Instant::now();
    let remaining = deadline.saturating_duration_since(now);
    if remaining.is_zero() {
        return BeforeWrite::Expired;
    }
    if shutting_down(shutdown) {
        return BeforeWrite::Shutdown;
    }
    // Reserve the existing write timeout; skip the delay if both cannot fit.
    // Use an absolute wakeup to avoid extending the session if scheduled late.
    if !delay.is_zero() && delay < remaining.saturating_sub(write_timeout) {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                return if Instant::now() < deadline { BeforeWrite::Shutdown } else { BeforeWrite::Expired };
            },
            _ = tokio::time::sleep_until((now + delay).into()) => {},
        }
    }
    if Instant::now() >= deadline {
        BeforeWrite::Expired
    } else if shutting_down(shutdown) {
        BeforeWrite::Shutdown
    } else {
        BeforeWrite::Reject
    }
}

async fn bounded_write(
    deadline: Instant,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    write: impl Future<Output = Result<(), ()>>,
) -> Result<(), ()> {
    if Instant::now() >= deadline || shutting_down(shutdown) {
        return Err(());
    }
    // Once writing begins, cancellation or any error closes without another
    // reply to a potentially partial response.
    tokio::select! {
        biased;
        _ = shutdown.changed() => Err(()),
        result = tokio::time::timeout_at(deadline.into(), write) =>
            if Instant::now() < deadline && !shutting_down(shutdown) {
                result.unwrap_or(Err(()))
            } else {
                Err(())
            },
    }
}

#[cfg(test)]
mod timing_tests {
    use super::*;
    use tokio::sync::watch;

    #[tokio::test]
    async fn greeting_wait_zero_nonzero_and_budget() {
        let (_tx, mut rx) = watch::channel(false);
        let budget = Duration::from_secs(1);
        assert_eq!(
            wait_for_rejection(Instant::now(), Duration::ZERO, budget, &mut rx).await,
            BeforeWrite::Expired
        );
        let start = Instant::now();
        assert_eq!(
            wait_for_rejection(start + budget, Duration::ZERO, budget, &mut rx).await,
            BeforeWrite::Reject
        );
        // A 45s delay cannot fit; it must not wait 45s.
        assert_eq!(
            wait_for_rejection(start + budget, Duration::from_secs(45), budget, &mut rx).await,
            BeforeWrite::Reject
        );
        let start = Instant::now();
        let delay = Duration::from_millis(20);
        assert_eq!(
            wait_for_rejection(start + budget, delay, Duration::from_millis(10), &mut rx).await,
            BeforeWrite::Reject
        );
        assert!(start.elapsed() >= delay);
    }

    #[tokio::test]
    async fn greeting_shutdown_before_and_during_wait() {
        let (tx, mut rx) = watch::channel(true);
        assert_eq!(
            wait_for_rejection(
                Instant::now() + Duration::from_secs(1),
                Duration::ZERO,
                Duration::ZERO,
                &mut rx
            )
            .await,
            BeforeWrite::Shutdown
        );
        drop(tx);
        let (tx, mut rx) = watch::channel(false);
        let stop = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            tx.send(true).unwrap();
        };
        let (out, _) = tokio::join!(
            wait_for_rejection(
                Instant::now() + Duration::from_secs(2),
                Duration::from_secs(1),
                Duration::ZERO,
                &mut rx
            ),
            stop
        );
        assert_eq!(out, BeforeWrite::Shutdown);
    }

    #[tokio::test]
    async fn greeting_partial_write_cancel_and_lifetime() {
        let (tx, mut rx) = watch::channel(false);
        let mut bytes = Vec::new();
        let write = async {
            bytes.extend_from_slice(b"550 ");
            std::future::pending::<Result<(), ()>>().await
        };
        let stop = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            tx.send(true).unwrap();
        };
        let (out, _) = tokio::join!(
            bounded_write(Instant::now() + Duration::from_secs(1), &mut rx, write),
            stop
        );
        assert_eq!(out, Err(()));
        assert_eq!(bytes, b"550 ");
        let (_tx, mut rx) = watch::channel(false);
        let start = Instant::now();
        assert_eq!(
            bounded_write(
                start + Duration::from_millis(20),
                &mut rx,
                std::future::pending()
            )
            .await,
            Err(())
        );
        assert!(start.elapsed() >= Duration::from_millis(20));
    }
}

#[cfg(test)]
mod parser_tests {
    use super::*;
    use smtp_proto::{Error, Request, request::receiver::RequestReceiver};

    #[test]
    fn all_tcp_splits_and_pipeline() {
        let policy = GreetingPolicy::Ready {
            bare: true,
            bracketed: true,
            delay: Duration::ZERO,
        };
        for command in ["EHLO", "HELO"] {
            for host in [
                "192.0.2.1",
                "[IPv6:2001:db8::2]",
                "[192.000.002.010]",
                "mail.example.org",
            ] {
                let wire = format!("{command} {host}\r\nMAIL FROM:<>\r\n");
                let split_max = wire.find('\n').unwrap() + 1;
                for split in 1..split_max {
                    let mut parser = RequestReceiver::default();
                    let mut first = wire.as_bytes()[..split].iter();
                    assert!(matches!(
                        parser.ingest(&mut first),
                        Err(Error::NeedsMoreData { .. })
                    ));
                    let mut rest = wire.as_bytes()[split..].iter();
                    let request = parser.ingest(&mut rest).unwrap();
                    let parsed = match request {
                        Request::Ehlo { host } | Request::Helo { host } => host,
                        _ => panic!("unexpected greeting"),
                    };
                    assert_eq!(parsed, host);
                    assert_eq!(
                        policy.rejection(&parsed, || false).is_some(),
                        host != "mail.example.org"
                    );
                    assert!(matches!(parser.ingest(&mut rest), Ok(Request::Mail { .. })));
                }
            }
        }
    }
}
