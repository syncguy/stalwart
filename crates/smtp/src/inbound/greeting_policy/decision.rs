// SMTP-GREET-01: local, optional SMTP IP greeting rejection.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Greeting {
    BareIp,
    BracketedIp,
    Other,
}

fn ipv4_decimal(s: &str) -> Option<Ipv4Addr> {
    let mut octets = [0; 4];
    let mut parts = s.split('.');
    for octet in &mut octets {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *octet = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

fn ipv6(s: &str) -> bool {
    if s.parse::<Ipv6Addr>().is_ok() {
        return true;
    }
    // RFC decimal IPv4 tail, including leading zeroes; validate the remaining
    // IPv6 syntax using the standard parser, never substring-match an address.
    if let Some((prefix, tail)) = s.rsplit_once(':')
        && let Some(v4) = ipv4_decimal(tail)
    {
        return format!("{prefix}:{v4}").parse::<Ipv6Addr>().is_ok();
    }
    false
}

fn classify(s: &str) -> Greeting {
    if let Some(inner) = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let valid = if let Some(prefix) = inner.get(..5)
            && prefix.eq_ignore_ascii_case("IPv6:")
        {
            ipv6(&inner[5..])
        } else {
            inner.parse::<IpAddr>().is_ok() || ipv4_decimal(inner).is_some() || ipv6(inner)
        };
        if valid {
            Greeting::BracketedIp
        } else {
            Greeting::Other
        }
    } else if s.parse::<IpAddr>().is_ok() || ipv4_decimal(s).is_some() || ipv6(s) {
        Greeting::BareIp
    } else {
        Greeting::Other
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GreetingPolicy {
    #[default]
    Disabled,
    Ready {
        bare: bool,
        bracketed: bool,
        delay: Duration,
    },
    Invalid,
}

impl GreetingPolicy {
    pub(crate) fn requires_greeting(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    pub(crate) fn rejection(
        self,
        domain: &str,
        allowed: impl FnOnce() -> bool,
    ) -> Option<(&'static str, Duration, &'static [u8])> {
        const REJECT: &[u8] =
            b"550 5.7.1 IP address greetings are not accepted by local policy.\r\n";
        match self {
            Self::Disabled => None,
            Self::Invalid => Some((
                "invalid-ip-greeting-policy",
                Duration::ZERO,
                b"451 4.3.0 Temporary greeting policy configuration failure.\r\n",
            )),
            Self::Ready {
                bare,
                bracketed,
                delay,
            } => match classify(domain) {
                Greeting::BareIp if bare => Some(("bare-ip-greeting-policy", delay, REJECT)),
                Greeting::BracketedIp if bracketed && !allowed() => {
                    Some(("bracketed-ip-greeting-policy", delay, REJECT))
                }
                _ => None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classification() {
        for s in [
            "192.0.2.10",
            "192.000.002.010",
            "2001:db8::1",
            "::ffff:192.0.2.10",
            "::ffff:192.000.002.010",
            "::",
            "255.255.255.255",
        ] {
            assert_eq!(classify(s), Greeting::BareIp, "{s}");
        }
        for s in [
            "[192.0.2.10]",
            "[192.000.002.010]",
            "[2001:db8::1]",
            "[IPv6:2001:db8::1]",
            "[iPv6:::ffff:192.000.002.010]",
            "[IPv6:::]",
        ] {
            assert_eq!(classify(s), Greeting::BracketedIp, "{s}");
        }
        for s in [
            "mail.example.org",
            "mail-192-0-2-10.example.org",
            "host.123.example",
            "localhost",
            "",
            "192.0.2.999",
            "[192.0.2.10",
            "192.0.2.10:25",
            "[IPv6:192.0.2.10]",
            "192.0.2.10.",
            "0xc000020a",
            "192.10",
            "[[192.0.2.10]]",
            "[IPv6:fe80::1%eth0]",
            "0200.0.0.1",
            "IPv6:2001:db8::1",
        ] {
            assert_eq!(classify(s), Greeting::Other, "{s}");
        }
    }
    #[test]
    fn independent_rules_and_no_bypass() {
        for bare in [false, true] {
            for bracketed in [false, true] {
                for allowed in [false, true] {
                    let delay = Duration::from_secs(1);
                    let policy = GreetingPolicy::Ready {
                        bare,
                        bracketed,
                        delay,
                    };
                    assert_eq!(
                        policy
                            .rejection("192.0.2.1", || panic!("bare whitelist lookup"))
                            .is_some(),
                        bare
                    );
                    assert_eq!(
                        policy.rejection("[192.0.2.1]", || allowed).is_some(),
                        bracketed && !allowed
                    );
                    assert!(
                        policy
                            .rejection("host.example", || panic!("FQDN whitelist lookup"))
                            .is_none()
                    );
                }
            }
        }
        assert!(!GreetingPolicy::Disabled.requires_greeting());
        assert!(GreetingPolicy::Invalid.requires_greeting());
        assert!(
            GreetingPolicy::Disabled
                .rejection("[192.0.2.1]", || panic!("disabled lookup"))
                .is_none()
        );
        let (_, delay, response) = GreetingPolicy::Invalid
            .rejection("host.example", || panic!("invalid lookup"))
            .unwrap();
        assert_eq!(delay, Duration::ZERO);
        assert!(response.starts_with(b"451 "));
    }
}
