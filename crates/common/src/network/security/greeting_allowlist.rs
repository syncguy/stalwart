// SMTP-GREET-01: only explicitly configured AllowedIp entries.
// Never populated from the combined global trust set.
use super::IpWithTtl;
use ahash::AHashMap;
use registry::types::ipmask::IpAddrOrMask;
use std::net::IpAddr;

#[derive(Debug, Clone, Default)]
pub(super) struct GreetingAllowlist {
    exact: AHashMap<IpAddr, u64>,
    networks: Vec<IpWithTtl<IpAddrOrMask>>,
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}

impl GreetingAllowlist {
    pub(super) fn insert(&mut self, mut address: IpAddrOrMask, expires: Option<i64>, now: u64) {
        let expires = match expires {
            None => u64::MAX,
            Some(value) => match u64::try_from(value) {
                Ok(value) if value > now => value,
                _ => return,
            },
        };
        if let Some(ip) = address.try_to_ip() {
            self.exact
                .entry(canonical(ip))
                .and_modify(|old| *old = (*old).max(expires))
                .or_insert(expires);
        } else {
            // A mapped IPv6 prefix of /96 or longer denotes an IPv4 network.
            // Do not widen a shorter IPv6 prefix into an IPv4 exception.
            if let IpAddrOrMask::V6 { addr, mask } = &address
                && *mask >> 32 == u128::MAX >> 32
                && let Some(v4) = addr.to_ipv4_mapped()
            {
                address = IpAddrOrMask::V4 {
                    addr: v4,
                    mask: *mask as u32,
                };
            }
            self.networks.push(IpWithTtl::new(address, expires));
        }
    }

    pub(super) fn contains(&self, ip: IpAddr, now: u64) -> bool {
        let ip = canonical(ip);
        self.exact.get(&ip).is_some_and(|expiry| *expiry > now)
            || self.networks.iter().any(|entry| {
                entry.expires_at > now
                    && matches!(
                        (&entry.ip, ip),
                        (IpAddrOrMask::V4 { .. }, IpAddr::V4(_))
                            | (IpAddrOrMask::V6 { .. }, IpAddr::V6(_))
                    )
                    && entry.ip.matches(&ip)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_only_ttl_and_mapped() {
        let mut list = GreetingAllowlist::default();
        let mut insert = |s: &str, expires| list.insert(s.parse().unwrap(), expires, 100);
        insert("192.0.2.1", Some(-1));
        insert("192.0.2.2", Some(100));
        insert("192.0.2.3", Some(101));
        insert("::ffff:192.0.2.4", None);
        insert("192.0.2.4/32", Some(101));
        insert("::ffff:198.51.100.0/120", Some(110));
        insert("2001:db8::/32", None);
        insert("2001:db9::1/128", None);
        insert("203.0.113.0/24", None);
        insert("::/8", None);
        for s in [
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.5",
            "127.0.0.1",
            "10.0.0.1",
            "198.51.101.1",
        ] {
            assert!(!list.contains(s.parse().unwrap(), 100), "{s}");
        }
        for s in [
            "192.0.2.3",
            "192.0.2.4",
            "::ffff:192.0.2.4",
            "198.51.100.255",
            "2001:db8::123",
            "2001:db9::1",
            "203.0.113.5",
        ] {
            assert!(list.contains(s.parse().unwrap(), 100), "{s}");
        }
        assert!(!list.contains("192.0.2.3".parse().unwrap(), 101));
        assert!(list.contains("192.0.2.4".parse().unwrap(), 110));
        assert!(!list.contains("198.51.100.1".parse().unwrap(), 110));
    }
}
