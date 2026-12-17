use crate::public_ip;
use serde::Deserialize;
use std::{
    fs,
    io::Read,
    net::IpAddr,
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime},
};

const MAX_ATTEMPTS: usize = 3;
const CYCLE_TIMEOUT: Duration = Duration::from_millis(4500);
const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1500);
const SUCCESS_COOLDOWN: Duration = Duration::from_secs(10);
const MAX_BODY_BYTES: usize = 4096;
const MAX_CAPTURE_BYTES: usize = MAX_BODY_BYTES + 512;
const FAILURE_COOLDOWN: Duration = Duration::from_secs(60);
const FORBIDDEN_COOLDOWN: Duration = Duration::from_secs(600);
const RATE_LIMIT_COOLDOWN: Duration = Duration::from_secs(1800);

#[derive(Clone, Copy)]
enum ResponseFormat {
    Plain,
    Trace,
    Ipip,
    IpJson,
}

#[derive(Clone, Copy)]
struct Endpoint {
    url: &'static str,
    format: ResponseFormat,
    ipv6: bool,
    provider: &'static str,
}

impl Endpoint {
    const fn new(url: &'static str, format: ResponseFormat, ipv6: bool) -> Self {
        Self { url, format, ipv6, provider: url }
    }

    const fn with_provider(mut self, provider: &'static str) -> Self {
        self.provider = provider;
        self
    }

    fn public_address(self, body: &[u8], ipv6: bool) -> Option<IpAddr> {
        let body = str::from_utf8(body).ok()?.trim();
        let address = match self.format {
            ResponseFormat::Plain => body.parse().ok()?,
            ResponseFormat::Trace => {
                let mut values = body.lines().filter_map(|line| line.strip_prefix("ip="));
                let value = values.next()?;
                if values.next().is_some() {
                    return None;
                }
                value.parse().ok()?
            }
            ResponseFormat::Ipip => body
                .strip_prefix("当前 IP")?
                .trim_start()
                .strip_prefix([':', '：'])?
                .split_whitespace()
                .next()?
                .parse()
                .ok()?,
            ResponseFormat::IpJson => ip_json_address(body)?,
        };
        (address.is_ipv6() == ipv6 && public_ip(address)).then_some(address)
    }
}

use ResponseFormat::{Ipip, IpJson, Plain, Trace};

const ENDPOINTS: [Endpoint; 44] = [
    Endpoint::new(
        "https://one.one.one.one/cdn-cgi/trace",
        Trace,
        true,
    )
    .with_provider("Cloudflare Trace"),
    Endpoint::new("https://api64.ipify.org/", Plain, true).with_provider("ipify"),
    Endpoint::new("https://myip.ipip.net/", Ipip, false),
    Endpoint::new("https://checkip.amazonaws.com/", Plain, false).with_provider("AWS"),
    Endpoint::new("https://icanhazip.com/", Plain, true).with_provider("icanhazip"),
    Endpoint::new("https://1.1.1.1/cdn-cgi/trace", Trace, false).with_provider("Cloudflare Trace"),
    Endpoint::new("https://api.ipify.org/", Plain, false).with_provider("ipify"),
    Endpoint::new("https://ipinfo.io/ip", Plain, false),
    Endpoint::new("https://get.geojs.io/v1/ip", Plain, true).with_provider("GeoJS"),
    Endpoint::new("https://ifconfig.io/ip", Plain, true),
    Endpoint::new("https://ifconfig.me/ip", Plain, true),
    Endpoint::new("https://ifconfig.co/ip", Plain, true),
    Endpoint::new("https://api.ip.sb/ip", Plain, true).with_provider("IP.SB"),
    Endpoint::new("https://ident.me/", Plain, true).with_provider("ident.me"),
    Endpoint::new("https://am.i.mullvad.net/ip", Plain, true).with_provider("Mullvad"),
    Endpoint::new("https://ip.me/", Plain, true).with_provider("Proton"),
    Endpoint::new("https://api.seeip.org/", Plain, false),
    Endpoint::new("https://checkipv4.dedyn.io/", Plain, false),
    Endpoint::new("https://ipapi.co/ip/", Plain, true),
    Endpoint::new("https://ipcalf.com/?format=text", Plain, false),
    Endpoint::new("https://ipecho.net/plain", Plain, false),
    Endpoint::new("https://ip.mdosch.de/", Plain, false),
    Endpoint::new("https://ip.tyk.nu/", Plain, false),
    Endpoint::new("https://l2.io/ip", Plain, false),
    Endpoint::new("https://myexternalip.com/raw", Plain, true).with_provider("MyExternalIP"),
    Endpoint::new("https://trackip.net/ip", Plain, false),
    Endpoint::new("https://wgetip.com/", Plain, false),
    Endpoint::new("https://wtfismyip.com/text", Plain, true),
    Endpoint::new("https://whatsmyip.fyi/", Plain, true).with_provider("WhatsMyIP.fyi"),
    Endpoint::new("https://jsonip.com/", IpJson, false),
    Endpoint::new("https://v4.i-p.show/", Plain, false),
    Endpoint::new("https://checkip.global.api.aws/", Plain, true).with_provider("AWS"),
    Endpoint::new("https://tnedi.me/", Plain, true).with_provider("ident.me"),
    Endpoint::new("https://ip.me/api/ip", Plain, false).with_provider("Proton"),
    Endpoint::new("https://ipv4.am.i.mullvad.net/ip", Plain, false).with_provider("Mullvad"),
    Endpoint::new(
        "https://www.cloudflare.com/cdn-cgi/trace",
        Trace,
        true,
    )
    .with_provider("Cloudflare Trace"),
    Endpoint::new(
        "https://cloudflare-dns.com/cdn-cgi/trace",
        Trace,
        true,
    )
    .with_provider("Cloudflare Trace"),
    Endpoint::new("https://1.0.0.1/cdn-cgi/trace", Trace, false).with_provider("Cloudflare Trace"),
    Endpoint::new("https://api-ipv4.ip.sb/ip", Plain, false).with_provider("IP.SB"),
    Endpoint::new("https://4.ident.me/", Plain, false).with_provider("ident.me"),
    Endpoint::new("https://ipv4.icanhazip.com/", Plain, false).with_provider("icanhazip"),
    Endpoint::new("https://ipv4.myexternalip.com/raw", Plain, false).with_provider("MyExternalIP"),
    Endpoint::new("https://ipv4.geojs.io/v1/ip", Plain, false).with_provider("GeoJS"),
    Endpoint::new("https://v4.whatsmyip.fyi/", Plain, false).with_provider("WhatsMyIP.fyi"),
];

#[derive(Deserialize)]
struct IpJsonResponse {
    ip: IpAddr,
}

fn ip_json_address(body: &str) -> Option<IpAddr> {
    let json = if body.starts_with('{') {
        body
    } else {
        let (callback, payload) = body.split_once('(')?;
        if !callback.trim_end().split('.').all(|part| {
            let mut chars = part.bytes();
            chars
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic() || matches!(first, b'_' | b'$'))
                && chars.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
        }) {
            return None;
        }
        payload
            .strip_suffix(';')
            .unwrap_or(payload)
            .trim_end()
            .strip_suffix(')')?
    };
    serde_json::from_str::<IpJsonResponse>(json)
        .ok()
        .map(|response| response.ip)
}

fn rate_limit_cooldown(retry_after: Option<&[u8]>, now: SystemTime) -> Duration {
    let delay = retry_after
        .and_then(|header| str::from_utf8(header).ok())
        .map(str::trim)
        .and_then(|header| {
            header
                .parse::<u64>()
                .map(Duration::from_secs)
                .ok()
                .or_else(|| {
                    let date = httpdate::parse_http_date(header).ok()?;
                    Some(date.duration_since(now).unwrap_or_default())
                })
        });
    delay
        .unwrap_or(RATE_LIMIT_COOLDOWN)
        .max(Duration::from_secs(1))
}

enum Attempt {
    Address(IpAddr),
    Restricted(Duration),
    Failed,
}

pub(crate) struct Probe {
    uid: u32,
    gid: u32,
    next_endpoint: [usize; 2],
    cooldowns: [[Option<Instant>; ENDPOINTS.len()]; 2],
    restrictions: [Option<(Instant, Duration)>; ENDPOINTS.len()],
}

impl Probe {
    pub(crate) fn get() -> Result<Self, String> {
        let users = fs::read_to_string("/etc/passwd").map_err(|error| error.to_string())?;
        let user = users
            .lines()
            .find(|line| line.starts_with("network-limit-probe:"))
            .ok_or("找不到 network-limit-probe 系统用户")?;
        let mut fields = user.split(':').skip(2);
        let uid = fields
            .next()
            .and_then(|field| field.parse().ok())
            .filter(|uid| *uid != 0)
            .ok_or("探测用户 UID 无效")?;
        let gid = fields
            .next()
            .and_then(|field| field.parse().ok())
            .filter(|gid| *gid != 0)
            .ok_or("探测用户 GID 无效")?;
        Ok(Self {
            uid,
            gid,
            next_endpoint: [0; 2],
            cooldowns: [[None; ENDPOINTS.len()]; 2],
            restrictions: [None; ENDPOINTS.len()],
        })
    }

    pub(crate) fn address(&mut self, expected: Option<IpAddr>) -> Result<IpAddr, String> {
        self.address_with(
            expected.is_some_and(|address| address.is_ipv6()),
            Self::request,
        )
    }

    fn address_with(
        &mut self,
        ipv6: bool,
        mut request: impl FnMut(&Self, Endpoint, bool, Duration) -> Result<Attempt, String>,
    ) -> Result<IpAddr, String> {
        let family = usize::from(ipv6);
        let started = Instant::now();
        let mut attempts = 0;
        for _ in 0..ENDPOINTS.len() {
            let index = self.next_endpoint[family];
            self.next_endpoint[family] = (index + 1) % ENDPOINTS.len();
            let endpoint = ENDPOINTS[index];
            if (ipv6 && !endpoint.ipv6)
                || self.cooldowns[family][index].is_some_and(|until| Instant::now() < until)
                || self.restrictions[index].is_some_and(|(start, cooldown)| start.elapsed() < cooldown)
            {
                continue;
            }
            let timeout = ATTEMPT_TIMEOUT.min(CYCLE_TIMEOUT.saturating_sub(started.elapsed()));
            if timeout.as_millis() == 0 {
                break;
            }
            match request(self, endpoint, ipv6, timeout)? {
                Attempt::Address(address) => {
                    self.cooldowns[family][index] = Some(Instant::now() + SUCCESS_COOLDOWN);
                    return Ok(address);
                }
                Attempt::Restricted(cooldown) => {
                    let now = Instant::now();
                    for (alias, restriction) in ENDPOINTS.iter().zip(&mut self.restrictions) {
                        if alias.provider == endpoint.provider {
                            *restriction = Some((now, cooldown));
                        }
                    }
                }
                Attempt::Failed => {
                    self.cooldowns[family][index] = Some(Instant::now() + FAILURE_COOLDOWN);
                }
            }
            attempts += 1;
            if attempts == MAX_ATTEMPTS {
                break;
            }
        }
        Err("本轮 HTTPS 探测未取得有效公网 IP".into())
    }

    fn request(&self, endpoint: Endpoint, ipv6: bool, timeout: Duration) -> Result<Attempt, String> {
        let timeout = format!("{:.3}", timeout.as_secs_f64());
        let family = if ipv6 { "--ipv6" } else { "--ipv4" };
        let mut child = Command::new("/usr/bin/curl")
            .env_clear()
            .env("LC_ALL", "C")
            .uid(self.uid)
            .gid(self.gid)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .args([
                "--disable",
                family,
                "--noproxy",
                "*",
                "--proto",
                "=https",
                "--max-redirs",
                "0",
                "--fail",
                "--silent",
                "--connect-timeout",
                "1",
                "--max-time",
                &timeout,
                "--max-filesize",
                &MAX_BODY_BYTES.to_string(),
                "--write-out",
                "\n%{http_code}\n%header{retry-after}",
                endpoint.url,
            ])
            .spawn()
            .map_err(|error| format!("无法执行探测程序。{error}"))?;

        // Curl can write an oversized chunk before enforcing --max-filesize.
        let mut capture = Vec::new();
        let read = child
            .stdout
            .take()
            .expect("curl stdout is piped")
            .take(MAX_CAPTURE_BYTES as u64 + 1)
            .read_to_end(&mut capture);
        let capture_failed = read.is_err() || capture.len() > MAX_CAPTURE_BYTES;
        if capture_failed {
            let _ = child.kill();
        }
        let status = child
            .wait()
            .map_err(|error| format!("无法等待探测程序。{error}"))?;
        if capture_failed {
            return Ok(Attempt::Failed);
        }

        let mut response = capture.rsplitn(3, |byte| *byte == b'\n');
        let retry_after = response.next();
        let http_status = response.next();
        let body = response.next().unwrap_or_default();
        Ok(match http_status {
            Some(b"429") => Attempt::Restricted(rate_limit_cooldown(retry_after, SystemTime::now())),
            Some(b"403") => Attempt::Restricted(FORBIDDEN_COOLDOWN),
            Some([b'2', _, _]) if status.success() && body.len() <= MAX_BODY_BYTES => {
                if let Some(address) = endpoint.public_address(body, ipv6) {
                    return Ok(Attempt::Address(address));
                }
                Attempt::Failed
            }
            _ => Attempt::Failed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_public_addresses_of_the_requested_family() {
        let ipv4 = Some("8.8.4.4".parse().unwrap());
        let ipv6 = Some("2606:4700::1111".parse().unwrap());
        let parse = |format, body: &str, ipv6| {
            Endpoint::new("", format, true).public_address(body.as_bytes(), ipv6)
        };

        assert_eq!(parse(Plain, " 8.8.4.4\r\n", false), ipv4);
        assert_eq!(parse(Trace, "fl=1\nip=2606:4700::1111\nloc=US", true), ipv6);
        assert_eq!(parse(Ipip, "当前 IP：8.8.4.4  来自于：中国", false), ipv4);
        assert_eq!(parse(IpJson, r#"{"ip":"8.8.4.4"}"#, false), ipv4);
        assert_eq!(
            parse(IpJson, r#"api.done({"city":"x","ip":"8.8.4.4"});"#, false),
            ipv4
        );
        for (format, body, ipv6) in [
            (Plain, "127.0.0.1", false),
            (Plain, "2606:4700::1111", false),
            (Plain, "8.8.4.4", true),
            (Trace, "client_ip=8.8.4.4", false),
            (Trace, "ip=8.8.4.4\nip=1.1.1.1", false),
            (Ipip, "城市：8.8.4.4", false),
            (IpJson, r#"{"client_ip":"8.8.4.4"}"#, false),
            (IpJson, r#"{"nested":{"ip":"8.8.4.4"}}"#, false),
            (IpJson, r#"callback({"ip":"8.8.4.4"});extra()"#, false),
        ] {
            assert_eq!(parse(format, body, ipv6), None);
        }
    }

    #[test]
    fn honors_retry_after_and_uses_fallback() {
        let now = httpdate::parse_http_date("Wed, 21 Oct 2015 07:27:00 GMT").unwrap();
        assert_eq!(
            rate_limit_cooldown(Some(b"120"), now),
            Duration::from_secs(120)
        );
        assert_eq!(
            rate_limit_cooldown(Some(b"Wed, 21 Oct 2015 07:28:00 GMT"), now),
            Duration::from_secs(60)
        );
        assert_eq!(
            rate_limit_cooldown(Some(b"invalid"), now),
            RATE_LIMIT_COOLDOWN
        );
        assert_eq!(rate_limit_cooldown(None, now), RATE_LIMIT_COOLDOWN);
    }

    #[test]
    fn rotates_per_family_with_shared_restrictions_and_an_attempt_limit() {
        let mut probe = Probe {
            uid: 1,
            gid: 1,
            next_endpoint: [0; 2],
            cooldowns: [[None; ENDPOINTS.len()]; 2],
            restrictions: [None; ENDPOINTS.len()],
        };
        let mut urls = Vec::new();
        assert!(
            probe
                .address_with(false, |_, endpoint, ipv6, timeout| {
                    assert!(timeout <= ATTEMPT_TIMEOUT);
                    assert!(!ipv6);
                    urls.push(endpoint.url);
                    Ok(if endpoint.provider == "Cloudflare Trace" {
                        Attempt::Restricted(RATE_LIMIT_COOLDOWN)
                    } else {
                        Attempt::Failed
                    })
                })
                .is_err()
        );
        assert_eq!(urls, [ENDPOINTS[0].url, ENDPOINTS[1].url, ENDPOINTS[2].url]);

        let ipv6_address = "2606:4700::1111".parse().unwrap();
        let ipv4_address = "8.8.4.4".parse().unwrap();
        for (ipv6, expected_endpoint, address) in
            [(true, 1, ipv6_address), (false, 3, ipv4_address)]
        {
            urls.clear();
            assert_eq!(
                probe
                    .address_with(ipv6, |_, endpoint, _, _| {
                        urls.push(endpoint.url);
                        Ok(Attempt::Address(address))
                    })
                    .unwrap(),
                address
            );
            assert_eq!(urls, [ENDPOINTS[expected_endpoint].url]);
        }

        let alias = ENDPOINTS.iter().enumerate().skip(1)
            .find(|(_, endpoint)| endpoint.provider == ENDPOINTS[0].provider)
            .map(|(index, _)| index).unwrap();
        probe.next_endpoint[0] = alias;
        probe.address_with(false, |_, endpoint, _, _| {
            assert_ne!(endpoint.provider, ENDPOINTS[0].provider);
            Ok(Attempt::Address(ipv4_address))
        }).unwrap();
    }

    #[test]
    fn walks_every_verified_endpoint_in_order_across_cycles() {
        let mut probe = Probe {
            uid: 1,
            gid: 1,
            next_endpoint: [0; 2],
            cooldowns: [[None; ENDPOINTS.len()]; 2],
            restrictions: [None; ENDPOINTS.len()],
        };
        assert!(ENDPOINTS.len() >= 30);
        let mut attempted = Vec::new();
        for expected in ENDPOINTS.chunks(MAX_ATTEMPTS) {
            let start = attempted.len();
            assert!(probe.address_with(false, |_, endpoint, _, _| {
                attempted.push(endpoint.url);
                Ok(Attempt::Failed)
            }).is_err());
            assert!(attempted[start..].iter().copied().eq(expected.iter().map(|endpoint| endpoint.url)));
        }
        assert_eq!(attempted.len(), ENDPOINTS.len());
    }
}
