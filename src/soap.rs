//! The few ONVIF requests this driver makes, and reading the answers.
//!
//! No XML library: a driver is a sandboxed module downloaded per house, and every answer read
//! here is a handful of known elements in a document the recorder wrote. What matters is that a
//! namespace prefix is never assumed — Hikvision writes `tt:`, others `onvif:` or none — so
//! elements are matched on their local name only.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

const WSSE: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
const WSU: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";
const DIGEST: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest";
const BASE64: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary";
const TDS: &str = "http://www.onvif.org/ver10/device/wsdl";
const TRT: &str = "http://www.onvif.org/ver10/media/wsdl";
const TEV: &str = "http://www.onvif.org/ver10/events/wsdl";
const TT: &str = "http://www.onvif.org/ver10/schema";

/// Who is asking, as WS-Security `UsernameToken` says it.
pub struct Login<'a> {
    pub username: &'a str,
    pub password: &'a str,
    /// The *recorder's* idea of now. A driver has no clock, and a recorder checks `Created`
    /// against its own — which on the recorder this was written for is five hours out from UTC.
    pub created: &'a str,
    pub nonce: [u8; 16],
}

/// A SOAP 1.2 envelope, signed in when there is a login.
///
/// `PasswordDigest = base64(sha1(nonce + created + password))` — the password never crosses the
/// wire, which is why ONVIF needs no HTTP authentication at all. The same header the owner's
/// Control4 motion driver signs with, which this recorder accepts.
pub fn envelope(body: &str, login: Option<&Login>) -> String {
    let header = match login {
        Some(l) if !l.username.is_empty() => {
            let mut signed = l.nonce.to_vec();
            signed.extend_from_slice(l.created.as_bytes());
            signed.extend_from_slice(l.password.as_bytes());
            let digest = B64.encode(driver_sdk::crypto::sha1(&signed));
            format!(
                r#"<s:Header><wsse:Security s:mustUnderstand="1" xmlns:wsse="{WSSE}" xmlns:wsu="{WSU}"><wsse:UsernameToken><wsse:Username>{}</wsse:Username><wsse:Password Type="{DIGEST}">{digest}</wsse:Password><wsse:Nonce EncodingType="{BASE64}">{}</wsse:Nonce><wsu:Created>{}</wsu:Created></wsse:UsernameToken></wsse:Security></s:Header>"#,
                escape(l.username),
                B64.encode(l.nonce),
                l.created,
            )
        }
        _ => String::new(),
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">{header}<s:Body>{body}</s:Body></s:Envelope>"#
    )
}

pub fn get_system_date_and_time() -> String {
    format!(r#"<tds:GetSystemDateAndTime xmlns:tds="{TDS}"/>"#)
}

pub fn get_capabilities() -> String {
    format!(
        r#"<tds:GetCapabilities xmlns:tds="{TDS}"><tds:Category>All</tds:Category></tds:GetCapabilities>"#
    )
}

pub fn get_profiles() -> String {
    format!(r#"<trt:GetProfiles xmlns:trt="{TRT}"/>"#)
}

pub fn get_stream_uri(profile: &str) -> String {
    format!(
        r#"<trt:GetStreamUri xmlns:trt="{TRT}" xmlns:tt="{TT}"><trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream><tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup><trt:ProfileToken>{}</trt:ProfileToken></trt:GetStreamUri>"#,
        escape(profile)
    )
}

pub fn get_snapshot_uri(profile: &str) -> String {
    format!(
        r#"<trt:GetSnapshotUri xmlns:trt="{TRT}"><trt:ProfileToken>{}</trt:ProfileToken></trt:GetSnapshotUri>"#,
        escape(profile)
    )
}

pub fn create_pull_point() -> String {
    // An hour; every pull renews it, so this only matters if the controller goes away.
    format!(
        r#"<tev:CreatePullPointSubscription xmlns:tev="{TEV}"><tev:InitialTerminationTime>PT3600S</tev:InitialTerminationTime></tev:CreatePullPointSubscription>"#
    )
}

/// Four seconds, because core gives up on a request after six: a longer long-poll would be
/// reported as the recorder not answering every time nothing moved.
pub fn pull_messages() -> String {
    format!(
        r#"<tev:PullMessages xmlns:tev="{TEV}"><tev:Timeout>PT4S</tev:Timeout><tev:MessageLimit>64</tev:MessageLimit></tev:PullMessages>"#
    )
}

// ---------------------------------------------------------------------------------- reading

/// Every element with this local name: its opening tag's attributes, and what is inside it.
pub fn elements<'a>(xml: &'a str, local: &str) -> Vec<(&'a str, &'a str)> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(open) = xml[at..].find('<').map(|i| at + i) {
        let Some(end) = xml[open..].find('>').map(|i| open + i) else {
            break;
        };
        let tag = &xml[open + 1..end];
        at = end + 1;
        if tag.starts_with(['/', '?', '!']) {
            continue;
        }
        let name = tag
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if name.rsplit(':').next() != Some(local) {
            continue;
        }
        let attrs = tag[name.len()..].trim_end_matches('/');
        if tag.ends_with('/') {
            out.push((attrs, ""));
            continue;
        }
        let close = format!("</{name}>");
        match xml[at..].find(&close) {
            Some(i) => {
                out.push((attrs, &xml[at..at + i]));
                at += i + close.len();
            }
            None => break,
        }
    }
    out
}

/// What is inside the first element with this local name, trimmed and unescaped.
pub fn text(xml: &str, local: &str) -> Option<String> {
    elements(xml, local)
        .first()
        .map(|(_, inner)| unescape(inner.trim()))
}

pub fn attr(attrs: &str, name: &str) -> Option<String> {
    let start = attrs.find(&format!("{name}=\""))? + name.len() + 2;
    let len = attrs[start..].find('"')?;
    Some(unescape(&attrs[start..start + len]))
}

/// The recorder's clock, as `Created` wants it: from `GetSystemDateAndTime`'s `UTCDateTime`.
pub fn device_time(xml: &str) -> Option<String> {
    let (_, utc) = *elements(xml, "UTCDateTime").first()?;
    let n = |local: &str| text(utc, local)?.parse::<u32>().ok();
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        n("Year")?,
        n("Month")?,
        n("Day")?,
        n("Hour")?,
        n("Minute")?,
        n("Second")?
    ))
}

/// The service addresses `GetCapabilities` names: (media, events).
pub fn services(xml: &str) -> (Option<String>, Option<String>) {
    let xaddr = |local: &str| {
        elements(xml, local)
            .iter()
            .find_map(|(_, inner)| text(inner, "XAddr"))
    };
    (xaddr("Media"), xaddr("Events"))
}

/// One profile per video source, in the recorder's order — which is channel order. The first
/// profile of each source is its main stream; the others are sub-streams of the same camera.
pub fn channel_profiles(xml: &str) -> Vec<String> {
    let mut sources: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for (attrs, inner) in elements(xml, "Profiles") {
        let (Some(token), Some(source)) = (attr(attrs, "token"), text(inner, "SourceToken")) else {
            continue;
        };
        if !sources.contains(&source) {
            sources.push(source);
            out.push(token);
        }
    }
    out
}

/// What a `PullMessages` answer says moved: `(channel, moving)`.
///
/// Both topics the recorder this was written for raises: `VideoSource/MotionAlarm`
/// (`Source = VideoSourceToken00N`, `State`) and `RuleEngine/CellMotionDetector/Motion`
/// (`IsMotion`). The channel is the token's trailing number.
pub fn motion(xml: &str) -> Vec<(u32, bool)> {
    let mut out = Vec::new();
    for (_, message) in elements(xml, "NotificationMessage") {
        let topic = text(message, "Topic").unwrap_or_default();
        let item = |name: &str| {
            elements(message, "SimpleItem")
                .iter()
                .find(|(attrs, _)| attr(attrs, "Name").as_deref() == Some(name))
                .and_then(|(attrs, _)| attr(attrs, "Value"))
        };
        let (token, state) = if topic.contains("MotionAlarm") {
            (item("Source"), item("State"))
        } else if topic.contains("CellMotionDetector") || topic.ends_with("/Motion") {
            (
                item("VideoSourceConfigurationToken").or_else(|| item("Source")),
                item("IsMotion"),
            )
        } else {
            continue;
        };
        let channel = token.as_deref().and_then(trailing_number);
        if let (Some(channel), Some(state)) = (channel, state) {
            out.push((channel, state == "true"));
        }
    }
    out
}

fn trailing_number(token: &str) -> Option<u32> {
    let digits: String = token
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    digits.parse().ok().filter(|n| *n > 0)
}

pub fn fault(xml: &str) -> Option<String> {
    elements(xml, "Fault")
        .first()
        .map(|(_, inner)| text(inner, "Text").unwrap_or_else(|| "SOAP fault".into()))
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shaped like the recorder's own answer — fake_dvr.py in the owner's Control4 motion
    /// driver, which was written against it.
    const PULL: &str = r#"<env:Envelope><env:Body><tev:PullMessagesResponse>
        <tev:CurrentTime>2026-11-09T06:21:14Z</tev:CurrentTime>
        <wsnt:NotificationMessage><wsnt:Topic Dialect="x">tns1:VideoSource/MotionAlarm</wsnt:Topic>
        <wsnt:Message><tt:Message UtcTime="2026-11-09T06:21:13Z"><tt:Source>
        <tt:SimpleItem Name="Source" Value="VideoSourceToken003"/></tt:Source><tt:Data>
        <tt:SimpleItem Name="State" Value="true"/></tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage>
        <wsnt:NotificationMessage><wsnt:Topic>tns1:RuleEngine/CellMotionDetector/Motion</wsnt:Topic>
        <wsnt:Message><tt:Message><tt:Source>
        <tt:SimpleItem Name="VideoSourceConfigurationToken" Value="VideoSourceConfig_8"/></tt:Source>
        <tt:Data><tt:SimpleItem Name="IsMotion" Value="false"/></tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage>
        <wsnt:NotificationMessage><wsnt:Topic>tns1:Device/Trigger/DigitalInput</wsnt:Topic></wsnt:NotificationMessage>
        </tev:PullMessagesResponse></env:Body></env:Envelope>"#;

    #[test]
    fn motion_is_read_per_channel_whatever_the_topic() {
        assert_eq!(motion(PULL), vec![(3, true), (8, false)]);
        assert_eq!(text(PULL, "CurrentTime").unwrap(), "2026-11-09T06:21:14Z");
    }

    #[test]
    fn the_recorders_clock_is_what_signs_a_request() {
        // The recorder this was written for, read-only, unauthenticated: its UTC is five hours
        // from the real one, which is why the controller's clock would be refused.
        let xml = "<tds:SystemDateAndTime><tt:UTCDateTime><tt:Time><tt:Hour>2</tt:Hour>\
            <tt:Minute>59</tt:Minute><tt:Second>32</tt:Second></tt:Time><tt:Date><tt:Year>2026\
            </tt:Year><tt:Month>12</tt:Month><tt:Day>14</tt:Day></tt:Date></tt:UTCDateTime>";
        assert_eq!(device_time(xml).unwrap(), "2026-12-14T02:59:32Z");
    }

    #[test]
    fn one_profile_per_camera_in_channel_order() {
        let xml = r#"<trt:GetProfilesResponse>
            <trt:Profiles token="Profile_101" fixed="true"><tt:VideoSourceConfiguration token="V1"><tt:SourceToken>VideoSource_1</tt:SourceToken></tt:VideoSourceConfiguration></trt:Profiles>
            <trt:Profiles token="Profile_102"><tt:VideoSourceConfiguration><tt:SourceToken>VideoSource_1</tt:SourceToken></tt:VideoSourceConfiguration></trt:Profiles>
            <trt:Profiles token="Profile_201"><tt:VideoSourceConfiguration><tt:SourceToken>VideoSource_2</tt:SourceToken></tt:VideoSourceConfiguration></trt:Profiles>
            </trt:GetProfilesResponse>"#;
        assert_eq!(channel_profiles(xml), vec!["Profile_101", "Profile_201"]);
    }

    #[test]
    fn service_addresses_and_uris_are_unescaped() {
        let caps = "<tds:Capabilities><tt:Media><tt:XAddr>http://192.0.2.7/onvif/Media</tt:XAddr></tt:Media>\
            <tt:Events><tt:XAddr>http://192.0.2.7/onvif/Events</tt:XAddr></tt:Events></tds:Capabilities>";
        assert_eq!(
            services(caps),
            (
                Some("http://192.0.2.7/onvif/Media".into()),
                Some("http://192.0.2.7/onvif/Events".into())
            )
        );
        let uri =
            "<trt:MediaUri><tt:Uri>rtsp://192.0.2.7:554/a?x=1&amp;y=2</tt:Uri></trt:MediaUri>";
        assert_eq!(text(uri, "Uri").unwrap(), "rtsp://192.0.2.7:554/a?x=1&y=2");
    }

    #[test]
    fn a_signed_request_carries_a_digest_and_never_the_password() {
        let login = Login {
            username: "viewer",
            password: "hunter2",
            created: "2026-12-14T02:59:32Z",
            nonce: [7; 16],
        };
        let soap = envelope(&pull_messages(), Some(&login));
        assert!(!soap.contains("hunter2"));
        let mut signed = vec![7u8; 16];
        signed.extend_from_slice(b"2026-12-14T02:59:32Z");
        signed.extend_from_slice(b"hunter2");
        let digest = B64.encode(driver_sdk::crypto::sha1(&signed));
        assert!(soap.contains(&format!("#PasswordDigest\">{digest}</wsse:Password>")));
        // No login, no header: GetSystemDateAndTime is asked before anybody has signed in.
        assert!(!envelope(&get_system_date_and_time(), None).contains("Header"));
    }

    #[test]
    fn a_fault_says_why() {
        let xml = "<s:Fault><s:Code/><s:Reason><s:Text xml:lang=\"en\">Sender not Authorized</s:Text></s:Reason></s:Fault>";
        assert_eq!(fault(xml).unwrap(), "Sender not Authorized");
    }
}
