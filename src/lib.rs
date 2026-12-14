//! ONVIF cameras and recorders.
//!
//! One device per box — a camera is a recorder with one channel — holding the address and the
//! login, and presenting a `camera` node per channel. Each channel says where its picture and
//! its video are (`addresses_changed`), and when something moves in front of it
//! (`motion_changed`). Nothing here carries a picture: the controller fetches one from the
//! address when a screen asks, with the login it already holds — see the `camera` contract.
//!
//! # Where the addresses come from
//!
//! Two places, the first that has an answer:
//!
//! 1. **`Snapshot URL` / `Stream URL` templates**, with `{address}`, `{host}` and `{channel}` in
//!    them. For a recorder whose ONVIF answers are wrong or need a login the controller cannot
//!    present — and for a vendor's package, which sets them as defaults (see `luma`).
//! 2. **ONVIF media**: `GetProfiles`, then `GetStreamUri` and `GetSnapshotUri` for the first
//!    profile of each video source.
//!
//! # Motion
//!
//! ONVIF PullPoint: one subscription, long-polled back to back. The same exchange as the owner's
//! Control4 motion driver, which established on the recorder this was written for that the
//! vendor's own alert stream is gone and this is what works. A channel only claims `has_motion`
//! once a subscription has actually been made — the contract's rule, because a rule on motion
//! that never fires reads as a house that does not work.
//!
//! # The clock
//!
//! A driver cannot read one, and WS-Security needs `Created`. It takes the recorder's: its
//! `GetSystemDateAndTime` to start, and the `CurrentTime` of every pull after. This is the more
//! correct answer anyway — a recorder checks `Created` against *its* clock, and the one this was
//! written for is five hours from UTC.

use driver_sdk::*;
use serde_json::{Value, json};

pub mod soap;

#[derive(Default)]
pub struct Onvif;

#[cfg(feature = "export")]
export_driver!(Onvif);

/// How long to wait before starting again after anything fails. Long enough not to hammer a
/// recorder that is rebooting; short enough that motion is back within a minute of it returning.
const RETRY_MS: u32 = 30_000;

impl DriverModule for Onvif {
    fn on_bind(&self, inst: &mut Instance) -> Vec<HostCall> {
        // A channel this recorder presented, now a device of its own. Core binds those too, with
        // the recorder's properties inherited — so a channel can say where its picture is from
        // the templates without waiting for the recorder, and must not start a second ONVIF
        // session of its own.
        if let Some(node) = inst.property(NODE).as_str() {
            let Ok(channel) = node.parse::<u32>() else {
                return Vec::new();
            };
            let (snapshot, stream) = (
                template(inst, SNAPSHOT, channel),
                template(inst, STREAM, channel),
            );
            return match (snapshot, stream) {
                (Some(snapshot), Some(stream)) => vec![addresses(&snapshot, &stream)],
                // Half from a template and half from ONVIF is the recorder's to say, all at once.
                _ => Vec::new(),
            };
        }
        start(inst)
    }

    fn on_command(&self, _: &mut Instance, _: LocalId, _: &str, _: &Args) -> Vec<HostCall> {
        // A recorder is a `bridge` and its channels have nothing to command: no PTZ, because
        // nothing here can move, and the contract keeps the arrows off a camera that cannot.
        Vec::new()
    }

    fn on_event(&self, inst: &mut Instance, _: LocalId, note: &str, args: &Args) -> Vec<HostCall> {
        if note == "timer" {
            return match args.get("note").and_then(Value::as_str) {
                Some(RETRY) => start(inst),
                _ => Vec::new(),
            };
        }
        if note != "http_response" || inst.property(NODE).is_string() {
            return Vec::new();
        }
        let status = args.get("status").and_then(Value::as_u64).unwrap_or(0);
        let body = args.get("body").and_then(Value::as_str).unwrap_or_default();
        let step = scratch_str(inst, STEP);
        if status != 200 {
            let why = soap::fault(body)
                .or_else(|| {
                    args.get("error")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_else(|| format!("answered {status}"));
            return fail(inst, &step, status, &why);
        }
        match step.as_str() {
            "clock" => match soap::device_time(body) {
                Some(now) => {
                    inst.scratch.insert(CREATED.into(), json!(now));
                    let mut calls = online(inst, true);
                    calls.push(ask(
                        inst,
                        "caps",
                        &device_url(inst),
                        &soap::get_capabilities(),
                    ));
                    calls
                }
                None => fail(inst, &step, status, "no time in GetSystemDateAndTime"),
            },
            "caps" => {
                let (media, events) = soap::services(body);
                let Some(events) = events else {
                    return fail(inst, &step, status, "no events service");
                };
                inst.scratch.insert(EVENTS.into(), json!(events));
                let wanted = (1..=channels(inst)).any(|c| {
                    template(inst, SNAPSHOT, c).is_none() || template(inst, STREAM, c).is_none()
                });
                match (wanted, media) {
                    (true, Some(media)) => {
                        inst.scratch.insert(MEDIA.into(), json!(media));
                        vec![ask(inst, "profiles", &media, &soap::get_profiles())]
                    }
                    _ => announce_and_subscribe(inst),
                }
            }
            "profiles" => {
                let profiles = soap::channel_profiles(body);
                let mut queue = Vec::new();
                for (i, profile) in profiles.iter().enumerate().take(channels(inst) as usize) {
                    let channel = i as u32 + 1;
                    if template(inst, STREAM, channel).is_none() {
                        queue.push(json!([channel, "stream", profile]));
                    }
                    if template(inst, SNAPSHOT, channel).is_none() {
                        queue.push(json!([channel, "snapshot", profile]));
                    }
                }
                inst.scratch.insert(QUEUE.into(), Value::Array(queue));
                inst.scratch.insert(FOUND.into(), json!({}));
                next_uri(inst)
            }
            "uri" => {
                if let (Some(uri), Some([channel, kind, _])) = (
                    soap::text(body, "Uri"),
                    inst.scratch
                        .get(QUEUE)
                        .and_then(Value::as_array)
                        .and_then(|q| q.first())
                        .and_then(Value::as_array)
                        .map(|a| a.as_slice()),
                ) {
                    let key = format!("{}:{}", channel, kind.as_str().unwrap_or_default());
                    if let Some(found) = inst.scratch.get_mut(FOUND).and_then(Value::as_object_mut)
                    {
                        found.insert(key, json!(uri));
                    }
                }
                if let Some(queue) = inst.scratch.get_mut(QUEUE).and_then(Value::as_array_mut)
                    && !queue.is_empty()
                {
                    queue.remove(0);
                }
                next_uri(inst)
            }
            "subscribe" => {
                let Some(subscription) = soap::elements(body, "SubscriptionReference")
                    .first()
                    .and_then(|(_, inner)| soap::text(inner, "Address"))
                else {
                    return fail(inst, &step, status, "no subscription address");
                };
                inst.scratch
                    .insert(SUBSCRIPTION.into(), json!(subscription));
                inst.scratch.remove(COMPLAINED);
                let mut calls = present(inst, true);
                calls.push(ask(inst, "pull", &subscription, &soap::pull_messages()));
                calls
            }
            "pull" => {
                if let Some(now) = soap::text(body, "CurrentTime") {
                    inst.scratch.insert(CREATED.into(), json!(now));
                }
                let count = channels(inst);
                let mut calls: Vec<HostCall> = soap::motion(body)
                    .into_iter()
                    .filter(|(channel, _)| *channel <= count)
                    .map(|(channel, moving)| {
                        let mut a = Args::new();
                        a.insert("detected".into(), json!(moving));
                        HostCall::ForNode {
                            node: channel.to_string(),
                            calls: vec![HostCall::notify(1, "motion_changed", a)],
                        }
                    })
                    .collect();
                let pulls = inst.scratch.get(PULLS).and_then(Value::as_u64).unwrap_or(0) + 1;
                inst.scratch.insert(PULLS.into(), json!(pulls));
                if pulls.is_multiple_of(REANNOUNCE_EVERY) {
                    calls.extend(announce(inst));
                }
                let subscription = scratch_str(inst, SUBSCRIPTION);
                calls.push(ask(inst, "pull", &subscription, &soap::pull_messages()));
                calls
            }
            _ => Vec::new(),
        }
    }
}

// ------------------------------------------------------------------------------- the exchange

const NODE: &str = "node";
const SNAPSHOT: &str = "Snapshot URL";
const STREAM: &str = "Stream URL";

const STEP: &str = "step";
const CREATED: &str = "created";
const MEDIA: &str = "media";
const EVENTS: &str = "events";
const SUBSCRIPTION: &str = "subscription";
const QUEUE: &str = "queue";
const FOUND: &str = "found";
const PRESENTED: &str = "presented_motion";
const COMPLAINED: &str = "complained";
const RETRY: &str = "retry";
const PULLS: &str = "pulls";
/// Pulls between saying again where every picture is — about a minute when nothing moves, since
/// each one waits up to four seconds. See [`announce`].
const REANNOUNCE_EVERY: u64 = 15;

/// From the top: the recorder's clock, then what it serves, then a subscription.
fn start(inst: &mut Instance) -> Vec<HostCall> {
    for key in [CREATED, MEDIA, EVENTS, SUBSCRIPTION, QUEUE, FOUND] {
        inst.scratch.remove(key);
    }
    if host(inst).is_empty() {
        return vec![HostCall::warn("no address set")];
    }
    // Unsigned: there is no `Created` to sign with until this answers.
    inst.scratch.insert(STEP.into(), json!("clock"));
    vec![post(
        &device_url(inst),
        soap::envelope(&soap::get_system_date_and_time(), None),
    )]
}

fn next_uri(inst: &mut Instance) -> Vec<HostCall> {
    let head = inst
        .scratch
        .get(QUEUE)
        .and_then(Value::as_array)
        .and_then(|q| q.first())
        .cloned();
    match head
        .as_ref()
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
    {
        Some([_, kind, profile]) => {
            let profile = profile.as_str().unwrap_or_default();
            let body = match kind.as_str() {
                Some("snapshot") => soap::get_snapshot_uri(profile),
                _ => soap::get_stream_uri(profile),
            };
            let media = scratch_str(inst, MEDIA);
            vec![ask(inst, "uri", &media, &body)]
        }
        _ => announce_and_subscribe(inst),
    }
}

/// Say where every channel's picture is, then start listening for motion.
fn announce_and_subscribe(inst: &mut Instance) -> Vec<HostCall> {
    let mut calls = announce(inst);
    let events = scratch_str(inst, EVENTS);
    calls.push(ask(inst, "subscribe", &events, &soap::create_pull_point()));
    calls
}

/// Where every channel's picture is.
///
/// Said again every so often from the pull loop, not only at the start: a channel adopted after
/// this was said missed it — what is said for a node nobody has adopted is dropped — and core
/// does not bind a node when it is adopted. Without the repeat, a camera somebody has just added
/// would have no picture until the controller next restarted.
fn announce(inst: &Instance) -> Vec<HostCall> {
    let found = inst
        .scratch
        .get(FOUND)
        .cloned()
        .unwrap_or_else(|| json!({}));
    (1..=channels(inst))
        .map(|channel| {
            let from_onvif = |kind: &str| {
                found
                    .get(format!("{channel}:{kind}"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            let snapshot =
                template(inst, SNAPSHOT, channel).unwrap_or_else(|| from_onvif("snapshot"));
            let stream = template(inst, STREAM, channel).unwrap_or_else(|| from_onvif("stream"));
            HostCall::ForNode {
                node: channel.to_string(),
                calls: vec![addresses(&snapshot, &stream)],
            }
        })
        .collect()
}

/// Something did not work. Say so once, offer the channels without motion if they have not
/// been offered at all, and start again in a while.
fn fail(inst: &mut Instance, step: &str, status: u64, why: &str) -> Vec<HostCall> {
    let mut calls = Vec::new();
    if !inst.scratch.contains_key(COMPLAINED) {
        inst.scratch.insert(COMPLAINED.into(), json!(true));
        calls.push(HostCall::warn(format!(
            "ONVIF {step}: {why}; trying again in {}s",
            RETRY_MS / 1000
        )));
    }
    // Nothing answered at all — not a refusal, an absence. Every channel is unreachable.
    if step == "clock" && status == 0 {
        calls.extend(online(inst, false));
    }
    if !inst.scratch.contains_key(PRESENTED) {
        calls.extend(present(inst, false));
    }
    calls.push(HostCall::After {
        ms: RETRY_MS,
        note: RETRY.into(),
    });
    calls
}

/// The channels, as nodes to adopt. Only re-sent when what they are changes.
///
/// Keyed on the count as well, so an installer who corrects `Channels` gets the right number of
/// cameras on the next start rather than the old list until somebody restarts the controller.
fn present(inst: &mut Instance, motion: bool) -> Vec<HostCall> {
    let said = json!([motion, channels(inst)]);
    if inst.scratch.get(PRESENTED) == Some(&said) {
        return Vec::new();
    }
    inst.scratch.insert(PRESENTED.into(), said);
    let nodes = (1..=channels(inst))
        .map(|channel| Node {
            node: channel.to_string(),
            name: format!("Camera {channel}"),
            kind: "camera".into(),
            capabilities: [("has_motion".to_string(), json!(motion))]
                .into_iter()
                .collect(),
            ..Default::default()
        })
        .collect();
    vec![HostCall::Present { nodes }]
}

fn online(inst: &Instance, reachable: bool) -> Vec<HostCall> {
    (1..=channels(inst))
        .map(|channel| {
            let mut a = Args::new();
            a.insert("online".into(), json!(reachable));
            HostCall::ForNode {
                node: channel.to_string(),
                calls: vec![HostCall::notify(1, "online_changed", a)],
            }
        })
        .collect()
}

fn addresses(snapshot: &str, stream: &str) -> HostCall {
    let mut a = Args::new();
    a.insert("snapshot".into(), json!(snapshot));
    a.insert("stream".into(), json!(stream));
    HostCall::notify(1, "addresses_changed", a)
}

/// A signed request for this step.
fn ask(inst: &mut Instance, step: &str, url: &str, body: &str) -> HostCall {
    inst.scratch.insert(STEP.into(), json!(step));
    let mut nonce = [0u8; 16];
    // A recorder that remembers nonces refuses a repeat; zeroes are what a broken entropy source
    // would give, and the request then fails loudly rather than being quietly replayable.
    let _ = getrandom::getrandom(&mut nonce);
    let created = scratch_str(inst, CREATED);
    let login = soap::Login {
        username: inst.property("Username").as_str().unwrap_or_default(),
        password: inst.property("Password").as_str().unwrap_or_default(),
        created: &created,
        nonce,
    };
    post(url, soap::envelope(body, Some(&login)))
}

fn post(url: &str, envelope: String) -> HostCall {
    let mut request =
        HttpRequest::new("POST", url).header("content-type", "application/soap+xml; charset=utf-8");
    request.body = Some(envelope);
    HostCall::Http(request)
}

// --------------------------------------------------------------------------------- properties

fn host(inst: &Instance) -> String {
    inst.property("Address")
        .as_str()
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn device_url(inst: &Instance) -> String {
    format!("http://{}/onvif/device_service", host(inst))
}

fn channels(inst: &Instance) -> u32 {
    inst.property("Channels").as_u64().unwrap_or(1).clamp(1, 64) as u32
}

/// A template property for this channel, filled in — `None` if it is blank.
pub fn template(inst: &Instance, property: &str, channel: u32) -> Option<String> {
    let t = inst.property(property).as_str().unwrap_or_default().trim();
    if t.is_empty() {
        return None;
    }
    let address = host(inst);
    let bare = address.split(':').next().unwrap_or_default();
    Some(
        t.replace("{address}", &address)
            .replace("{host}", bare)
            .replace("{channel}", &channel.to_string()),
    )
}

fn scratch_str(inst: &Instance, key: &str) -> String {
    inst.scratch
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

#[cfg(test)]
mod tests;
