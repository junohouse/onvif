//! The whole exchange, against a recorder that answers like the one this was written for.

use super::*;

fn recorder(channels: u64) -> Instance {
    let mut inst = Instance::new(1);
    inst.properties.insert("Address".into(), json!("192.0.2.7"));
    inst.properties.insert("Username".into(), json!("viewer"));
    inst.properties.insert("Password".into(), json!("hunter2"));
    inst.properties.insert("Channels".into(), json!(channels));
    inst
}

fn reply(body: &str) -> Args {
    let mut a = Args::new();
    a.insert("status".into(), json!(200));
    a.insert("body".into(), json!(body));
    a
}

fn requested(calls: &[HostCall]) -> Vec<(String, String)> {
    calls
        .iter()
        .filter_map(|c| match c {
            HostCall::Http(r) => Some((r.url.clone(), r.body.clone().unwrap_or_default())),
            _ => None,
        })
        .collect()
}

const CLOCK: &str = "<tt:UTCDateTime><tt:Time><tt:Hour>2</tt:Hour><tt:Minute>59</tt:Minute>\
    <tt:Second>32</tt:Second></tt:Time><tt:Date><tt:Year>2026</tt:Year><tt:Month>12</tt:Month>\
    <tt:Day>14</tt:Day></tt:Date></tt:UTCDateTime>";
const CAPS: &str = "<tt:Media><tt:XAddr>http://192.0.2.7/onvif/Media</tt:XAddr></tt:Media>\
    <tt:Events><tt:XAddr>http://192.0.2.7/onvif/Events</tt:XAddr></tt:Events>";
const PROFILES: &str = r#"<trt:Profiles token="P1"><tt:SourceToken>VS1</tt:SourceToken></trt:Profiles>
    <trt:Profiles token="P1s"><tt:SourceToken>VS1</tt:SourceToken></trt:Profiles>
    <trt:Profiles token="P2"><tt:SourceToken>VS2</tt:SourceToken></trt:Profiles>"#;
const SUBSCRIBED: &str = "<tev:SubscriptionReference><wsa:Address>http://192.0.2.7/onvif/Events/pull_1</wsa:Address></tev:SubscriptionReference>";
const MOVED: &str = r#"<tev:CurrentTime>2026-12-14T03:00:10Z</tev:CurrentTime>
    <wsnt:NotificationMessage><wsnt:Topic>tns1:VideoSource/MotionAlarm</wsnt:Topic><wsnt:Message>
    <tt:SimpleItem Name="Source" Value="VideoSourceToken002"/><tt:SimpleItem Name="State" Value="true"/>
    </wsnt:Message></wsnt:NotificationMessage>
    <wsnt:NotificationMessage><wsnt:Topic>tns1:VideoSource/MotionAlarm</wsnt:Topic><wsnt:Message>
    <tt:SimpleItem Name="Source" Value="VideoSourceToken009"/><tt:SimpleItem Name="State" Value="true"/>
    </wsnt:Message></wsnt:NotificationMessage>"#;

fn for_node<'a>(calls: &'a [HostCall], name: &str) -> Vec<(&'a str, &'a Args)> {
    calls
        .iter()
        .filter_map(|c| match c {
            HostCall::ForNode { node, calls } => Some((node.as_str(), calls)),
            _ => None,
        })
        .flat_map(|(node, calls)| {
            calls.iter().filter_map(move |c| match c {
                HostCall::Notify { name: n, args, .. } if n == name => Some((node, args)),
                _ => None,
            })
        })
        .collect()
}

#[test]
fn a_recorder_is_asked_where_its_pictures_are_and_then_listened_to() {
    let mut inst = recorder(2);
    let d = Onvif;

    // The recorder's clock first, unsigned: there is nothing to sign with yet.
    let calls = d.on_bind(&mut inst);
    let asked = requested(&calls);
    assert_eq!(asked[0].0, "http://192.0.2.7/onvif/device_service");
    assert!(asked[0].1.contains("GetSystemDateAndTime") && !asked[0].1.contains("Security"));

    // Then what it serves, signed with its own time.
    let calls = d.on_event(&mut inst, 0, "http_response", &reply(CLOCK));
    let asked = requested(&calls);
    assert!(asked[0].1.contains("GetCapabilities"));
    assert!(
        asked[0]
            .1
            .contains("<wsu:Created>2026-12-14T02:59:32Z</wsu:Created>")
    );
    assert!(!asked[0].1.contains("hunter2"));
    assert_eq!(for_node(&calls, "online_changed").len(), 2);

    let calls = d.on_event(&mut inst, 0, "http_response", &reply(CAPS));
    assert!(requested(&calls)[0].1.contains("GetProfiles"));

    // One profile per camera — P1s is camera 1's sub-stream — and two URIs for each.
    let mut calls = d.on_event(&mut inst, 0, "http_response", &reply(PROFILES));
    for uri in [
        "rtsp://192.0.2.7/1",
        "http://192.0.2.7/1.jpg",
        "rtsp://192.0.2.7/2",
        "http://192.0.2.7/2.jpg",
    ] {
        let asked = requested(&calls);
        assert_eq!(asked[0].0, "http://192.0.2.7/onvif/Media");
        calls = d.on_event(
            &mut inst,
            0,
            "http_response",
            &reply(&format!(
                "<trt:MediaUri><tt:Uri>{uri}</tt:Uri></trt:MediaUri>"
            )),
        );
    }
    let said = for_node(&calls, "addresses_changed");
    assert_eq!(said[1].0, "2");
    assert_eq!(said[1].1["snapshot"], "http://192.0.2.7/2.jpg");
    assert_eq!(said[1].1["stream"], "rtsp://192.0.2.7/2");
    assert!(
        requested(&calls)[0]
            .1
            .contains("CreatePullPointSubscription")
    );

    // Subscribed: the channels are offered with motion, and the long-poll starts.
    let calls = d.on_event(&mut inst, 0, "http_response", &reply(SUBSCRIBED));
    let nodes = calls.iter().find_map(|c| match c {
        HostCall::Present { nodes } => Some(nodes),
        _ => None,
    });
    let nodes = nodes.expect("channels offered once there is a subscription");
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].capabilities["has_motion"], json!(true));
    assert_eq!(
        requested(&calls)[0].0,
        "http://192.0.2.7/onvif/Events/pull_1"
    );

    // Motion on camera 2 reaches camera 2; channel 9 is not one this recorder has.
    let calls = d.on_event(&mut inst, 0, "http_response", &reply(MOVED));
    let moved = for_node(&calls, "motion_changed");
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0].0, "2");
    assert_eq!(moved[0].1["detected"], json!(true));
    // And the next pull is signed with the recorder's newer time.
    assert!(
        requested(&calls)[0]
            .1
            .contains("<wsu:Created>2026-12-14T03:00:10Z</wsu:Created>")
    );

    // A camera adopted after the addresses were said is told again within a minute of pulls.
    let quiet = reply("<tev:CurrentTime>2026-12-14T03:00:14Z</tev:CurrentTime>");
    let told = (1..REANNOUNCE_EVERY)
        .map(|_| d.on_event(&mut inst, 0, "http_response", &quiet))
        .map(|calls| for_node(&calls, "addresses_changed").len())
        .collect::<Vec<_>>();
    assert_eq!(
        told.iter().sum::<usize>(),
        2,
        "once per channel, once a minute: {told:?}"
    );
}

#[test]
fn templates_are_used_instead_of_asking_and_a_channel_reads_them_itself() {
    let mut inst = recorder(8);
    inst.properties.insert(
        SNAPSHOT.into(),
        json!("http://{address}/wps-cgi/jpg/image.cgi?camera={channel}"),
    );
    inst.properties.insert(
        STREAM.into(),
        json!("rtsp://{host}:554/Streaming/Channels/{channel}01"),
    );
    let d = Onvif;
    d.on_bind(&mut inst);
    d.on_event(&mut inst, 0, "http_response", &reply(CLOCK));
    // Nothing to look up: straight from what it serves to listening.
    let calls = d.on_event(&mut inst, 0, "http_response", &reply(CAPS));
    let said = for_node(&calls, "addresses_changed");
    assert_eq!(said.len(), 8);
    assert_eq!(
        said[7].1["snapshot"],
        "http://192.0.2.7/wps-cgi/jpg/image.cgi?camera=8"
    );
    assert_eq!(
        said[7].1["stream"],
        "rtsp://192.0.2.7:554/Streaming/Channels/801"
    );

    // A channel bound on its own, with the recorder's properties inherited and its node id.
    let mut channel = inst.clone();
    channel.scratch.clear();
    channel.properties.insert(NODE.into(), json!("3"));
    let calls = d.on_bind(&mut channel);
    assert_eq!(
        calls.len(),
        1,
        "no second ONVIF session for a channel: {calls:?}"
    );
    match &calls[0] {
        HostCall::Notify { name, args, .. } => {
            assert_eq!(name, "addresses_changed");
            assert_eq!(
                args["stream"],
                "rtsp://192.0.2.7:554/Streaming/Channels/301"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_recorder_that_is_not_there_is_offline_and_asked_again_later() {
    let mut inst = recorder(2);
    let d = Onvif;
    d.on_bind(&mut inst);
    let mut gone = Args::new();
    gone.insert("status".into(), json!(0));
    gone.insert("error".into(), json!("connection refused"));
    let calls = d.on_event(&mut inst, 0, "http_response", &gone);
    assert!(calls.iter().any(|c| matches!(c, HostCall::Log { .. })));
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, HostCall::After { ms: RETRY_MS, .. }))
    );
    assert_eq!(
        for_node(&calls, "online_changed")[0].1["online"],
        json!(false)
    );
    // Offered anyway, so it can be set up — without claiming motion nobody has seen.
    let nodes = calls.iter().find_map(|c| match c {
        HostCall::Present { nodes } => Some(nodes),
        _ => None,
    });
    assert_eq!(nodes.unwrap()[0].capabilities["has_motion"], json!(false));

    // Said once, not every thirty seconds for as long as it is unplugged.
    let mut timer = Args::new();
    timer.insert("note".into(), json!(RETRY));
    d.on_event(&mut inst, 0, "timer", &timer);
    let calls = d.on_event(&mut inst, 0, "http_response", &gone);
    assert!(!calls.iter().any(|c| matches!(c, HostCall::Log { .. })));
    assert!(!calls.iter().any(|c| matches!(c, HostCall::Present { .. })));
}

#[test]
fn a_refused_login_says_why() {
    let mut inst = recorder(1);
    let d = Onvif;
    d.on_bind(&mut inst);
    d.on_event(&mut inst, 0, "http_response", &reply(CLOCK));
    let mut refused =
        reply("<s:Fault><s:Reason><s:Text>Sender not Authorized</s:Text></s:Reason></s:Fault>");
    refused.insert("status".into(), json!(400));
    let calls = d.on_event(&mut inst, 0, "http_response", &refused);
    let said = format!("{calls:?}");
    assert!(said.contains("Sender not Authorized"), "{said}");
}
