# ONVIF Camera or Recorder

Cameras for a Juno house: any ONVIF camera, NVR or DVR. One device per box. A camera on its own is
a recorder with one channel. Each channel is a `camera` of its own under it, so the login is typed
once.

Each channel says two things:

- **Where its picture and video are** (`addresses_changed`): one still over HTTP, and its live
  stream, usually RTSP. Screens get the picture from the controller, which fetches it with the
  login it already holds. Neither the address nor the login ever reaches a browser. See the
  `camera` contract in [driver-sdk](https://github.com/junohouse/driver-sdk).
- **When something moves in front of it** (`motion_changed`), from ONVIF events.

Nothing here can point a camera. There is no PTZ, so no arrows are drawn.

## Setting one up

Add **ONVIF Camera or Recorder** with its address, an account on it, and how many cameras it has.
Viewing rights are enough, because nothing here changes a setting. Its cameras then show up as
**Camera 1** to **Camera N**, waiting to be added. Add the ones you want, name them, and put them in
rooms.

## Where the addresses come from

The first of these that has an answer wins:

1. **`Snapshot URL` / `Stream URL`**, as templates with `{address}`, `{host}` and `{channel}` in
   them. Use these for a recorder whose ONVIF answers are wrong, or whose snapshot needs a login
   the controller does not present (Digest only, say). A vendor's package sets them as defaults:
   it is this driver with its own manifest, built with `default-features = false`, and it calls
   `export_driver!(juno_driver_onvif::Onvif)` itself.
2. **ONVIF media**: `GetProfiles`, then `GetStreamUri` and `GetSnapshotUri` for the first profile
   of each video source. Profiles that share a source are that camera's sub-streams.

A channel bound on its own reads the templates itself. It never starts a second ONVIF session.

## Motion

ONVIF PullPoint: one `CreatePullPointSubscription`, then `PullMessages` long-polls back to back.
The driver reads both topics recorders raise:

- `tns1:VideoSource/MotionAlarm`, which carries `Source` and `State`.
- `tns1:RuleEngine/CellMotionDetector/Motion`, which carries `IsMotion`.

The channel is the trailing number of the source token.

The exchange is the same one the owner's Control4 motion driver uses (`control4-camera-motion`). That
driver established on a Luma (Hikvision OEM) recorder that the vendor's own alert stream is gone and
that this is what works.

Each pull waits up to four seconds, because core gives up on a request after six.

Channels are offered with `has_motion` only once a subscription has really been made. The `camera`
contract requires this: a rule on motion that never fires reads as a house that does not work.

## The clock

WS-Security signs each request with `Created`, and a driver cannot read a clock. This driver uses
the recorder's: its unauthenticated `GetSystemDateAndTime` to begin, then the `CurrentTime` of every
pull. That is the more correct answer anyway, because a recorder checks `Created` against its own
clock. The one this was written for reports a UTC five hours from the real one.

## When it goes wrong

If anything fails, the driver says why once and starts again 30 seconds later. If nothing answers
at all, every channel reports offline. A refused login shows the recorder's own SOAP fault text.

## Not done

- **PTZ.** Nothing in the first house it went into can move.
- **WS-Discovery.** You type the address.
- **Channel names from the recorder.** ONVIF has none worth reading. You name them when you add
  them.

## Build and test

```bash
cargo test
rustup target add wasm32-wasip1
cargo build --release --target wasm32-wasip1
```

To work against a local driver-sdk checkout, run `cargo test --config
'patch."https://github.com/junohouse/driver-sdk".driver-sdk.path="../../driver-sdk"'`.

`junodrv pack .` (from driver-sdk, `--features pack`) validates the manifest against the contracts
and builds the `.junodrv`. Push to `main` and CI does the same through `junohouse/driver-ci`.
