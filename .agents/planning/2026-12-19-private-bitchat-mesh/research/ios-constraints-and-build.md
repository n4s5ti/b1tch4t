# Research: iOS Constraints and Build Path

Sources are web pages read on 2026-12-19 unless marked "source read", which means this fork at commit `b0229c2`; the files cited here are unchanged between that commit and upstream `465d963`. Several web pages were served as stored copies; where the copy date is known it is given.

## Summary

- A backgrounded iPhone cannot be discovered by a Linux scanner. Linux nodes have to advertise and the iPhone has to scan.
- Both phones meet the app's iOS 17 floor. The one report of broken background scanning concerns different hardware.
- Xcode 27 does not run on Intel Macs. Building the fork needs an Apple silicon Mac, a hosted macOS runner, or a non-Xcode route.
- xtool is not a drop-in answer for this repository, because it builds Swift packages and this app is built from Xcode targets.

## Background Bluetooth behaviour

Apple's Core Bluetooth documentation, as quoted by Apple engineers on the developer forums, says that while an app is in the background its local name is not advertised and all service UUIDs go to an "overflow" area that only an iOS device explicitly scanning for them can discover. A non-Apple central cannot decode that area.

The bitchat project's own analysis says the same in more detail (`docs/SERVICE-UUID-DETECTABILITY.md`, source read): backgrounded, the UUID "is not transmitted at all" and is re-encoded as Apple manufacturer data with a bitmask.

Background scanning works only when the scan names specific service UUIDs. The app already scans that way (`BLERadioController.swift:126`, source read).

```mermaid
sequenceDiagram
    participant L as Linux node (peripheral + central)
    participant P as iPhone, backgrounded
    Note over P: Advert carries no readable service UUID
    L--xP: Scan for service UUID finds nothing
    L->>L: Advertise private service UUID
    P->>L: Background scan matches UUID, connects as central
    P->>L: Subscribe, exchange announces
    Note over L,P: Link is up without the phone being foregrounded
```

Design consequence: every Linux node runs the peripheral role and advertises continuously. An iPhone kept in the foreground advertises normally and is discoverable by Linux.

## The two phones

| Device | Reported OS | Notes |
|---|---|---|
| iPhone XR | ".6.2", read as iOS 18.6.2 (unconfirmed) | Meets the iOS 17 floor (source read: `Configs/Release.xcconfig`). |
| iPhone 16e | iOS 27.3, "I think" | iOS 27.3 was reported as released in December 2026. Apple's update page showed 27.2.1 dated 9 November 2026 when read. |

One developer report on the Apple forums describes background scanning stopping entirely on iPhone 17 hardware (Apple N1 wireless chip) under iOS 26. iFixit's chip identification of the iPhone 16e lists a USI Wi-Fi and Bluetooth module instead, and Apple's specifications list Bluetooth 5.3 for it. The hardware half of that report therefore does not apply to the 16e. The report could not separate chip from OS, and the 16e is on a newer OS than it covered, so background scanning is tested early in the plan.

## Building the fork

| Fact | Source |
|---|---|
| Xcode 27 requires macOS Tahoe 26.6 or later and an Apple silicon Mac, and debugs devices on iOS 17 or later | Xcode 27 release notes as quoted in secondary write-ups |
| The app is built from `bitchat.xcodeproj` with two extensions and a prebuilt Tor xcframework | source read |
| `Package.swift` says "the SwiftPM build only runs tests" and excludes Info.plist, entitlements and assets | source read |
| xtool describes itself as building "a SwiftPM package into an iOS app", plus signing and installing | xtool README, stored copy dated 2026-10-21 |
| The xtool README does not mention Xcode projects, app extensions, entitlements or xcframeworks | same |
| omarchy-apple-dev wraps xtool for Omarchy and needs an `Xcode.xip` download for the iOS SDK | korben.info article |
| That article's author notes Apple's licence restricts the SDKs to Apple hardware | same |
| Free Apple ID: installs work, limited to 3 apps per device, profiles expire after 7 days | same |

Reading: xtool cannot build this app as it stands. Making it do so means restructuring the app into a Swift package with resources and extensions, which is unverified work with an unknown end. Whether xtool's `install` subcommand can install an `.ipa` that was built and signed elsewhere is plausible from its command list and was **not tested**.

```mermaid
flowchart LR
    Fork[Fork repo<br/>private-mesh branch] --> CI[Hosted macOS runner<br/>xcodebuild archive + export]
    CI --> IPA[Signed .ipa artifact]
    IPA --> Linux[Omarchy host]
    Linux -->|USB install| XR[iPhone XR]
    Linux -->|USB install| E16[iPhone 16e]
```

## Signing and entitlements

`bitchat/bitchat.entitlements` (source read) requests `aps-environment`, associated domains for `bitchat.free`, push-to-talk, time-sensitive notifications, an app group and three keychain access groups.

Not verified today, stated from general knowledge of Apple's rules: a personal (free) team cannot use the push notification or associated-domains capabilities. If that holds, the fork will not sign under a free Apple ID until those entitlements are removed. A closed mesh with internet transports off has no use for push or universal links, so the private profile removes them in either case.

## Open items

- Whether a hosted macOS runner with Xcode 27 is available on the plan in use.
- Whether a free Apple ID can sign the stripped-down fork.
- Whether iOS background scanning behaves on the 16e under iOS 27.
- Whether advertised services survive app suspension and restoration on both phones with the private UUID.

## References

- Apple forum, background advertising and the overflow area: https://developer.apple.com/forums/thread/814450
- Apple forum, non-iOS central and a backgrounded iOS peripheral: https://developer.apple.com/forums/thread/837516
- Apple forum, scanning on iPhone 17: https://developer.apple.com/forums/thread/815922
- `CBAdvertisementDataOverflowServiceUUIDsKey`: https://developer.apple.com/documentation/corebluetooth/cbadvertisementdataoverflowserviceuuidskey
- iPhone 16e chip ID: https://www.ifixit.com/Guide/iphone-16e-chip-id/182268
- iPhone 16e specifications: https://support.apple.com/122208
- About iOS 27 updates: https://support.apple.com/en-us/149076
- Xcode 27 requirements write-up: https://blakecrosley.com/blog/xcode-27-release
- xtool: https://github.com/xtool-org/xtool
- omarchy-apple-dev article: https://korben.info/en/iphone-dev-without-mac-omarchy.html
