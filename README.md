# AJKVPN for iOS (Flutter)

Port of the Android client (`AJKVPN.zip`) to Flutter + a Network Extension whose VPN engine is written in **Go** (`gocore/`).
UI, 21 themes (Day, Night, AnajakVPN and 5 holiday themes), folders, subscriptions, settings, link format and the wire protocol match the Android app.

**Transports:** WebSocket · XHTTP · gRPC · UDP (rpanel) · AJKDNS (TXT / DNSKEY, custom resolver) · AJKDNS2 (TXT / DNSKEY) · SOCKS5, security none / TLS,
WS + HTTP proxy + payload. Locked links `ajk://L1.` and `ajk://L2.` (device key in the Keychain), congestion BBR/CUBIC request, DNS cache,
hourly subscription auto-update.

## Status: written, NOT compiled
This was produced on Linux without Xcode / Swift / Flutter, so nothing here has been built or run. Expect a few compile errors
(Swift concurrency / Network.framework details) on first build; they should be small. Test on a real device (Packet Tunnel does not run in the simulator).

## 1.4.30 - UDP server type (like Android 1.7.4; rpanel 0.7.12 or newer)
- **UDP** (Add server > Transport > UDP, or an `ajk://...?type=udp` link from rpanel): one encrypted UDP session carries everything. Lost packets
  hold up only their own connection; games and calls really travel as UDP and never wait behind a download. No settings.
- `gocore/udpsession.go` (reliability, BBR-like speed control, datagrams), `udpways.go` (another server port with every packet; learns what the
  network allows), `udplook.go` (looks like QUIC / RTP / DTLS / TURN only where unknown UDP is stopped), `udplink.go` (login, sockets).
  Port of Android's AjkUdp / UdpSession; the server side is rpanel's `src/ajk/udp*.rs`. Change all together.
- Any port range 1-65535. No answer for 3 s = log in anew. After Wi-Fi <-> mobile data open connections go on.
- Receive windows start at 512 KB and grow to 3 MB, 8 MB for all together (the extension has ~50 MB; Android uses more).
- Tested on Linux against the panel's real UDP code, also with `-race`, and on emulated mobile networks (`gocore/udp_e2e_test.go`, needs a
  server). Not yet on an iPhone.

## 1.4.29 - Day and Night themes (like Android 1.5.7 and the website)
- **Day**: sun, drifting clouds, hot-air balloons, birds, butterflies and petals over a flower field with sugar palms and a house on
  stilts (`Holiday.day`). **Night**: crescent moon, twinkling and shooting stars and fireflies over a lake with lit houses and a boat
  (`Holiday.moon`). First in Theme > "Special themes"; "Moving effects" and "Reduce Motion" stop their motion like the other scenes.
- Only the look changed; the Go core and the tunnel are the same.

## 1.4.28 - AjakTun, change the server without a gap, steady DNS types (like Android 1.5.4 - 1.5.6)
- **AjakTun** replaces hev-socks5-tunnel (C) and its local SOCKS5 server: the Go core reads and writes the utun device itself
  (`gocore/tundev.go`, `tcpflow.go`, `ring.go`, `netstack.go`). The design is that of Android's `libajaktun.so`, written in Go because an
  iOS extension has no .so files. SACK both ways, lost packets sent again after 120 ms, keepalives and window probes answered, large
  UDP in pieces, ping answered, QUIC and IPv6 refused at once, at most 8 MB of buffers for all connections together. When the device
  cannot be opened (and with WARP), packetFlow moves the packets through the same engine. `HevSocks5Tunnel.xcframework`, `build_hev_ios.sh`
  and `link_hev.rb` are gone.
- **Another server while connected** (`gocore/switch.go`): the VPN stays up. The new server is tested next to the old one, then takes over in one
  moment. Before, the VPN was stopped and started; apps connected outside of it in between and hung. A dead server ends the VPN with the
  error, like before. Other changed settings, WARP, or an extension that does not answer the app: stop and start as before.
  Control Center, the widget and Shortcuts start with the server chosen last (`switched.json` in the extension's folder). Their label keeps the
  name of the server the VPN was started with until it is switched off.
- **DNS / DNS2 / VDNS** (`gocore/udpports.go`): queries leave from 4 UDP ports in turn, each one replaced after 30 - 52 s or 8 MB. A port that
  gets far fewer answers than the others is being slowed down by the network: it is replaced within half a second, and the others earlier from
  then on (the limit is learned). Before, one long, busy UDP connection was slowed down for good; only airplane mode helped then.
- **VDNS**: the window follows the link (`vayPace`): on weak links the full window ran the queues over and nothing arrived for seconds. A dead VDNS
  server no longer holds up another one; tunnels left over from ping tests close after 15 s.
- Tests with a real network interface (`ajaktun_test.go`, `switch_test.go`; root): Linux here, a utun device in the GitHub build (a report only).

## 1.4.27 - faster connect, internet comes back by itself (like Android 1.5.2)
- **Fast connect**: the server address, the "Apple / chat on direct" test and the clock check of the last session are used at once
  and asked again behind the running VPN (`gocore/startmem.go`, file `start.json` in the extension's folder). Only the first
  connect waits for them. Same server as last time: the tunnel starts without reading the configuration again.
- **Recovery** (`gocore/netguard.go`): after a network change, or when nothing comes back for 6 s, the server is asked for a real
  answer until there is one, with new connections each time. Before, connections were cut once, at most every 3 s.
- `gocore/netconns.go`: a change also ends connects and TLS handshakes that are still running on the old network.
- One refused WebSocket (a CDN's 502) no longer switches the whole session to XHTTP: only when the server really answers XHTTP.
- A DNS tunnel that hangs while opening is replaced after 6 s; it blocked every lookup. The server's last address is used while
  the new network's DNS is not ready.
- Connections an app has left are closed after 30 s; the local SOCKS server survives an accept error; a connection that failed
  to open can no longer get into the pool (nil, crash).
- Import (clipboard, QR, link) and subscription updates keep the selected and the connected server.

## 1.4.26 - Smart connect (like Android 1.4.32)
- Settings > Smart connect, off until turned on. "Connect" (app, Control Center, widget, Shortcuts) tests the servers, 6 at a time,
  and takes the fastest one that works. The test is a web request through the server (`gocore/smart.go`), so a V2RAY server with
  an ended account does not pass. DNS / DNS2 / VDNS only when nothing else works, one at a time (memory).
- The app puts up to 30 servers into the VPN configuration; the extension chooses, so it also works while the app is closed.
- A server that stops working is replaced while the VPN stays up (`Engine.switchTo`: same interface, new tunnels). When no server
  answers, nothing is changed: then it is the phone's own internet.
- A server tapped while connected is used exactly as tapped (start option "exact").

## 1.4.25 - faster and steadier, games, one-tap connect, Control Center button (like Android 1.4.29 - 1.4.31)
- **V2RAY TCP / WS / HTTPUpgrade / plain XHTTP**: ready connections (3 s old at most: Xray closes a silent one after 4 s).
  On an 80 ms test link a new connection gets its first byte after 81 ms (was 160 - 330 ms). TLS sessions are resumed.
- **AJK HTTPUpgrade** works on iOS now ("not supported yet" before): `gocore/upgrade.go`.
- **Games**: AJK XHTTP uses 4 upload connections (121 -> 92 ms on the 80 ms link). A game's tunnel that breaks is replaced
  at once by the flow itself; a failed attempt is retried 3 times instead of once per packet. Unanswered data is given up
  after 8 s for games, 30 s for the rest (minutes before). hev `udp-new-timeout` 60 s.
- **Stable**: nothing is cut any more because of silence alone: the server is asked first (`stallWatch`). A network update cuts
  connections only when their address is really gone, and the last of several quick updates is no longer skipped.
- **MTU 1420**, TCP segments 1380, DNS answers up to 1392. WARP keeps 1280.
- HTTPS / SVCB lookups are answered "none" while QUIC is refused, so Safari goes to TCP at once.
- **One tap**: the VPN comes up at once and the server is checked behind it (`Prepare` / `Verify` in `gocore/engine.go`); a dead
  server ends it with the error. DNS / DNS2 / VDNS and WARP still wait for the server. Same server as last time: no
  configuration is written again.
- **Control Center button** (iOS 18), Home / Lock Screen widget (iOS 17), Shortcuts / Siri / Back Tap (iOS 16): new extension
  `ios_overlay/AjkWidget`, shared code in `ios_overlay/Shared`. Bundle id `<app>.Widget`: when signing, it needs a profile like
  the PacketTunnel one (Network Extensions). Settings > "Control Center button" explains how to add it.

## 1.4.24 - AnajakVPN and Water Festival themes (like Android)
- **AnajakVPN**: black sky with drifting stars (faster while connecting), glass cards, gold title, glossy power button
  (red = off, amber = connecting, green = on), night sheets, menu icons in their own colours, font Dangrek (Khmer + Latin,
  SIL OFL 1.1). All of it in `lib/ui/night.dart`; other themes keep their look and the system font.
- **Water Festival** (Bon Om Touk): Royal Palace at full moon, racing boats with paddling crews, lotus floats with candles,
  fireworks, paper lanterns (`Holiday.water` in `lib/holiday_art.dart`).
- Theme sheet: "Special themes".

## 1.4.23 - holiday themes (like Android)
- Theme > "Holiday themes": Christmas (snow, pines, cabin, lights), New Year (city, fireworks, the coming year in gold),
  Chinese New Year (pagodas, lucky clouds, sky lanterns, plum flowers), Khmer New Year (Angkor Wat, lotus pond, sugar
  palms, rumdul and champey flowers, flags). Each has its own colours and a living scene behind the main screen.
- `lib/holiday_art.dart` draws everything in code (no image files; port of Android's HolidayArt.kt): scene and garland once
  into images, only the moving things every frame. `lib/ui/holiday.dart` = backdrop + picker pictures. It stops in the
  background, with iOS "Reduce Motion", or with the new "Moving effects" switch off.
- Over an own wallpaper only the garland and the moving things are shown. `Palette.onGrad`: dark text on gold buttons.

- Codemagic: `codemagic.yaml` now builds and links hev-socks5-tunnel like the GitHub workflow (fixes "Undefined symbol:
  _hev_socks5_tunnel_main_from_str / _hev_socks5_tunnel_quit").

## 1.4.22 - wallpaper and Smart theme (like Android)
- Theme > Wallpaper: "Choose image" opens the photo picker (no photo permission on iOS 14+); Swift turns the picture
  upright, scales it to the screen and keeps it as a JPEG in Application Support (`WallpaperPicker` in QrBridge.swift,
  methods wallpaperPick / wallpaperLoad / wallpaperClear on the ajk/qr channel). Shown behind the whole app (center
  crop) with a dim layer in the theme's background colour ("Dim" 0 - 80 %, default 35 %). "Remove" brings back the
  plain background.
- "Smart" theme from the wallpaper's colours (same steps as Android's Wallpaper.kt, `lib/wallpaper.dart`): light / dark
  from the picture's brightness, background and cards tinted with its main colour, accents from its two strongest
  colours. Chosen at once with a new picture, listed first among the themes, gone with the wallpaper.
- With a wallpaper, cards, panels and sheets are 80 % opaque (`Wallpaper.see`).

## 1.4.21 - back to 1.4.18
- "Share VPN over Hotspot" (1.4.19 / 1.4.20) removed: the code is 1.4.18 again, with a higher version number so it
  installs over 1.4.20.

## 1.4.18 - hotspot: Include All / Local Networks off
- Include All Networks and Include Local Networks are now OFF by default, and an update from an older version turns them
  OFF once (lib/store.dart, `tunnel_opts_v2`). With them on, iOS carries the Personal Hotspot guests' traffic in this
  tunnel: an iPad / PC on the iPhone's hotspot showed "no internet" and its own VPN could not connect. Users can still turn
  them on again in Settings (then hotspot guests cannot run their own VPN).
- Older iOS: Include All Networks needs iOS 16.4, Include Local Networks iOS 14.2. Below that the switch is always OFF,
  greyed out with "Needs iOS 16.4 / 14.2 or newer", and is never sent ON to the tunnel (AppStore.canIncludeAll / canIncludeLocal).

## 1.4.17 - Cloudflare WARP, DNS / DNS2 / VDNS stay fast on long connections
- Settings > "Cloudflare WARP" (off at first, like the Android app): phone -> your server -> Cloudflare WARP, websites see a
  Cloudflare IP. The device's packets go into WireGuard in the Go core (gocore/warp.go) through packetFlow (no hev);
  WireGuard's UDP goes through the AJK server. Tunnel address = WARP's own, MTU 1280, DNS 1.1.1.1 / 1.0.0.1, QUIC refused
  with ICMP so apps use TCP at once. The free WARP device is signed up on first use through the server and saved in the
  extension's Application Support folder. Tested against an independent WireGuard responder (handshake, MAC1, WARP's
  client id, transport both ways, DNS check).
- VDNS: query credits lost with dropped answers are refilled while data moves (max ~16 extra queries/s), idle poll
  back-off ceiling 10 s -> 2 s. Before, VDNS got slower the longer it stayed connected (gocore/vaydns.go).
- DNS / DNS2: a silent session is replaced after 90 s (was 300 s); a wrapped poll id no longer keeps expired polls counted
  as in flight (gocore/dnsstream.go).

## 1.4.16 - hotspot guests can run their own VPN
- With Include All Networks ON, the Personal Hotspot guests (a PC, another iPhone) are carried by this phone's tunnel. A guest
  running its own AJKVPN to the SAME server then had to reach the server through the server itself: many VPS cannot connect
  to their own public address, and DNS to the server's own port 53 is handed to a normal resolver. Every server type hung on
  "connecting". Now the VPN server's addresses always go direct: excluded routes (PacketTunnelProvider) and the Go core
  (gocore/appledirect.go `pinned`, gocore/engine.go `serverAddrs`). Public resolvers (8.8.8.8, 1.1.1.1 ...) are never pinned.
- DNS: only DNS sent to the VPN's own DNS servers (and 10.233.0.1) is answered by the DNS proxy. DNS to any other address
  (a guest's AJKDNS2 / VDNS tunnel to another VPS) is relayed untouched like other UDP (gocore/netstack.go `setDNSServers`).

## Unreleased - same compact UI on every iPhone (like the Android update)
- Small screens, Display Zoom and "Larger Text": the app is laid out at least 360 points wide and text is limited to the
  normal size, on every screen, sheet, menu and dialog (lib/ui/ui_scale.dart). Other iPhones keep their size.
- Icon colours as on Android: header, folder chip and long-press menu icons use the theme's accent, the trash icon on a card is grey.
- Server cards are all the same height with a one-line name. Buttons, status, theme names and HWID shrink to fit.
- Edit server: wider Network picker. "Add servers": the list scrolls, Cancel / Move stay visible.

## 1.4.14 - V2RAY XHTTP TLS / gRPC on mobile data
- Two HTTP/2 connections are kept ready (gocore/h2pool.go): a new app or game connection skips the TCP and TLS round trips.
- XHTTP: small packets carry 100-160 bytes of padding instead of 100-1000 and up to 64 may be on the way (was 16).
- A connection the mobile network dropped silently is found with one PING after 6 s without any answer and closed ~6 s later.

## 1.4.13 - notifications like Happ / V2Box, steadier game ping
- **Apple / chat "on direct" is tested** at connect and on every network change (gocore/directcheck.go). Where the
  phone's own internet cannot reach Apple push or Telegram / WhatsApp (zero-data plans, blocked networks) they go through
  the tunnel; before, they were always sent around it and notifications never came.
- **Quiet connections stay open**: V2RAY gRPC / XHTTP tunnels were cut after 30 / 60 s without data and hev closed any
  connection after 5 min. Push, chat and game lobby connections are quiet for longer.
- **Games**: game / voice sockets use iOS's low-delay service class (Wi-Fi voice queue), datagrams older than 400 ms are
  dropped after a stall instead of delaying new ones, and fewer spare connections are opened while a game runs.
- **Memory**: at most 200 sessions x 48 KB in hev and 32 MB for the Go heap, so iOS does not stop the extension.

## 1.4.6 - ping while connected on DNS / DNS2 / VDNS no longer drops the VPN
- "Test latency" while connected opened a whole second DNS tunnel per server inside the VPN extension (up to 8 at a
  time). Next to the running tunnel that went over the extension's ~50 MB: iOS killed it, the VPN dropped and every
  server showed "Timeout".
- While connected, DNS / DNS2 / VDNS servers now get a light test (gocore/pingtunnel.go): 3 single queries in the
  transport's own format, the best round trip of an answer from the tunnel server itself. No session, no goroutines.
  A resolver's SERVFAIL / REFUSED shows as an error. Other server types: the normal test, 2 at a time, memory freed.
- The app sends at most 2 tests at a time while connected (8 when not connected).

## 1.4.5 - ping while connected
- On some iPhones every server showed "Timeout" while connected (and ↓ / ↑ stayed at 0 B): the test runs inside the VPN
  extension and its reply never reached the app. Now, when no reply comes in time, the app runs the test itself
  (through the tunnel); when the extension answers with an error, the app also tries once itself. After 2 missed replies it stops asking the extension for that session: ping goes straight
  to the app, the counters to the VPN interface. A new connect tries the extension again.

## 1.4.4 - traffic counters (↓ / ↑) fixed
- The ↓ / ↑ bytes on the home screen stayed at 0 on some iPhones: the extension's reply to the app's stats request
  was missing. The app now waits at most 0.8 s for it and otherwise reads the VPN interface's own byte counters
  (utun with 10.233.0.2, getifaddrs), so the numbers always move while connected.

## 1.4.3 - BBR v2 / BBR v3, compact picker (like Android 1.4.6)
- Settings > Congestion control: Default, BBR, **BBR v2** (stability and congestion handling), **BBR v3** (high speed,
  lower latency), CUBIC. Sent to the server in the command (3 = BBR v2, 4 = BBR v3); rpanel 0.3.11+ applies it to the
  phone's connection when its kernel has the algorithm, else BBR. Older servers use their default.
- The choice is one row (current algorithm in an accent pill with a chevron, its description under the title); tap it
  for a small themed picker with a description per option and a check on the current one.

## 1.4.2 - name AJKVPN
- The app is called **AJKVPN** everywhere (was ANAJAK VPN): home screen name, the VPN entry in iOS Settings > VPN
  (renamed at the next connect), the tunnel extension, About, camera / photo permission texts, and the build
  artifact `AJKVPN-unsigned-ipa` (`AJKVPN-unsigned.ipa`).

## 1.4.1 - notifications while connected, no mux / QUIC
- Push notifications (Telegram, Messenger, ...) arrive while the VPN is on, also after the app is closed: "Include All
  Networks" is now OFF on every iOS version. With it ON, many iPhones sent Apple's push connection into the tunnel
  despite excludeAPNs, and notifications stopped. Apple push (17.0.0.0/8 + Apple IPv6) and cellular services stay on
  the real network through the tunnel's excluded routes.
- Mux (XTCP / XUDP) and "QUIC through tunnel" removed from Settings, like the Android app: every app connection gets
  its own tunnel, QUIC is refused so apps use TCP.
- Automatic recovery: besides the network path watch, the Go core rebuilds the tunnels when nothing came back for
  15 s while apps only trickled out retries (a dead path iOS did not report). A real upload is never cut.

## 1.4.0 - VPN core moved from Swift to Go (more iPhones supported)
The whole engine that was `ios_overlay/Core/*.swift` (about 7 400 lines) is now the Go package `gocore/` (package `ajkcore`),
built with `gomobile bind` into `Ajkcore.xcframework` and linked into the app (ping) and the PacketTunnel extension (the VPN).
Wire format, links, settings and the Flutter UI are unchanged; every transport was ported: AJK over WebSocket / XHTTP / gRPC,
AJK-MUX (XTCP / XUDP, game tunnel), AJKDNS / AJKDNS2, VDNS (KCP + Noise + smux over UDP / DoT / DoH), SOCKS5, V2RAY
VLESS / VMess over tcp / ws / httpupgrade / grpc / xhttp with XUDP, HTTP proxy + payload injector, the userspace TCP/IP stack,
the DNS proxy (cache, hedging, self-healing), clock fix and server-name resolver (DoH fallback).

Why it supports more iPhones:
* **Minimum iOS is now 13.0** (was 16.0): iPhone 6s / 6s Plus / SE (1st) / 7 / 7 Plus and every newer iPhone, and iPhones that
  stayed on iOS 13 / 14 / 15. The Swift core needed iOS 16 APIs; Go does not. iOS 13 gets a classic photo picker for QR images,
  iOS 13 - 14.1 skip the tunnel options that do not exist there.
* **Same behaviour on every iOS version**: sockets are plain BSD sockets and TLS is Go's own, so iOS 26 / 27 changes in
  Network.framework (post-quantum ClientHello split over two packets, L4S / AccECN marks) cannot break the connection.
  The TLS ClientHello leaves out X25519MLKEM768 and fits one packet with TLS 1.3 (no TLS 1.2 fallback needed).
* **Memory**: the Go heap is capped (36 MB soft limit, GC tuned) to stay under the extension's ~50 MB.
* Packets cross Swift <-> Go in batches (one call per read burst, one `writePackets` per output burst).

Go API used from Swift (`import Ajkcore`): `AjkcoreNewEngine(configJson, packetWriter)`, `engine.connect()` (end-to-end check),
`engine.start()`, `engine.inputPackets(batch)`, `engine.networkChanged()`, `engine.checkNow()`, `engine.stats()`, `engine.stop()`,
`AjkcorePing(profileJson, timeoutMs, deviceId, deviceName, &ms, &error)`. See `gocore/engine.go`.

Tests (`cd gocore && go test ./...`): BLAKE2s vectors, KCP under 10 % loss, Noise NK handshake, payload injector,
config defaults, AJK over WebSocket with and without mux against a local fake server, VLESS, the TCP/IP stack (handshake,
data, checksums, FIN) and the DNS proxy (cache, AAAA), AJKDNS against an echo DNS server, the public engine API.
Not testable without a Mac: the Swift glue and the Xcode build (GitHub Actions builds it).

## Build
Requirements: macOS, Xcode 15+, Flutter 3.22+, **Go 1.22+**, a paid Apple Developer account with the
**Network Extensions → Packet Tunnel** capability.

```sh
flutter create --platforms=ios --org com.ajkvpn --project-name ajkvpn .   # generates ios/Runner.xcodeproj
cp -R ios_overlay/* ios/                                                   # extension, bridges, AppDelegate, tools
cd ios && sh tools/build_gocore.sh                                         # gocore/ -> ios/Frameworks/Ajkcore.xcframework
cd .. && flutter pub get && cd ios
ruby tools/setup_ios.rb && sh tools/patch_info_plist.sh && cd ..           # adds PacketTunnel, links the Go core, iOS 13.0
open ios/Runner.xcworkspace
```
An existing `ios/` project made for the old Swift core is migrated by running `tools/setup_ios.rb` again
(Core files removed from both targets, `Ajkcore.xcframework` linked, `-lresolv` added).
The Runner asset catalog uses `assets/logo.png` for the iOS app icon and launch image; the plist patch sets the display name to **AJKVPN**.
In Xcode: pick your **Team** for both targets (Runner, PacketTunnel), check the bundle ids (`<id>` and `<id>.PacketTunnel`), enable
Network Extensions (Packet Tunnel) for both App IDs, then Run on a device. `setup_ios.rb` adds the extension target, compiles
links `Ajkcore.xcframework` into both targets (the app uses it for latency tests), embeds the extension and sets iOS 13 as minimum.

## GitHub cloud build (no Mac needed)
`.github/workflows/ios-build.yml` builds an unsigned IPA on a GitHub macOS runner.
Push to `main` (or Actions -> *iOS build* -> *Run workflow*), then download the artifact **AJKVPN-unsigned-ipa** and sign/install it
with 3uTools, Sideloadly or AltStore. Tick *release* when running manually to also attach the IPA to a GitHub Release.

## Mobile data fix
* A connection in `waiting` state is no longer treated as failed (mobile data flaps through it); a deadline decides instead.
* First probe is retried once (radio wake-up), warm sockets are rebuilt when the device switches Wi-Fi <-> mobile data.
* Server name is resolved by the app (`HostResolver`: system lookup, then DNS-over-HTTPS to 1.1.1.1 / 8.8.8.8 by IP), fixing `Network error (96)` on 5G.
* AAAA queries are answered locally (tunnel is IPv4-only), IPv4 DNS is always set (carrier DNS is often IPv6-only), MTU 1400.

## Long-session speed + stability fix (same as Android 1.2.1)
Swift port of the Android fixes; wire format, links and UI are unchanged.
* **DNS 1 / DNS 2 tunnels self-heal** (`DnsProxy.swift`): a tiny probe query detects a silently dead tunnel in ~1-2 s and rebuilds it; a lookup with no
  answer is retried once; a slow resolver is **hedged to the other one** (DNS 1 slow -> DNS 2 is asked too, first answer wins, shown as coming from DNS 1);
  an idle tunnel sends a keepalive every 25 s.
* **Network switch** (`PacketTunnelProvider.networkChanged`, `NetStack.networkChanged`, `AjkClient.resetPool`): on Wi-Fi <-> mobile data the DNS tunnels,
  warm sockets and cached server address are rebuilt and stuck app connections are reset so apps reconnect at once (at most once per 10 s).
* **WS + XHTTP warm connections stay warm** (`AjkClient.swift`): a keeper replaces pooled connections before they expire while the VPN is in use
  (WS: 3 ready connections, XHTTP: 2, 9 s TTL). **XHTTP now has a warm pool** too (it had none).
* **Server address** (`HostResolver.swift`): an expired cache entry is answered at once and refreshed in the background instead of blocking a connection.
* **XHTTP**: uplink read timeout 60 s -> 20 s.
* **AJKDNS / AJKDNS2 transport** (`DnsStream.swift`): gentler start (window 48 -> 24, burst 48 -> 32), jitter-tolerant timers (RTO min 100 -> 200 ms,
  tail-loss probe 2 x RTT + 4 x variance), quicker loss reaction, a chunk at the retry limit is only fatal after 20 s of silence, idle polling backs off.
* Default DNS is now `8.8.8.8` + `1.1.1.1` (two independent providers; existing settings are kept).
* New logo: app icon (all sizes, opaque as iOS requires), launch image, in-app logo, web icons.

## gRPC + XHTTP (ported from Android)
* `Core/H2.swift` minimal HTTP/2 client (`H2Conn`) + flow-controlled read buffer (`StreamInbox`); 1 MB receive window, credit returned when the app reads.
* `Core/GrpcStream.swift` (Android `GrpcStream.java`): Xray "gun" over h2 (TLS ALPN) or h2c. Used by AJK type `grpc` and V2RAY net `grpc`.
* `Core/V2XhttpStream.swift` (Android `V2XhttpStream.java`): V2RAY net `xhttp` / `splithttp`; TLS = h2 packet-up (GET down, POST packets up), plain = HTTP/1.1 stream-one.
* `TcpConn` got ALPN (`TLSSpec.alpn`, `Transport.connectH2`). New files are picked up by `setup_ios.rb` automatically.
* Still not built (no Swift toolchain here). Not ported: `httpupgrade` for the AJK type, `vless://` / `vmess://` import.

## Same as Android 1.3.0: mux, VDNS, network recovery, real ping, quick subscription import
Needs the updated AJK-VPN server for mux and the VDNS stream limit (older servers keep working the old way).
* **Subscription import like Android** (`lib/ui/sheets.dart`, `Subs.quickAdd`): no name field and no confirm. Paste / type the URL ->
  Import; the folder is named by the provider (`Profile-Title` header of the subscription URL), else "Subscription". A self-signed
  https panel is trusted automatically (certificate pinned on first use). A URL from the clipboard or a panel deep link imports at once.
* **Mux (XTCP / XUDP), new** (`Core/Mux.swift`): Settings > Mux (on) and Mux tunnels (2 / 4 / 8, default 4). App connections and UDP
  (DNS, games, calls, QUIC) open as streams inside a few warm tunnels: zero handshakes per connection, 1 MB flow-control window per stream,
  load spread over several tunnels, ping after 3 s idle, a tunnel silent for 8 s (25 s on dns / dns2) is killed so every stream on it fails
  at once and apps reconnect. ws / xhttp / grpc / dns / dns2. Older servers are detected (2 refusals) and get one tunnel per connection.
* **QUIC through tunnel, new** (Settings, off): UDP 443 is carried instead of dropped. Off = apps use TCP (usually faster over a TCP tunnel).
* **VDNS (VayDNS) on iOS, new** (`Core/VayDns.swift`): Swift port of the Android client (DNS UDP / DoT / DoH -> KCP -> Noise NK -> smux,
  BLAKE2s + CryptoKit X25519 / ChaChaPoly), including the Android fixes: a watchdog closes a tunnel that hears nothing for 20 s (before,
  a dead path blocked the writers forever and the VPN had to be reconnected), 2048 streams per tunnel with a 3 s wait for a free slot,
  and a busy / failing stream never tears down a working tunnel. The link needs `pubkey` (now sent to the extension).
* **Network change recovery** (`PacketTunnelProvider.watchNetwork`): also detects the same interface getting another IPv4 address
  (mobile data re-attach, 4G <-> 5G) and the network coming back after airplane mode; checked on every path update and every 5 s.
  Then mux tunnels, VDNS, warm sockets and the server address cache are rebuilt and app connections reset. Debounce 10 s -> 3 s.
* **Real ping** (`AjkClient.latency`): after an end-to-end check, ONE round trip on the open connection is shown (mux PING / PONG; older
  servers: best of 3 TCP connects), like a speed test. Before, the whole setup (4-6 round trips) was timed and halved: 50 ms showed
  200-300 ms. The "50 %" scale is gone.
* **Ping "Timeout" while connected (VDNS)**: with Include All Networks the app's own test went INTO the tunnel, and UDP 53 to a VDNS
  server landed in the DNS proxy. While connected the test now runs inside the extension (`handleAppMessage` "ping"), on the real network
  and over the connected VDNS server's open tunnel; the connected server gets one retry after 1.5 s before "Timeout".
* Not built here (no Xcode / Swift / Flutter on Linux): expect a few small compile fixes on first build, as before.

## Gaming stability fix (1.3.1)
Games (Mobile Legends, PUBG, Free Fire ...) showed "reconnecting" / lag spikes while connected:
* **Game UDP gets its own mux tunnel** (`AjkClient.gameMux`). On the shared tunnels a download in another app sat in
  front of every game packet. DNS (53) and QUIC (443) stay on the shared tunnels.
* **Short network drops no longer cut every connection** (`PacketTunnelProvider.checkPath`). Same network and address
  back within 20 s (5G handover, weak signal): the tunnels are pinged and only a dead one is replaced. Another network,
  another address or a longer drop still resets everything.
* **Smaller mux window** (WIN frame, 512 KB per stream instead of 1 MB) so the network extension stays far from its
  ~50 MB limit while games download updates. Old servers ignore the frame.
* UDP flows stay 150 s idle (was 60 s: a quiet lobby got a new source port = "new client" for the game server); when the
  128-flow table is full the least recently used flow is closed instead of dropping the new game flow.
* **Server 1.3.1 needed for the full fix:** mux frames to the phone now use two lanes; game datagrams, connect answers
  and the first 128 KB of every connection always go first, downloads after. Before, one 8 MB queue delayed game packets
  by seconds and dropped them when full.

## V2RAY gaming fix: XUDP (full cone) like V2Box / Xray (1.3.1)
* Game UDP over V2RAY (VLESS / VMess) now uses **XUDP**, what Xray based apps (V2Box, v2rayNG) use: one connection per app
  UDP socket (`ConeFlow`, `XudpConn`), datagrams to any destination, answers tagged with their source. The server sends
  everything from ONE UDP port, and the 8-byte global id lets an Xray server keep that port when the connection is re-made.
  Before, every destination got its own VLESS UDP connection = another source port per game server and after every
  reconnect, which games see as a new player.
* DNS (53) and QUIC (443) stay per destination, like Xray. Works with Xray / sing-box servers and the AJK Rust server
  (`vless_xudp`). A server that closes XUDP connections without answering (old v2fly) is detected after 3 tries and the
  app goes back to the old per-destination UDP for that connection.
* VMess: the 16-bit chunk counter now wraps like v2ray / Xray; before the connection was closed after 65 535 chunks
  (one per UDP packet = a long match lost its connection).

## Layout
```
lib/            Flutter: profile.dart (links), store.dart (state + subscriptions), theme.dart, ui/
gocore/         Go VPN engine (package ajkcore): engine.go (API), client.go, channel.go, mux.go, ws.go, xhttp.go, grpc.go, h2.go,
                v2ray.go, v2xhttp.go, dnsstream.go (DNS + DNS2), vaydns.go (VDNS), socks5.go, netstack.go, tcpflow.go,
                dnsproxy.go, resolver.go, clock.go, injector.go, core_test.go
ios_overlay/PacketTunnel/PacketTunnelProvider.swift   utun <-> Go engine, tunnel settings, network watch
ios_overlay/Runner/ AppDelegate + VpnBridge (VPN control, ping via Go, L1 / L2 crypto) + QrBridge
ios_overlay/tools/  build_gocore.sh (gomobile), setup_ios.rb (Xcode targets), patch_info_plist.sh
docs/sub.php    example subscription script (unchanged)
```

## Differences from Android (iOS limits)
* VPN permission is the system dialog on first connect; no foreground notification / speed in notification.
* Network extension memory is ~50 MB: max 300 flows, 64 KB buffer per flow (Android: 600 / 128 KB).
* Own tunnel sockets bypass the VPN automatically (no `addDisallowedApplication`).
* No signature check (`Integrity.kt`) and no build-time lock key; set `Profile.lockSeed / lockAad` in `lib/profile.dart` for your own L1 key.
* Telegram / website links in About are empty: set them in `AboutSheet(telegram:, website:)`.
* Latency is the real round trip (same as Android 1.3.0).
* Clipboard banner uses `Clipboard.hasStrings()` first; iOS 16+ may still ask "Allow paste".

## Synced with Android build 1836bc55

Ported to Flutter/Swift: animated header logo (9 WebP frames, foreground only, still frame when animations are off) and the angry
logo on VPN error; subscription containers in the All list (name, "SUB · n servers", expiry, Update button, collapse arrow, soft panel,
SUB badge); the Update bar inside an open subscription folder; new servers/subscriptions inserted on top; encrypted-subscription
servers cannot be deleted; `ErrText.clean` for all user-visible errors; vless:// and vmess:// import; https-only subscriptions
(2 MB limit, `ajk://sub?url=` deep link); `Profile.hostHeader`; scroll glide/fade; updated `subscription_docs.txt` and `docs/sub.php`.

Not ported (Android-only, no iOS equivalent): ProtectedGet / via-tunnel download routes, foreign-VPN handling (RealNet),
foreign-VPN ping fallback, multi-network routes. On iOS the app's own traffic already uses the tunnel when it is up.

None of this was compiled or run (no Flutter/Swift toolchain was available): build and test on a Mac before release.

## Tunnel options (fixed, not in Settings)
Include All Networks: **ON on iOS 16.4+** (with `excludeAPNs` + `excludeCellularServices`, so notifications arrive), **OFF on iOS 16.0-16.3** (no excludeAPNs there; Apple's routes are excluded instead).
Outside the tunnel: **APNs** and **cellular services** (`excludeAPNs = true`, `excludeCellularServices = true`, iOS 16.4+). The tunnel also
excludes Apple's push networks (17.0.0.0/8, 2620:149::/32, 2403:300::/32). Push notifications (Telegram, Messenger, YouTube, TikTok,
Facebook, ...) use Apple's APNs connection, which must stay direct to arrive while the VPN is connected.

## 1.3.2 - "timeout on some iPhones" fixes (AJK, V2RAY, DNS, DNS2, VDNS)
* **Device clock**: AJK and VMess logins carry the time and the server refuses more than 2 minutes off - silently, so it looked
  like a timeout on iPhones with Date & Time set by hand. The real time is now read from HTTP Date headers (plain port 80, so a wrong
  clock cannot break the check) and the login uses it. If it cannot be read, the error says how to turn on automatic time.
* **Include All Networks by iOS version**: ON on iOS 16.4+ (push + calls excluded: notifications keep working), OFF on
  iOS 16.0-16.3, where ON pulled push / cellular services into the tunnel ("connected" with apps timing out, no notifications).
  Apple's IPv6 range 2a01:b740::/32 added to the direct routes.
* **IPv6-only mobile data (NAT64)**: the VDNS UDP socket tries IPv4 then the synthesized IPv6 address; server names with no IPv4
  (or IPv6-only lookups) fall back to any address family.
* **DNS / DNS2 by name**: the resolver / server name is looked up with the app's own resolver (cache + DNS-over-HTTPS), not the
  system lookup that can loop into the tunnel's own DNS.
* **Connect check**: the second try asks the server for www.google.com:443 instead of 1.1.1.1 again (VPS that cannot reach
  1.1.1.1); DNS / DNS2 / VDNS get 15-20 s for the first login.
* **Ping**: DNS tunnels get 15 s, and the clock fix applies to the ping too.

## 1.3.3 - iOS 26 / 27 "timeout" (works on older iPhones, Android and V2Box)
* iOS 26+ sends a post-quantum TLS 1.3 ClientHello (~1.8 KB, two TCP packets). Carrier filters that read the SNI from the first
  packet only (zero-rated "free host" plans, DPI) drop it and the handshake hangs. On iOS 26+ TLS connections now use TLS 1.2
  (no key share: one-packet ClientHello). A server that refuses TLS 1.2 is retried with TLS 1.3 once and remembered.

## 1.3.4 - iOS 26 / 27: plain WS / HTTP servers timing out too
* TCP connections turn ECN off (`disableECN`). iOS 26+ enables L4S / Accurate ECN for Network.framework connections; carrier
  middleboxes on zero-rated CDN paths drop the marked SYN / packets, so even a plain `ws` server on port 80 hung at
  "Handshaking" on new iPhones while older iPhones, Android and V2Box worked.
