# Drone Network Security

Findings from a group of 4 university students from MacEwan. Investigated the security behind consumer drones' wireless communication technology. Scripts are not included, only pseudo-code for clarity.

> **CMPT 480 AS01 — Computer Network Security**
> Authors: Aadam Stalker, Abdullah Elhuseyin, Adam Saulat, Fortune Nzobigeza
> Course Instructor: Dr. Calin Anton

---

## Introduction

The consumer drone market was valued at roughly 5.89 billion USD in 2025 and is projected to reach 15.65 billion by 2034 (Fortune Business Insights, 2025). Given the high growth rate of consumer grade drones, it's worth investigating the security behind their wireless communication technology. Our team chose to specifically target the class of drones using Wi-Fi as their means of communication due to their cheaper price, popularity, and simple experience.

Wi-Fi drones are essentially a flying network. A compromised drone is not just a data-privacy concern with regards to the images and videos you took. A malicious actor who gains control now commands a physical object with rotors spinning at tens of thousands of rpm, capable of causing serious injury or property damage.

**Problem:** Wi-Fi drones are essentially a flying network. How secure is this network, and what could an attacker realistically exploit?

## Objectives

- Map the attack surface (i.e. ports, IPs, protocol)
- Assess the drone's security posture
- Reverse engineer the protocol
- Exploit the found vulnerabilities

## Background & Drone

Our group chose the **LYHFPV M22** drone from Amazon. The drone features foldable arms, a camera for both pictures and video, and most importantly Wi-Fi for communication. We used two different apps that both supported the drone: Fly Plus, and LYHFPV Pro. The drone was valued at $60 CAD when purchased on Amazon making it a great candidate for our research.

The M22 acted as an access point (AP), used DHCP, and sent both control commands as well as video/camera data over this network.

- The network sends commands over **UDP** from port 5000 (app side) to port **50000** (drone side).
- For video, the drone creates a **TCP** session from an ephemeral port client side, to port **7060** on the drone.

The network has no password, meaning it is open for anyone to join, and uses no encryption for the video or command feeds.

## Threat Model

The threat model assumes that a potential attacker is within the wireless communication range of the drone and has access to basic networking tools like Wireshark or nmap and a Wi-Fi-enabled device; once the attacker gains access to the network, they pose a threat to the functionality and operation of the drone. The primary assets requiring protection are the drone's control commands, video feed, and communication with the legitimate user, which could potentially expose personal information such as location, device type, and other user-related data. Due to the lack of encryption and authentication, potential threats include video interception, deauthentication, video manipulation, and unauthorized control.

---

## Methodology

### Reconnaissance

We began our reconnaissance by test flying the drone and examining its network configuration. We discovered that the drone operated as an unsecured wireless access point, requiring no password to connect. Using Wireshark and PCAPDroid, we recorded initial packet captures (PCAPs) during normal operation to understand how the drone communicated with the controller. From these captures, we identified the IP addresses, ports, and communication protocols used by the drone. Flight commands were transmitted over UDP, while video data was transmitted over TCP, with neither being encrypted.

To better understand the control protocol, we recorded separate packet captures for individual flight controls. By comparing these captures, we identified patterns and differences in the payloads, allowing us to determine the purpose of various fields within the control packets. Further examination of the video traffic revealed that the camera feed consisted of individual JPEG images.

- UDP stream sent from port `5000` (app) to `192.168.0.1` on port `50000` (drone) with control data
- TCP packet sent to `192.168.0.1` on port `7060` with the video stream

The last piece of recon we attempted was to write a simple script using Python's Socket library to connect to the drone as a client, and issue a takeoff command.

```
fun buildFrame(roll, pitch, thr, yaw, flags):
    f ← [0x66, 0x14, roll, pitch, thr, yaw, flags, 0x08] + [0x00]×10
    return f + [xor(f[2..17]), 0x99]

sock ← udpSocket(srcPort = 5000)
frame ← buildFrame(0x80, 0x80, 0x80, 0x80, 0x00)

background loop every 40 ms:
    send(sock, 192.168.0.1:50000, frame)

frame.thr ← 0xFF ; wait 1 s          // throttle to MAX
frame.thr ← 0x80                     // throttle to center
frame.flags ← 0x01 ; wait 250 ms     // set the takeoff bit
frame.flags ← 0x00
```

### Deauthentication Attack & Control Takeover

Following the reconnaissance phase, our group investigated whether the legitimate controller could be disconnected from the drone and whether another device could gain control. In a deauthentication attack, the threat actor uses this attack to kick people off of the network.

We developed a Python script utilizing Aircrack-ng's `aireplay-ng` tool to perform a targeted deauthentication attack. This attack was made possible by the lack of Protected Management Frames (PMF) on the drone's wireless network. During testing, we successfully disrupted the connection between the drone and its legitimate controller.

Using our understanding of the control packet structure obtained during reconnaissance, we developed a Python script using the Socket library to validate our findings. Initial testing confirmed that the drone accepted control commands from a separate device without requiring additional authentication. We subsequently developed another Python script utilizing the Pygame library to support inputs from an Xbox controller, translating physical controller inputs into commands recognized by the drone.

This exposed vulnerabilities in both the availability and integrity of the drone's wireless communication, introducing potential physical safety risks.

Build the deauth command to be run with `aireplay-ng`:

```
fun deauth(ap, client, iface, count):
    cmd ← ["aireplay-ng"]
    cmd += ["--deauth", count]      // count = 0 → forever
    cmd += ["-a", ap]               // AP BSSID
    cmd += ["-c", client]           // client MAC
    cmd += [iface]                  // monitor adapter
    return spawn(cmd)               // background process
```

Map the controller to the commands:

```
sock ← udpSocket(srcPort = 5000)
state ← center sticks (0x80), flags = 0
arm()

background loop every 20 ms:
    send(sock, 192.168.0.1:50000, frame(state))

loop while flying:
    state.thr   ← stick(gamepad.leftY)    // throttle
    state.yaw   ← stick(gamepad.leftX)    // yaw
    state.roll  ← stick(gamepad.rightX)   // roll
    state.pitch ← stick(gamepad.rightY)   // pitch
    if button(A):     state.flags ← 0x01  // takeoff / land
    if button(Start): state.flags ← 0x02  // e-stop
```

### Passive Video Listener

Following our investigation of the drone's flight controls, our group proceeded to investigate the security of the drone's camera feed. During the reconnaissance phase, we discovered that the drone transmitted its video data over TCP without encryption. Further analysis revealed that the video stream consisted of individual JPEG images, or Motion JPEG (MJPEG).

We developed a Python script to passively capture and display the drone's live camera feed without interfering with the legitimate controller:

- Uses a wireless adapter in monitor mode to observe wireless traffic.
- Uses `tcpdump` to capture and filter relevant network traffic.
- Decapsulates wireless frames to access the underlying IP and TCP data.
- Reconstructs the TCP video stream, accounting for missing and duplicate packets.
- Extracts individual JPEG images from the Motion JPEG (MJPEG) stream.
- Uses OpenCV to decode and display the images as a live video feed.

During testing, we successfully displayed the drone's camera feed on a laptop without interfering with the legitimate controller's connection. However, the reconstructed video had a significantly lower frame rate than the original, likely due to packet loss during the capture and the additional processing to reconstruct the video. This experiment demonstrated a vulnerability in the **confidentiality** of the drone's video communication.

### MITM — Video Replacement

After successfully demonstrating that the drone's camera feed could be passively intercepted, our group investigated whether the video communication could also be modified through a man-in-the-middle (MITM) attack. The objective was to replace the drone's original camera feed with an image or prerecorded video of our choosing while maintaining normal communication between the drone and the controller.

We developed a Python script using OpenCV that acts as a TCP proxy, situated in the middle of the drone and controller. It replaces the JPEG frames taken from the drone's camera with frames from an image or video of our choosing. The altered frames are then sent from the laptop while connected to the drone's access point onward to the controller, with the non-video communication remaining unchanged.

Our implementation consisted of two scripts that operate simultaneously, with one handling network communication and the other handling video manipulation:

- **`arp_mitm.py`** — Responsible for establishing the laptop as a network intermediary between the drone and controller via ARP spoofing.
- **`video_replace.py`** — Responsible for TCP proxying and video frame processing using OpenCV.

Unlike passive video interception, which compromises confidentiality, this experiment demonstrated a vulnerability in the **integrity** of the drone's video communication. The operator could no longer guarantee that the visual information displayed on the controller accurately represented what the drone's camera was capturing.

### APK Investigation — LYHFPV Pro

During our project we investigated the APK file for the official app of LYHFPV Pro. We extracted the drone's APK file and utilized Claude Code to perform a security audit on the file to identify potential vulnerabilities. The analysis discovered two API keys stored inside the `AndroidManifest.xml` file — one belonging to **Google Maps** and the other to **AMap**.

**Risk investigated:** quota / billing abuse if a key is unrestricted.

These are Android-type keys, which by design live in every copy of the app and can be read by anyone who unzips it, so finding them isn't a leak. The real question we chased was whether they're restricted, because an unrestricted key can be abused on the owner's bill.

**Google Maps key.** Used to display an interactive map.
- *Black-box probing (cURL):* Tested the key against Google Maps web APIs — e.g. Geocoding, Static Maps, Directions, Places, Elevation, Time Zone — even spoofing the app's package and certificate headers. Every API returned "not activated," so the project only enabled what the app needs.
- *Intercepting live traffic:* We installed the real app on a rooted Android emulator (rootAVD + Magisk), intercepted HTTPS with HTTP Toolkit, and bypassed certificate pinning with Frida. After fully decrypting the live traffic, the key still never appeared — the tile requests carry only a short-lived signed token, and the key itself is exchanged through Google Play Services' attested channel, never as readable HTTP.

**AMap key.** Declared but unused.
- AMap Android keys are bound to the app's package name + signing-certificate SHA-1 (configured in the AMap console). cURL with the key returned `status: 0, infocode: 10009 (USERKEY_PLAT_NOMATCH)` — the key is the wrong platform type for that endpoint.
- *Why the key can't be reused:* the SHA-1 is public, but presenting it requires signing an app with the vendor's private key. Protection rests on Android app signing (public-key crypto), not on the fingerprint being secret. And AMap isn't even used in this build, so its practical risk is essentially nil.

---

## Results

The results of our experiments revealed several security vulnerabilities in the LYHFPV M22 drone. Our group successfully intercepted the drone's video feed, disconnected the legitimate user through a deauthentication attack, gained unauthorized control of the drone, and replaced the original camera feed with manipulated visual content. Although the video interception and replacement experiments suffered from low frame rates, they successfully demonstrated vulnerabilities in the confidentiality and integrity of the drone's communication. Furthermore, our investigation of the Android application revealed two exposed API keys; however, our attempts to exploit them were unsuccessful.

## Mitigation — What Could Be Done?

As we've seen, a drone using an unencrypted, open network has severe security risks. The root problem permitting many of our attacks to be successful was that the drone runs an open Wi-Fi network and sends its control and video data unprotected.

- **Add a layer of encryption.** Require WPA2 or, preferably, WPA3 on the drone's access point, with a strong, random passphrase unique to each unit. Had the manufacturers added WPA2-AES support, almost all of what we tried wouldn't be possible. OWASP's drone guidance likewise recommends WPA3 for the highest level of security.
- **Protect the application layer.** Wi-Fi encryption alone is not enough, since anyone who obtains the passphrase can still read the traffic. OWASP advises that data transmitted between the drone and the ground station be encrypted with standard protocols — in practice, an authenticated, encrypted transport such as DTLS or SRTP with per-session keys negotiated at pairing, plus a message authentication code and sequence number on every video frame and control packet.
- **Protected Management Frames (802.11w, required by WPA3)** and pairing to a single phone would further limit an attacker's ability to force the phone off the network and take its place.
- **API keys.** Google recommends adding the API keys in a `secrets.properties` file and adding that file inside a `.gitignore` file, so attackers won't have direct access to the keys from downloading the APK.

It's not a complete fix and does not stop all attacks, such as DOS attacks, brute force, etc. We were unable to confirm if the drone supports Protected Management Frames; if it does not, an ESP32-C3 Wi-Fi Module (priced around $2.32 on Alibaba) would need to be purchased and installed.

## Limitations

- The video scripts are very laggy (< 1fps), so an attacker would still need line-of-sight to control the drone.
- Only tested the takeover script with one Xbox controller; would need a CLI to take controller type.
- The takeover script only scans for client MAC and channel, but still needs to be supplied with an SSID (a scan could be automated).
- Only tested on one drone (LYHFPV M22); much more testing would be needed across different makes and models.

## Future Work

- Evaluate drones that implement encrypted communications.
- Investigate the effectiveness of different drone security countermeasures.
- Determine whether the identified vulnerabilities are specific to this manufacturer or widespread across inexpensive drones.
- Investigate if there is a better way to extract video feed for better quality.

## Conclusion

Our research demonstrated that inexpensive consumer drones operating on unsecured networks can be vulnerable to attacks affecting all three principles of the CIA triad:

- **Confidentiality:** Unauthorized viewing of the live camera feed.
- **Integrity:** Manipulation of flight controls and camera footage.
- **Availability:** Disruption of the legitimate controller's connection.

Implementing fundamental security measures, such as WPA2 encryption, device authentication, and data integrity verification, could significantly reduce these vulnerabilities. However, introducing these additional manufacturing costs and setup requirements may conflict with the main selling point of these drones (affordability and convenience).

---

## AI Usage

Tools: ChatGPT by OpenAI & Claude by Anthropic. AI was used as a supplementary tool throughout the project. The experimental findings were obtained through testing conducted by group members, while AI assisted with development, troubleshooting, documentation, and report preparation.

## References

- Aissaoui, R., Deneuville, J.-C., Guerber, C., & Pirovano, A. (2022). *UAV traffic management: Survey on communication security.* arXiv. https://arxiv.org/pdf/2211.05640
- Cheat Sheets Series Team. (n.d.). *Drone security cheat sheet.* OWASP Cheat Sheet Series. https://cheatsheetseries.owasp.org/cheatsheets/Drone_Security_Cheat_Sheet.html
- Fortune Business Insights. (2025). *Consumer drone market size, share & industry analysis, forecast 2026–2034.* https://www.fortunebusinessinsights.com/consumer-drone-market-115477
- Google. (2026, November 9). *Maps SDK for Android quickstart.* Google for Developers. https://developers.google.com/maps/documentation/android-sdk/start
