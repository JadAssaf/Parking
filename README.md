![Parking — Open your CubeSmart gate with Siri on iPhone](docs/cover.png)

# Parking for CubeSmart

Tired of tapping through the CubeSmart app every time you reach the gate? Parking saves your entrance so you can ask Siri to open it.

> **“Hey Siri, open the parking gate.”**

Parking is an unofficial iPhone app for **CubeSmart only**. It uses your CubeSmart sign-in, remembers your selected gate in the iOS Keychain and renews your session when CubeSmart provides a refresh token.

## Set it up

1. Open `Parking.xcodeproj` in Xcode 26. Select your signing team, choose a unique bundle identifier and run **Parking** on your iPhone (iOS 17+).
2. Sign in with a CubeSmart account that has remote gate access and allow location access.
3. If Parking shows **Set facility location**, tap it while you’re at the gate, then choose **Use my current location** → **Save location**. If you’re elsewhere, paste the facility’s coordinates from a map in `latitude, longitude` order instead.
4. Check the entrance in **Details**. If needed, tap **Use for Siri** beside the right gate.
5. For hands-free use while locked, grant **Always** location access and allow Siri when locked in iPhone Settings.

Parking only asks for coordinates when CubeSmart returns a single gate-access record without a location. No source edits are needed. You can correct the saved location under **Details → Edit facility location**. Parking stores it in this iPhone’s Keychain for that facility and clears it on sign-out or when CubeSmart supplies coordinates.

## Before you try Siri

**This app sends real gate commands.** The on-screen button asks for confirmation. Siri can open the saved gate while the phone is locked, without another confirmation. Check that the entrance is clear before asking Siri.

Parking checks a 10-mile radius and may use a location up to five minutes old for Siri. CubeSmart controls access. Its mobile interfaces can change or reject sign-in from an unofficial app.

[MIT license](LICENSE)
