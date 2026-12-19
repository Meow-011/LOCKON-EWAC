# README screenshots: Port Kestrel

The survey screenshots in the README show **Port Kestrel**, a made-up harbour town
placed in the open Pacific where there is no land. Its access points are made up
too. Nothing in the images is a real place, network or address.

How it works:

- `town.py` draws the town as vector tiles and writes a simulator scenario
  (a route along its roads and 26 access points).
- `build_engine.py` builds an engine whose simulator runs that scenario.
  `engine/` itself is not changed. It saves the sidecar that was there first.
  That engine writes its log to `.readme-shots/engine-logs/` and keeps the CVE
  data UPDATE NOW downloads in `.readme-shots/engine-data/`, not in the real
  engine's folder.
- The app runs under its own identifier, so it has its own database and WebView2
  profile. Your real ones are not opened. `drive.mjs` and `serve-town-tiles.mjs`
  check this: they stop unless the app on port 9224 keeps its data in
  `com.lockon.ewac.previews`.
- What it still shares with your real copy: exports, the report PDF and BACK UP
  NOW save to your Downloads folder; the sidecar in `src-tauri/binaries/` is
  the one every `tauri dev` on this machine runs (step 3 saves it and step 7
  puts it back); and UPDATE NOW asks NVD over the internet, as the real app does.
- `serve-town-tiles.mjs` answers the map's tile requests with the town over CDP,
  so the app draws it in its normal dark style, and the PDF in its light one.

Everything generated goes into `.readme-shots/`, which git ignores.

## Retaking them (Windows, Git Bash)

1. **Tools.** Once:

   ```sh
   py -3.12 -m venv .readme-shots/venv
   .readme-shots/venv/Scripts/pip install -r scripts/readme-shots/requirements.txt
   ```

2. **Town.** Look at `.readme-shots/plan.png` afterwards:

   ```sh
   .readme-shots/venv/Scripts/python scripts/readme-shots/town.py
   ```

3. **Engine** with the town's scenario. This replaces the dev sidecar until step 7.
   The one that was there is saved to `.readme-shots/sidecar-backup/` first:

   ```sh
   engine/.venv/Scripts/python.exe scripts/readme-shots/build_engine.py
   ```

4. **App**, under its own identifier, with CDP on port 9224:

   ```sh
   mkdir -p "$APPDATA/com.lockon.ewac.previews"
   cp .readme-shots/basemap.pmtiles "$APPDATA/com.lockon.ewac.previews/"
   WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9224 \
     npm run tauri dev -- --config '{"identifier":"com.lockon.ewac.previews"}'
   ```

   The archive copy is the offline fallback, so even a map that misses the tile
   server shows the town.

5. **Tiles.** In a second terminal, once the window is up, and leave it running:

   ```sh
   node scripts/readme-shots/serve-town-tiles.mjs
   ```

6. **Shots.** In the app, turn on Settings → SIMULATION OVERRIDE, then START SCAN
   on the Dashboard. The route takes about 6½ minutes. Take shots with
   `drive.mjs` (its header lists the steps).

   Every shot is checked first. `drive.mjs` replaces with `[redacted]` the
   joined Wi-Fi networks' names, this computer's name and your user name, in
   any case; this machine's addresses and MACs; and every IPv4 and IPv6 address,
   range and MAC address on the page, with colons, hyphens, dots or none. Then
   it lets the page render and looks again, and looks once more after the
   capture. If anything is still there, it writes no file and stops (exit code
   4). The town's made-up BSSIDs belong in the survey shots, so those take
   `"addresses":"keep"`, which still replaces this machine's own:

   ```sh
   node scripts/readme-shots/drive.mjs '[{"click":"Zoom in"},{"shot":"img/for-readme/survey-live.png","addresses":"keep"}]'
   ```

   - **LAN audit:** open the sweep dialog, then take the shot without
     `"addresses"`. `{"redact":true}` and `{"find":true}` do the same
     replacing and counting on their own, to look before a shot.
   - **Report:** export the PDF from the archive. It saves to Downloads; move it
     out, then:

     ```sh
     .readme-shots/venv/Scripts/python scripts/readme-shots/report_spread.py report.pdf img/for-readme/report.png
     ```

     Before it renders anything, `check-text.mjs` reads the text of those pages,
     and nothing is rendered if it finds one of the names above or one of this
     machine's addresses. The town's BSSIDs are expected there.

   What the checks cannot see, so look at every image before it is committed:

   - text drawn as pixels: the map's labels, and any picture in the page or
     the PDF;
   - text in an iframe or a shadow root;
   - names of two characters or fewer, which would be found all over the page,
     and a name inside a longer English word or number (a computer called RIG
     is found in `rig.lan`, not in "rigging");
   - the joined network, if netsh prints its SSID and Profile labels in another
     language;
   - this machine's time zone, which the report prints.

7. **Clean up.** Stop the app and the tile server, then put the normal engine back:

   ```sh
   engine/.venv/Scripts/python.exe scripts/readme-shots/build_engine.py --restore
   ```

   This puts back the sidecar saved at step 3, as it was. With no saved copy, it
   builds the normal engine from `engine/` instead. Run it too if step 3 stopped
   half way: the build empties `src-tauri/binaries/ewac-engine` before it writes.

   Delete `%APPDATA%\com.lockon.ewac.previews` and
   `%LOCALAPPDATA%\com.lockon.ewac.previews` when the images are final.

## When it goes wrong

- **"The app on this port is not the preview copy".** The app was started
  without `--config '{"identifier":"com.lockon.ewac.previews"}'`, so it is using
  your real database and profile. Close it and start it as in step 4.
- **"… not written: … came back after the redact" or "… as it was captured".**
  A render put text back, usually a list that updates while the survey runs.
  Take the shot again with a longer `"settle"`, or once the survey has stopped.
- **"Could not read the joined Wi-Fi network's name".** PowerShell could not run
  netsh, so nothing was checked and no shot was taken. Run
  `netsh wlan show interfaces` in the same terminal to see why.
- **The map shows BASEMAP OFFLINE or black tiles.** A map worker started before
  the tile server attached to it. Switch tabs (for example DATA TABLE and back to
  SURVEY MAP) so the map is created again.
- **The map shows real streets.** The HTTP cache answered. The tile server turns
  the cache off when it starts, so restart it.
- **The app still has old browser arguments.** A `msedgewebview2.exe` from an
  earlier run of this profile is still alive, and the new launch reuses it.
  Close it first.
- **Zooming.** Use the Zoom buttons, one level each. The mouse wheel jumps
  several levels.
