# README screenshots: Port Kestrel

The survey screenshots in the README show **Port Kestrel**, a made-up harbour town
placed in the open Pacific where there is no land. Its access points are made up
too. Nothing in the images is a real place, network or address.

How it works:

- `town.py` draws the town as vector tiles and writes a simulator scenario
  (a route along its roads and 26 access points).
- `build_engine.py` builds an engine whose simulator runs that scenario.
  `engine/` itself is not changed. It saves the sidecar that was there first,
  and that engine writes its log to `.readme-shots/engine-logs/`, not to the
  real engine log.
- The app runs under its own identifier, so it has its own database and WebView2
  profile. Your real one is not touched. `drive.mjs` and `serve-town-tiles.mjs`
  check this: they stop unless the app on port 9224 keeps its data in
  `com.lockon.ewac.previews`.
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
   `drive.mjs` (its header lists the steps), for example:

   ```sh
   node scripts/readme-shots/drive.mjs '[{"click":"Zoom in"},{"shot":"img/for-readme/survey-live.png"}]'
   ```

   - **LAN audit:** open the sweep dialog, then run `{"redact":true}` and
     `{"find":true}`. `redact` replaces the joined network's name, this
     computer's name, your user name, this machine's addresses and MACs, and
     every IPv4 address, range and MAC address on the page with `[redacted]`.
     Take the shot only when `find` reports 0 names and 0 addresses.
   - **Report:** export the PDF from the archive. It saves to Downloads; move it
     out, then:

     ```sh
     .readme-shots/venv/Scripts/python scripts/readme-shots/report_spread.py report.pdf img/for-readme/report.png
     ```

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
