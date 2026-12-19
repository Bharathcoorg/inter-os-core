# Application acceptance matrix

This is the platform's claim about each of the eighteen applications under
`apps/`, and the claim is enforced rather than asserted. Every row names the
exact string an application writes when it has drawn a frame, the exact string
it writes when it answers a touch, what it keeps across a restart, and the
line it prints when a capability it does not have is missing.

The matrix is held to the source by
`tests/test_app_acceptance_matrix_contract.py`: a marker that is renamed in an
application breaks the contract, a row that claims an application persists
something it does not break it, and a journey that is removed from the guest
suite breaks it.

The runtime half of the same question -- `#![no_std]`, `#![no_main]`, and no
heap in the interactive path -- is held by
`tests/test_app_runtime_constraints_contract.py`, and this document points at
it rather than restating it.

## How to read the table

- Every string in the marker, persistence, and unavailable columns is a
  literal the application itself writes or a literal it names. The contract
  checks each one against the application's own source.
- A cell that says `none` is a statement that the application has no such
  thing, and it carries the reason in the same cell. The contract requires the
  reason: an unexplained `none` is a gap, not a claim.
- The guest journey column names the suite and the operation that launches the
  application on QEMU. The contract checks that the named operation still
  launches that application's package id.
- The presence column for Agent Manager is not a launch marker. Agent Manager
  paints its first frame without announcing it, and the line it does announce
  is the one it writes after a full repaint. The journey therefore waits for
  the task to come online, touches a tab, and waits for that repaint.

## The matrix

| Application | Package id | Present marker | Touch / navigation marker | Persistence | Truthful unavailable state | Guest journey |
| --- | --- | --- | --- | --- | --- | --- |
| `agent_manager` | `org.interos.agentmanager` | `[AGENT_MGR] Frame presented to scanout.` | `[AGENT_MGR] Tab switched to Access.` | `prefs.bin`, `chat_consent.bin`, `data/transcript.bin` in the app sandbox; the transcript only when chat consent was granted | `This device has no inference service: the platform's registry names none.` | `tests/test_interactive_lifecycle.py` operation 15, launched through the host bridge |
| `agent_store` | `org.interos.agent_store` | `[AGENT_STORE] Frame presented to scanout.` | `[AGENT_STORE] Tab switched to Library.` | `none` -- the store reads the platform's package registry read-only and calls no store, writes no file and no setting; the rows it lists live only for as long as the task runs | `[AGENT_STORE] Package registry unavailable; Library will say so.` | `tests/test_interactive_lifecycle.py` operation 18, launched through the host bridge |
| `browser` | `org.interos.browser` | `[BROWSER APP] Browser canvas presented to scanout buffer.` | `[BROWSER APP] Address field focused for keyboard input.` | `cookies.bin`, `webstorage.bin`, `history.bin` in the app sandbox, and `browser.bookmarks.v2` in the shared settings store | `[BROWSER APP] Network transport unavailable; no connection could be initiated.` | `tests/test_interactive_lifecycle.py` operation 8, launched from the drawer |
| `calculator` | `org.interos.calculator` | `[CALCULATOR] Initial frame presented to hardware scanout.` | `[CALCULATOR] Keypad digit pressed.` | `none` -- the tape and the history live in memory for as long as the task runs, and nothing is written to the device | `[CALCULATOR] Display surface unavailable; refusing headless execution.` | `tests/test_interactive_lifecycle.py` operation 2, launched from the drawer |
| `calendar` | `org.interos.calendar` | `[CALENDAR APP] Calendar canvas presented to scanout buffer.` | `[CALENDAR APP] Create-event flow opened: title entry.` | `calendar.events.v1` in the shared settings store | `[CALENDAR APP] No civil date available from the hardware RTC; month grid shows no selected day.` | `tests/test_interactive_lifecycle.py` operation 10, launched from the drawer |
| `camera` | `org.interos.camera` | `[CAMERA APP] Step 3: Initial frame presented to hardware scanout.` | `[CAMERA APP] Switched to Document Vision mode.` | `none` of its own -- the photographs it takes are written under `/storage/photos` in the shared storage, and it keeps no preference | `[CAMERA APP] The platform refused camera authority for this task; the viewfinder says so.` | `tests/test_interactive_lifecycle.py` operation 6, launched from the drawer |
| `compositor` | `org.interos.compositor` | `none` -- by design: the compositor never publishes a frame, because `surface_flip` composites every surface at once and an unsynchronised publisher tears the screen. It keeps the 720x96 system-line surface current for whoever publishes next | `none` -- the compositor subscribes to touch events and answers none of them; it draws a status line and has no touch target | `none` -- the task writes no file, no setting, and no store | `[COMPOSITOR USERSPACE] Surface allocation unavailable; service remains alive.` | `boot-time` system service 9: `kernel/src/task/images.rs` maps the service to this image, `kernel/src/services.rs` declares it in the base profile, and `tests/verify_x86_boot.py` boots the device with it running |
| `dialer` | `org.interos.dialer` | `[DIALER APP] Step 3: Initial frame presented to hardware scanout.` | `[DIALER APP] Keypad digit entered.` | `dialer.contacts.v1` and `dialer.dtmf.enabled` in the shared settings store | `[DIALER APP] Telephony query refused by the kernel; no cellular baseband is available to this app.` | `tests/test_interactive_lifecycle.py` operation 7, launched from the drawer |
| `file_manager` | `org.interos.file_manager` | `[FILE_MANAGER] Files UI presented to scanout buffer.` | `[FILE_MANAGER] Browsing the storage root.` | `none` of its own -- it keeps no view state, no preference, and no private file; it writes the user's own documents under `/storage` and those documents survive a restart | `[FILE_MANAGER] Display surface unavailable; refusing execution.` | `tests/test_interactive_lifecycle.py` operation 12, launched from the drawer |
| `gallery` | `org.interos.gallery` | `[GALLERY] Gallery UI presented to scanout buffer.` | `[GALLERY] Tab switched.` | `gallery.filter` and `gallery.fav.` keys in the shared settings store | `[GALLERY] The platform's document index could not be read; the gallery shows nothing it cannot name.` | `tests/test_interactive_lifecycle.py` operation 13, launched from the drawer |
| `launcher` | `org.interos.launcher` | `[LAUNCHER] Step 5: Initial presentation complete.` | `[LAUNCHER] App Drawer opened via Apps dock tile tap.` | `none` of its own -- it writes the transient `intent.view.settings` handshake and reads the `ui.wallpaper.home` and `ui.wallpaper.lock` keys that the Settings application writes | `[LAUNCHER] Clock source unavailable: the kernel gave no wall-clock reading, so no time is displayed.` | `boot-time` shell: `tests/test_interactive_lifecycle.py` operation 1 and `tests/verify_x86_boot.py` |
| `messages` | `org.interos.messages` | `[MESSAGES APP] Messages canvas presented to scanout buffer.` | `[MESSAGES APP] Conversation opened.` | `messages.threads.v1` in the shared settings store | `[MESSAGES APP] No transport is bound to this app; the sealed message was not transmitted.` | `tests/test_interactive_lifecycle.py` operation 9, launched from the drawer |
| `music` | `org.interos.music` | `[MUSIC APP] Music canvas presented to scanout buffer.` | `[MUSIC APP] Transport opened.` | `music.library.v1` and `audio.now_playing.title` in the shared settings store | `[MUSIC APP] Transport opened; the device is not running the stream.` | `tests/test_interactive_lifecycle.py` operation 11, launched from the drawer |
| `notes` | `org.interos.notes` | `[NOTES] Initial frame presented via hardware scanout.` | `[NOTES] Note opened in editor.` | `data/notes.bin` in the app sandbox | `[NOTES] No surface could be created; refusing to draw.` | `tests/test_interactive_lifecycle.py` operation 14, launched from the drawer |
| `settings` | `org.interos.settings` | `[SETTINGS APP] Settings UI presented to scanout buffer.` | `[SETTINGS APP] System Space category opened; tab switched.` | `display.text_scale`, `ui.wallpaper.home.document`, and `ota.command` in the shared settings store | `[SETTINGS APP] DVFS profile change refused by the kernel; no governor state was changed.` | `tests/test_interactive_lifecycle.py` operation 3, launched from the drawer |
| `vault` | `org.interos.vault` | `[VAULT APP] Step 3: Initial frame presented to hardware scanout.` | `[VAULT] Sector card touched. Round-trip re-verified.` | `vault.backup_export` in the shared settings store | `[VAULT APP] Hardware keystore did not export raw key material to Ring 3; no key is claimed.` | `tests/test_interactive_lifecycle.py` operation 5, launched from the drawer |
| `video_player` | `org.interos.video_player` | `[VIDEO PLAYER] Video canvas presented to scanout buffer.` | `[VIDEO PLAYER] Home gesture recognized. Exiting.` | `none` -- the player reads the videos in the shared storage and writes nothing of its own | `[VIDEO PLAYER] AVI refused: header or codec not decodable.` | `tests/test_interactive_lifecycle.py` operation 16, launched through the host bridge |
| `webview_demo` | `org.interos.webview_demo` | `[WEBVIEW DEMO] Initial frame presented to hardware scanout.` | `[WEBVIEW_DEMO] Back control pressed. Exiting to launcher.` | `none` -- the demo renders a document it holds in memory and writes nothing | `none` -- the demo refuses by exiting, with `std::exit_with_code(1)` when the surface cannot be created and `std::exit_with_code(2)` when the application cannot be built, and it says nothing on the console either way | `tests/test_interactive_lifecycle.py` operation 17, launched through the host bridge |

## What this matrix does not claim

- It does not claim that every application is reachable from the drawer's
  grid. The launcher's catalogue excludes the launcher itself, the compositor
  and the webview demo, so fifteen of the eighteen applications have a
  drawer tile and the webview demo has none. The webview demo's journey
  therefore goes through the host bridge, which starts the same binary the
  launcher would; Agent Manager and Video Player do have drawer tiles, and
  their journeys go through the bridge as well, so that the three journeys
  share one launch path and each ends on its own application's exit marker.
- It does not claim that an application that persists nothing is broken.
  A calculator's tape that is gone when the task ends is the behaviour of a
  calculator, and the matrix says so rather than inventing a store for it.
- It does not claim that an application which reports an unavailable state has
  the capability behind it. The line is the evidence that the application says
  what is missing instead of drawing a capability it does not hold.
- It does not claim that the Agent Manager's inference was hardware-verified.
  The guest's generative route runs the model's own graph on the device itself,
  with no host bridge on that route, and it has been exercised in QEMU — in a
  recorded run whose numbers are kept in the published model catalogue
  (`models/registry.json`): the phone's own Agent Manager asked for the prompt
  "Hi" and the service produced six tokens over the file it held, whose answer
  commits to the host reference answer for that prompt (sha256
  `2d6f0231…f16f5f9`), the first token after 41 061 ms and the six after
  215 138 ms. The journey is `tests/verify_e2b_guest_generation.py`; the run's
  own transcript is a local artifact (`target/verify/e2b_guest/final_run.log`)
  that is not part of this repository, so the run has not been reproduced in
  this window. That run was enabled by the install request's own trust
  decision, not by the streamed-execution admission probe, and the catalogue
  entry stays `artifact-only` because that probe was not part of it. One
  recorded run is not a general guarantee: no other prompt was exercised, and
  no physical phone has run these bytes. The application reports the registry
  it actually found rather than the one it would like.
