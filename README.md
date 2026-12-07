# Watch Out Kitty

Watch Out Kitty puts live CPU and memory numbers in the Kitty tab bar on macOS, or in the status bar of tmux, Zellij or WezTerm (see [Other terminals](#other-terminals)). A foreground daemon samples the system and answers the tab bar and a small command-line client. It also lists processes that hold a lot of memory while idle, and it signals nothing unless you confirm a `close`.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/curedbylethe/watch-out-kitty/main/install.sh | sh
```

It installs `wok` and `wok-daemon` into `~/.local/bin`, adds that directory to your shell profile, and installs no Python package and no Rust toolchain. It handles macOS on Apple silicon and Intel, and Linux on x86_64 and aarch64; any other machine stops with a clear error. The profile line is added once: a re-run replaces the two binaries and adds nothing more.

You need macOS or Linux with glibc. Kitty is optional: steps 2 and 3 set up its tab bar (tested with Kitty 0.49.2). Without Kitty, do step 1, start `wok-daemon`, and follow [Other terminals](#other-terminals). Nothing needs installing for Python: Kitty runs the adapter with its own interpreter. `--dir <directory>` installs somewhere else; the default is `~/.local/bin`. This document uses `wok` for commands and `wok-daemon` for the sampler.

1. Open a new terminal so `wok` is on your PATH. The installer edits `.zshrc` for zsh, and `.bash_profile` on macOS or `.bashrc` on Linux for bash; for any other shell, add the line it prints.
2. Link the adapter as `tab_bar.py` into the directory that holds the `kitty.conf` Kitty loads. The `ln -s` line below needs a repository checkout, as [Build from source](#build-from-source) shows; the checkout serves the adapter only, and nothing is built from it. Kitty uses `$KITTY_CONFIG_DIRECTORY` when set; otherwise the first existing file of `$XDG_CONFIG_HOME/kitty/kitty.conf`, `~/.config/kitty/kitty.conf`, `~/Library/Preferences/kitty/kitty.conf` and `$XDG_CONFIG_DIRS/kitty/kitty.conf`. The command below assumes `~/.config/kitty`; if your loaded `kitty.conf` is elsewhere, use that directory. Kitty's `edit_config_file` action (⌘, on macOS) shows the path.

   ```sh
   mkdir -p "${KITTY_CONFIG_DIRECTORY:-$HOME/.config/kitty}"
   ln -s "$PWD/kitty/tab_bar.py" "${KITTY_CONFIG_DIRECTORY:-$HOME/.config/kitty}/tab_bar.py"
   ```

   Use a symlink, not a copy: the file finds the adapter modules next to its real path. If `ln` reports `File exists`, read [If you already have a tab_bar.py](#if-you-already-have-a-tab_barpy).
3. Set the three options below in `kitty.conf`.
4. Start the daemon in a terminal other than the Kitty window you restart, then restart Kitty. Kitty loads `tab_bar.py` once, so a restart is needed after each change.

Options for `kitty.conf`:

```conf
tab_bar_style custom
tab_bar_edge top
tab_bar_min_tabs 1
```

- `tab_bar_style custom` (default `fade`): required. Kitty then calls `draw_tab` in `tab_bar.py`. Tabs keep Kitty's fade look and your `tab_title_template`. Any other style (`powerline`, `slant`, `separator`, `hidden`) falls back to the fade look.
- `tab_bar_edge top` (default `bottom`): optional. The indicator works on `top` and `bottom`. `top` moves the bar, and the windows start one row lower. On `left` or `right`, tabs draw normally and the indicator is not shown.
- `tab_bar_min_tabs 1` (default `2`): shows the bar, and so the indicator, with a single tab. With the default, both stay hidden until a second tab opens.

### Limits

- If the whole text does not fit, or the tabs overflow the bar, the whole indicator is hidden. It is never truncated.
- `tab_bar_align` must stay `start` (the default); `center` and `end` shift the finished line and can clip the text.
- The indicator is not clickable.

### If you already have a tab_bar.py

Kitty loads one `tab_bar.py` per config directory, and nothing is merged automatically. If you already have one, do not delete or replace it. Choose one of these cases:

- **No `tab_bar.py` yet.** Use the link from step 2. Keep your customization in `tab_title_template`; the adapter keeps it.
- **Your `tab_bar.py` must stay as it is.** Do not install this adapter.
- **Your `tab_bar.py` must keep drawing the tabs.** Do not install this adapter over it; it does not compose with a custom `tab_bar.py`.

## Build from source

The Rust toolchain is needed only to build from source. Clone the repository to build it, or just to get the adapter files install step 2 links; the checkout alone needs no build.

```sh
git clone https://github.com/curedbylethe/watch-out-kitty.git
cd watch-out-kitty
cargo build --workspace
export PATH="$PWD/target/debug:$PATH"
```

The build writes `wok` and `wok-daemon` into `target/debug`. Use Rust stable. The `export` line lasts for that terminal; add it to your shell profile to keep it.

## Use

Start the daemon:

```sh
wok-daemon
```

It runs in the foreground. Ctrl-C or SIGTERM stops it cleanly and prints `wok-daemon: stopped`.

```sh
wok status [--line]
wok top --sort memory --limit 10
wok suggestions
wok explain <pid> [--start <secs>]
wok dismiss <reference>
wok inspect <reference>
wok close <reference>
wok update dismiss
wok --version
```

- `status` prints the latest CPU, memory, process count and sample ages. `--line` prints the tab bar text instead, as one line, for another terminal's status bar. It uses a 250 ms timeout per request and prints `wok offline` with exit status 0 when the daemon cannot answer.
- `top` prints cached processes ranked by memory (the default) or CPU. `--sort memory|cpu` picks the key and `--limit N` sets a positive row limit, 10 by default.
- `suggestions` prints the daemon's cached advisory findings: a reference, confidence, process name and explanation, then the ages of the evaluation and the process data. Before there is enough history it prints `still collecting evidence: …`; with nothing to report it prints `(no current suggestions)`.
- `explain <pid> [--start <secs>]` prints why one observed PID did or did not become a finding. It reads the cached tick and gives evidence, not permission for a process action. Use `--start` when a PID has been reused.
- `dismiss <reference>` hides one served finding for this daemon's lifetime. The dismissal is in memory and expires when that identity leaves a process sample.
- `inspect <reference>` prints the cached evidence for one finding, selected by its full reference `<pid>-<start_time_secs>-<kind>`; the kind is `cpu`, `memory`, `tree`, `detached`, `abandonment`, `generation`, `worker` or `dev_service`. A `tree` finding reports an idle process tree whose members jointly hold memory that no single member would trigger on; it is advisory only and never actionable. An `abandonment` finding reports a long-lived idle tree whose parent identity changed or disappeared, without requiring a large memory total; it is advisory only and never proof of abandonment or permission to act. A `generation` finding reports an older idle executable generation running while a newer version of the same program was observed in the same scan; observed versions are sanitized to digits and dots, and the finding is advisory only. A `worker` finding reports comparable idle background processes under shared supervision; its evidence carries counts, booleans, a role category and an observed span, never peer identities, paths or session ids, and it is advisory only. A `dev_service` finding prints an `Observed:` group and an `Inferred from arguments:` group, so the listening endpoint and parent signal stay separate from the role category and port hint; it is advisory only.
- `close <reference>` previews one finding and, only after you type `yes`, asks the daemon to request one SIGTERM. It refuses every advisory-only kind — `cpu`, `tree`, `detached`, `abandonment`, `generation`, `worker` and `dev_service` — because none is actionable. See [Closing a process](#closing-a-process).
- `update dismiss` silences the current update notice. It prints `dismissed update notice for 1.2.3`, or `no update to dismiss` when the daemon reports no newer release.
- `--version` prints the build version, for example `wok 0.1.0`.

A noninteractive shell wrapper no longer hides an otherwise warranted finding: an advisory describes observed evidence and invites inspection, never proof of abandonment or a process action.
`wok --help`, `wok -h` and `wok help` print the same block: the commands, the global options and the exit codes. Every command answers `-h`/`--help` with its own block, `wok help <COMMAND>` prints one command's block, and `-v` is not a version flag; use `-V` or `--version`.

Exit status is `0` for success, `1` for a runtime failure such as a missing daemon, and `2` for a usage error.

`status` shows `warming up` before the first CPU sample and `not yet sampled` before the first process scan.

The daemon and the tab bar must resolve the same socket path: `$WOK_SOCKET` when set to an absolute path, otherwise `$XDG_RUNTIME_DIR/wok.sock`, otherwise `$HOME/.local/run/wok.sock`.

Every command reads the daemon's cached replies; none of them scans processes on demand.

### What the tab bar shows

The bar shows `CPU 18%  RAM 42%` at the right edge of the tab bar.

- `CPU --  RAM --`: before the first reply, and while the daemon warms up.
- `CPU --`: while the first CPU sample is not ready.
- `RAM --`: the daemon reported no total memory.
- `~` before a value: the data is stale.
- `wok offline`: the daemon cannot be reached or replies with an error.

A dash is not a measurement. No value appears until `wok-daemon` is running; the tab bar reads cached replies and starts nothing.

#### Advisory badge

The tab bar adds a marker after the status text, two spaces apart: `CPU 18%  RAM 42%  !2`. The marker reads only the cached advisory list that `wok suggestions` prints.

| Cached suggestions | Right edge |
| :--- | :--- |
| fresh, one or more findings | `CPU 18%  RAM 42%  !2` |
| fresh, no findings | `CPU 18%  RAM 42%` |
| stale, last known count 2 | `CPU 18%  RAM 42%  !~2` |
| stale, last known count 0 | `CPU 18%  RAM 42%  !~0` |
| pending evidence or unknown advisory state | `CPU 18%  RAM 42%  !?` |
| daemon unavailable | `wok offline` |

`!N` is a current count. `!~N` is a retained count that is stale, so it is not a current count. `!?` means the advisory list has no current answer yet, for example while the daemon warms up. A fresh empty list shows no marker. The count never exceeds 64, the daemon's cap on the served list.

`dev_service` reports a development server that has been running detached for far longer than a working session, for example `python3 -m http.server` started from an editor or agent shell and never cleaned up. It has no memory threshold, so a 2 MiB server still qualifies. It reports what was observed — the listening endpoint when the system allows it, the service's age, and whether its parent changed or disappeared — and separately what was inferred from the command line. It makes no claim about requests or use, because it observes none, and it never stops anything. A service whose live, unchanged parent is `launchd`, `systemd` or `init` is treated as supervised and does not report.

A caret after the marker means the daemon found a newer release: `CPU 18%  RAM 42%  !2 ^`. It is one space after the advisory marker, or two spaces after the values when there is no marker. It needs a status reply, so it never appears beside `wok offline`. See [Upgrade](#upgrade).

The marker is passive. It never opens a popup or notification, sends a signal, dismisses a finding, or runs `wok close`. It shows a count and a state only, never a process name, path, argument, explanation, or finding reference. `wok dismiss` hides one finding from the served list for this daemon's lifetime, and the marker follows that list. The marker is not clickable; use the keyboard mappings below.

### Keyboard shortcuts

These optional mappings open the advisory output from the keyboard. No key is bound by default. Add them to `kitty.conf`:

```conf
map kitty_mod+alt+g launch --type=overlay --title "wok suggestions" --hold wok suggestions

map kitty_mod+alt+i launch --type=overlay --title "wok inspect" sh -c 'printf "finding reference: "; read -r ref; wok inspect "$$ref"; printf "\nPress Enter to close"; read -r dummy'
```

`kitty_mod` is `ctrl+shift` by default, so the keys are Ctrl+Shift+Alt+G and Ctrl+Shift+Alt+I. Both are unbound in stock Kitty.

- The first mapping opens `wok suggestions` in an overlay. `--hold` keeps the overlay at a shell prompt. Close it with `ctrl+shift+w`, or type `exit`.
- The second mapping prompts for a reference, runs `wok inspect` on it, and waits for Enter. Copy the reference from the `wok suggestions` output; it has the form `<pid>-<start_time_secs>-<kind>`. `$$ref` is correct: Kitty consumes one `$`, so the shell receives `$ref`.

Neither key touches a process. Neither mapping sends a signal or runs `wok close`.

`launch` does not run a login shell, so `wok` must be on the PATH that Kitty inherits; the installer puts it in `~/.local/bin`. If it is not there, replace `wok` in both lines with the binary's absolute path, for example `/path/to/wok`.

### Closing a process

`wok close <reference>` is the only command that can lead to a signal. It refuses every advisory-only kind — `cpu`, `tree`, `detached`, `abandonment`, `generation`, `worker` and `dev_service` — because none is actionable. It previews the finding first and needs an interactive terminal. Only the exact line `yes` continues; empty input, end of input, `y`, `YES` and padded input abort and send nothing. A refused preview prints `nothing was executed; no signal was sent`.

The daemon revalidates the process at delivery and requests at most one SIGTERM. It never sends SIGKILL, retries, escalates, or acts on several processes. `close` exits `0` only when the daemon accepted a SIGTERM request, `1` when it aborted, denied, failed, or could not reach the daemon, and `2` for a usage error.

A requested signal is not a confirmed exit: the kernel delivers it to whichever process holds the PID at that moment. Run `wok inspect <reference>` to check again.

## Other terminals

`wok status --line` prints the tab bar text on one line, for example `CPU 18%  RAM 42%  !2`. Any status bar that runs a command on an interval can show it. The daemon must be running, as for Kitty. The status bar must find `wok` on the PATH it inherits. A program started from the Dock or Finder often has a shorter PATH than your shell; if so, give the absolute path, for example `$HOME/.local/bin/wok`.

Ghostty, Alacritty and Terminal.app have no status bar to configure. Run tmux or Zellij inside them and use the recipe for that program.

### tmux

Add to `~/.tmux.conf`:

```conf
set -g status-right '#(wok status --line)'
set -g status-interval 1
```

tmux never waits for the command: it shows the previous result and runs the command again in the background. The default `status-interval` is 15 seconds, so set it to 1 to follow the daemon's one-second sampling. The widest line is 28 characters, inside the default `status-right-length` of 40; raise that if you add more to `status-right`. Run `tmux source-file ~/.tmux.conf` to apply.

### Zellij

Zellij needs the [zjstatus](https://github.com/dj95/zjstatus) plugin. In the plugin block of your layout:

```kdl
format_right "{command_wok}"

command_wok_command    "/Users/you/.local/bin/wok status --line"
command_wok_format     "{stdout}"
command_wok_interval   "1"
command_wok_rendermode "static"
```

zjstatus runs the command without a shell, so `~` and `$HOME` are not expanded: write the absolute path.

### WezTerm

Add to `wezterm.lua`:

```lua
wezterm.on('update-status', function(window, pane)
  local ok, line = wezterm.run_child_process { wezterm.home_dir .. '/.local/bin/wok', 'status', '--line' }
  window:set_right_status(ok and (line:gsub('%s+$', '')) or '')
end)
```

WezTerm fires `update-status` once a second by default (`status_update_interval`). Use `run_child_process`, never `os.execute` or `io.popen`, which block WezTerm's window. Each request times out after 250 ms, so a stuck daemon cannot hold the status bar.

## Upgrade

Releases are tags of the form `vMAJOR.MINOR.PATCH`, for example `v0.2.0`, and each release carries one archive per target. Run the installer again:

```sh
curl -fsSL https://raw.githubusercontent.com/curedbylethe/watch-out-kitty/main/install.sh | sh
```

Then stop the daemon with Ctrl-C and start it again. Kitty needs no restart unless the adapter files changed.

A newer release appears in three places:

- The daemon prints one line at the terminal: `wok-daemon: version 0.2.0 is available at https://…; set WOK_DISABLE_UPDATE_CHECK=1 to silence`.
- `wok status` adds one line naming the version and the release URL. The line suggests `wok update dismiss`.
- The tab bar ends with one caret: `CPU 18%  RAM 42% ^`, or `CPU 18%  RAM 42%  !2 ^` beside an advisory badge. The caret is passive; it opens nothing and sends no signal.

The daemon asks GitHub for the latest release once at startup and then once a
day, and the request carries nothing about the machine. Set
`WOK_DISABLE_UPDATE_CHECK=1` to stop the check entirely.

Each version prompts at most once. `wok update dismiss` records the noticed version in a one-key file: `$WOK_UPDATE_STATE` when set to an absolute path, otherwise `$XDG_STATE_HOME/wok/update.json`, otherwise `~/.local/state/wok/update.json`. A dismissal survives a daemon restart and hides the notice until a newer release appears; then the notice returns. Remove the file to restore the notice.

## Troubleshooting

| Symptom | Check | Fix |
| :--- | :--- | :--- |
| No indicator | Kitty's `edit_config_file` action shows the `kitty.conf` Kitty loads. `ls -l` on `tab_bar.py` in that directory shows a link to `kitty/tab_bar.py`, and that `kitty.conf` has the three options | Set the options above, restart Kitty, and widen the window if the title is too long. A regular file under that name is another `tab_bar.py`; see [If you already have a tab_bar.py](#if-you-already-have-a-tab_barpy). |
| `wok offline` | `wok status; echo "exit=$?"` prints `exit=1` when no daemon is running | Start `wok-daemon` in a terminal and leave it running. |
| Socket permission error | `ls -ld` on the socket directory and the socket shows `drwx------` and `srw-------` | Remove other users' access. The daemon and the adapter must resolve the same path, so set `WOK_SOCKET` to the same absolute path for both. |
| Stale or frozen numbers | `wok status` prints `Sampled: <age> ago`. A small age with an unchanged indicator means Kitty has not repainted | A large age means the daemon is not sampling; restart it. A small age means the window was idle; the bar catches up on the next redraw. |
| Changes not applied | Kitty loads `tab_bar.py` once, at startup | Restart Kitty after each change to `kitty.conf` or `tab_bar.py`. |

## Removal

Reverse the install in this order:

1. Stop the daemon: press Ctrl-C in its terminal.
2. Remove the two binaries and the profile line: `rm ~/.local/bin/wok ~/.local/bin/wok-daemon`, then delete the `export PATH=` line naming that directory from the profile the installer edited. Use your `--dir` directory instead of `~/.local/bin` if you chose one.
3. Remove the link, not the file it points to, from the directory of the `kitty.conf` Kitty loads (see install step 2): `rm "<that directory>/tab_bar.py"`, with `~/.config/kitty` as the default. Run `ls -l` first; if the entry is a regular file, it is not this adapter, so leave it.
4. Remove the three lines from `kitty.conf`.
5. Restart Kitty. Removing the link while Kitty runs does not unload the bar until the restart.

The daemon keeps its telemetry in memory, and `wok update dismiss` is the only command that writes a file. On a clean stop the daemon removes the socket file and leaves its directory.

## Where the rest lives

- [Module map](docs/architecture.md)
- [Measurement semantics, advisory findings and process actions](docs/measurements.md)
- [Kitty adapter internals and the manual checklist](docs/kitty-adapter.md)
- [Socket protocol](docs/protocol.md)

## License

Apache-2.0. See [LICENSE](LICENSE).

Copyright 2026 Parsa
