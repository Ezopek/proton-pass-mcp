# Browser connection for `login`

`login` talks to the browser's DevTools endpoint with its own standard-library client. It is not an integration made or endorsed by Anthropic or Proton. Approval of each `login` is the MCP client's permission prompt on that tool, configured on the client side; the server has no
approval code of its own. Claude in Chrome has its own sign-in rules; they are not changed by this server. There are two ways to connect.

*Route B (main): your normal Chrome and its remote-debugging switch (Chrome 144 or newer).*

1. In Chrome open `chrome://inspect/#remote-debugging` and turn the switch on.
2. Start `login`. Chrome shows an "Allow" prompt for the connection; click "Allow" only for a connection you started yourself.
3. Turn the switch off when you are done.

**Warning:** while the switch is on, any local process that asks can reach your normal profile, with its sign-ins and cookies. Chrome's
"Allow" prompt is the only barrier. Click "Allow" only for a connection you started, and turn the switch off after work.

Lookup order, with no option given: the `DevToolsActivePort` file in the default Chrome Stable user-data directory
(`~/.config/google-chrome` on Linux, `~/Library/Application Support/Google/Chrome` on macOS, `%LOCALAPPDATA%\Google\Chrome\User Data` on
Windows), then `127.0.0.1:9222`. `--cdp-endpoint HOST:PORT` names the endpoint and turns the lookup off. `--browser-user-data-dir DIR` points the
lookup at another user-data directory (Edge, Brave, Chrome Beta or Canary, Chromium); it cannot be combined with `--cdp-endpoint`. Checked on
2026-12-04 with Windows Chrome 144+ and the server in WSL: Chrome asks "Allow" on every connection, the switch stays on after a Chrome restart,
and `login` attaches to the tab Claude in Chrome drives. Native Linux Chrome is still unchecked.

*Windows.* The Go server runs natively on Windows (`windows/amd64`; see [windows.md](windows.md)), where the default lookup reads
`%LOCALAPPDATA%\Google\Chrome\User Data`. A Windows user who runs the server in WSL instead: the default lookup
does not find Windows Chrome there, and in switch mode Chrome's port on `127.0.0.1:9222` does not answer the fallback. Pass the Windows Chrome
user-data directory as WSL sees it:

```sh
--browser-user-data-dir "/mnt/c/Users/<Windows user>/AppData/Local/Google/Chrome/User Data"
```

WSL networking must also reach Windows loopback. `networkingMode=mirrored` (in `.wslconfig`) is the checked setup; the default NAT mode was not
tried and is not claimed to work.

*Route A (fallback): a dedicated browser.* Start a separate browser with one command, for example

```sh
google-chrome --remote-debugging-port=9222 --user-data-dir=/path/to/separate-profile
```

The profile directory must not be your normal one, and the page to sign in on must be open in it. With the default lookup, `login` falls back to
`127.0.0.1:9222` when no `DevToolsActivePort` file is found; `--cdp-endpoint 127.0.0.1:9222` names it directly. In both routes the endpoint gives
full control of the browser, so keep it on a loopback or otherwise private address.
