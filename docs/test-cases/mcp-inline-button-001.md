# Approve once without Touch ID

This check opens the real MCP card in headless Chromium. Playwright clicks the button for you. A temporary host signs the decision, and the development broker runs `/usr/bin/printf` as your ordinary account. No Mac key, password, or VM is needed.

## Run it

1. From the repository root, [build the project](../../README.md#build-from-source). Use Node.js 24 and your ordinary account.
2. Install the browser dependencies.
   ```sh
   npm --prefix security-lab/approval-host ci
   security-lab/approval-host/node_modules/.bin/playwright install chromium --only-shell
   ```
3. Run the check from the same directory.
   ```sh
   node --import ./ui/node_modules/tsx/dist/loader.mjs security-lab/approval-host/inline.mts
   ```

## Recorded results

Passed locally on macOS 27.2.1 arm64 with Node.js 24.16.0 and Playwright 1.65.0. The [test](../../security-lab/approval-host/inline.mts) uses the [MCP integration fixture](../../scripts/integration.mts) and a fresh request for each decision.

| Action | What the check observed |
|---|---|
| Display a tool result that asks for button mode | Approval and denial stayed disabled until the host sent the verified request separately. |
| Call the button’s DOM click method or submit the form | Neither sent an approval in button mode. |
| Approve with sharing on | One decision, exit code 0, and `hello signed world` in the MCP result. |
| Approve with sharing off | One decision, exit code 0, and empty stdout. |
| Deny | The broker reported `cancelled` with no outcome. |
| Advance the browser clock past expiry | The button disabled. No decision was sent. The test cancelled the still-pending broker request. |

The browser clock check covers the card. [Broker expiry](mcp-linux-software-005.md) is a separate check.

**What this means for real chats** — The browser accepted automated input. A host that lets an agent operate the card can’t rely on the click to prove who approved. The fixture keeps its temporary key outside the page and signs only the fixed test requests. It doesn’t establish that a chat client protects a human decision or authorizes privileged execution.
