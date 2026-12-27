# Accessibility checks for the Windows app

Our engineering target is [EN 301 549 V4.1.1, clause 11 on software](https://www.etsi.org/deliver/etsi_en/301500_301599/301549/04.01.01_60/en_301549v040101p.pdf#page=89).
Use [WCAG2ICT](https://www.w3.org/TR/wcag2ict-22/) to apply WCAG 2.2 levels
A and AA to native screens. Include Windows assistive technology
interoperability, user preferences and applicable documentation requirements
when assessing the product. We have no app-wide conformance result.

## Design

Use standard WinUI controls with their default focus, selection, text scaling,
contrast and keyboard behavior. Keep the visible label and accessible name
consistent in each language. An automation ID identifies a control for tests.
A screen reader needs the name, role, value, state and changes.

For phone pairing a single TextBox accepts typing and pasting. Its instructions
say when pairing starts. Validate the entire entry before starting discovery.
Let the user correct a mistake in place. Announce feedback without moving focus
to the message. Keep codes, card details and personal data out of test reports.

Before adopting a custom editor, run a comparison against the native control.
Include keyboard, magnification and screen reader users. Counterbalance order,
use synthetic codes, and measure unaided completion, errors, corrections,
time and reported effort for typing and pasting. Define the improvement and
accessibility acceptance criteria in advance. Keep the native control unless
the results show a useful improvement without introducing barriers.

Use the [WinUI Gallery](https://github.com/microsoft/WinUI-Gallery)
for native patterns. Follow the Microsoft [interface](https://learn.microsoft.com/en-us/windows/apps/tutorials/winui-ai-assisted/interface)
and [verification](https://learn.microsoft.com/en-us/windows/apps/tutorials/winui-ai-assisted/verify)
examples. Check the Windows App SDK version, use Microsoft.UI.Xaml,
and associate dialogs with the owning XamlRoot. Give icon commands a
localized name and tooltip. The queue uses a typed ItemsControl because
it has no row selection and the page already owns scrolling.

## Repeatable checks

Run the contract suite and the offline dialog check on the matching Windows
desktop architecture. Use a new destination directory for each capture.

```powershell
dotnet test tests/RefineID.Contract.Tests -c Release
./scripts/capture-store.ps1 -AppDirectory $desktopBuild -Destination $newFolder -Screen Pairing
```

The contract suite checks markup IDs, localized resources, a visible editor,
matching code labels and validation. The capture host uses the compiled
app and synthetic queue. It disconnects discovery and omits the RAPP library.
In each language it checks the edit peer, name, instructions, forward and
reverse focus navigation, invalid input, the status peer and correction.
No real code or phone is needed.

## Release acceptance

Follow [Microsoft's accessibility testing guidance](https://learn.microsoft.com/en-us/windows/apps/design/accessibility/accessibility-testing).
Record the build, architecture, locale, Windows version, tools, steps, result
and any exceptions. For each task record pass, fail or untested. Do not mark
a task passed from a screenshot or a successful Store validation.

| Task | Check with keyboard and assistive technology |
| --- | --- |
| Pair a phone | Hear the label and automatic start instruction on entry. Type, paste, select and correct a code. Check the error is announced once. Reach Cancel, dismiss with Escape and check focus returns to the opener. Exercise discovery failure and success. |
| Use a card | Identify the active document and reader. Check insertion, removal, retry warnings, secure PIN and CAN entry, reveal controls and cancellation. Never record secrets. |
| Verify files | Add one file and a batch. Read the verdict, signer, level and renewal date independently of color. Expand each signer and return to the queue. |
| Sign a sample | Identify the exact document and intended operation. Check approval, refusal, cancellation and output status. |
| Manage drivers | Reach setup, download status, error and retry without a mouse. Repeat with notifications disabled. |

1. Use Tab, Shift+Tab, arrows, Enter, Space and Escape. Check focus is visible,
   in order and unobscured, including after closing each dialog.
2. Repeat with Narrator, then a second screen reader such as NVDA. Check
   announcements, navigation order and accessible names in all four languages.
3. Check light, dark and Windows contrast themes, 200% text size, high DPI,
   narrow windows and reduced motion. Look for clipping, hidden actions,
   text contrast and any information conveyed by color alone.
4. Run Accessibility Insights for Windows on each screen and state. Record
   unresolved findings and assess all applicable requirements before making
   a conformance claim.
