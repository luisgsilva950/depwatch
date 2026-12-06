---
name: depwatch-surfaces
description: Use when changing visible CLI output, native menu behavior, security news, or README screenshots and recordings.
---

Keep the shield-and-eye recognizable in the macOS menu bar. The first menu should show the latest verdict, pending alerts, and how to start a scan. Put advanced controls in Settings or History. Preserve accessible labels. A failed run is not zero findings; opening the menu does not acknowledge alerts.

For visible changes, check every affected image reference in the README. Capture the running version: a shield change can affect the menu, history, settings, and a terminal GIF that shows the menu launching. Open each updated screenshot and play the GIF; check the icon and labels at README display size. Do not replace unrelated images for a parser-only change. Use demo paths and data in public captures.

When implementing security news (#10), use one digest for the CLI and the one-click menu action. Given the same clock and feed, both should show the same local day, advisory IDs, and freshness. Distinguish an unavailable feed from an empty day, and a published advisory from an update. Reading news must not start a project scan or change alerts or history.
