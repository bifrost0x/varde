# 0050 A side navigation, one row per update, and the beacon as the state

Status: Accepted

## Context
ADR 0043 set what the pages say and in which order. How they looked had grown page by page: a bar
with three areas above a second row of tabs, so most pages were visible only after
choosing the right area; cards in three columns that left most of the row empty with one or two
apps in it; the same bordered box around everything; and a stylesheet in two layers that
overrode each other. Urgency was a coloured edge on a card.

## Decision
- **The navigation stands at the side and lists every page** under its area. The open page is
  marked, and on a page below one (an app, a flaw) its area is. Up to 900 px wide it is a bar at the top with
  the pages of the open area below; entries wrap and are never scrolled out of sight.
- **An app that needs an update is one row**: what it is and why, what to install and what that
  fixes, the line to copy and the way to the steps. Rows of one urgency share a frame. The rows lay
  out by the room they get, so the same row works on a phone.
- **The state is the beacon.** The front page shows the cairn on its hill, lit only while
  something is urgent. Each app's state is a shape as well as a colour (flame, arrow, clock, check,
  question mark). Ember stays with what is urgent or exploited; removing something no longer
  uses it.
- **What to do takes the room**, what it rests on stands beside it. A setting names its subject on
  the left and has its controls on the right.
- **The constraints of ADR 0007 and ADR 0013 stay**: templates, one stylesheet of tokens, system
  fonts, no build step, nothing loaded from elsewhere, no inline styles.

## Alternatives
- Keeping the bar with tabs and only restyling it: most pages would stay hidden. Rejected.
- A component framework or a web font: a build step or a download for looks. Rejected.

## Consequences
- Pages, addresses, wording and forms are unchanged; so are the API and the notifications.
- The stylesheet uses `:has()`, `color-mix()` and container queries, which browsers have had
  since 2023. An older one shows the same content with a simpler layout and flat colours.
