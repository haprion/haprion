# UI theme contract

`base.html` always loads `static/app.css`, which is the single visual theme for
every Haprion page. New views must reuse it rather than introducing a
page-specific font stack, colour palette, or dark-mode rules.

## Typography

- UI font: locally bundled `Inter Var`, with the NPM-derived fallback stack.
- Base text: 14 px, regular (400), feature settings `cv03`, `cv04`, `cv11`,
  with standard ligatures disabled.
- Use `--text-primary` for names, values, labels, and active navigation.
- Use `--text-secondary` for normal supporting interface text.
- Use `--text-status` for a status qualifier beside a primary label.

The helper classes `.text-primary`, `.text-secondary`, and `.text-status`
exist for markup that does not already have a component selector.

## Colour and state

Use the semantic tokens (`--healthy`, `--warning`, `--critical`, `--info`, and
`--unknown`) with their matching `*-soft` backgrounds. Do not hard-code colour
values in a view. `:root` supplies light mode and `:root[data-theme="dark"]`
supplies dark mode; there is intentionally no system theme.

## Telling clusters apart

**Each cluster carries a low-chroma rule down its left edge**, on cluster cards
and on activity rows, from `--accent-0` through `--accent-5`. The
index comes from `cluster_identity.accent_index`: the cluster's place in
`ui.toml`'s `clusters`, the order the dashboard draws them in. With more than
six clusters, or with *Cluster colours* off under Settings, no card has one; a
template draws the class through the `accent_class` filter, which is empty
then. The tint is what lets a reader recognise a cluster without reading, which
the name can never do.

Two constraints, both learned the hard way. **Chroma, not hue, is what keeps a
tint from reading as a status** - every status colour here is vivid, so a muted
rule does not compete with one even in the same family; never reach for
`--healthy`, `--warning`, `--critical`, `--info` or `--brand`. And **neighbours
in the cycle must differ in lightness as well as hue**, because the eye reads
lightness first; four earlier colour pairs differed in hue alone and could not
be told apart.

Do not widen the cycle past four without testing it. Hue and lightness together
stretch to about six before a reader starts looking twice, and a marker that has
to be studied is not doing its job.

## Components

Reuse the shared shell, primary navigation, summary cards, status badges,
cluster cards, tables, empty states, and buttons defined in `app.css`. When a
new component is necessary, give it semantic tokens and add it to `app.css` so
the next view inherits the same visual language.

## One line per cell

**Text sits on one line where there is room.** A table cell that stacks a value
over a muted second line, and a summary card that ellipses its own label, are
both the same fault: these pages are read by scanning down a column, and every
cell that becomes two rows halves how many rows fit in one glance.

So: widen the column, shorten the words, or put the values beside each other -
`value · detail`, or a column of their own. A `<span>` under a `<strong>` in a
table cell is almost always wrong here. A summary card carries a number, a
label and a qualifier; if it cannot show all three it is not a smaller card, it
is a broken one, and its grid needs fixing rather than its text truncating.

## Tables never scroll sideways

Below 1050 px every table becomes cards: one card per row, each value under its
column's name from the cell's `data-label`. From 1050 px up a table keeps its
columns and must fit - give its columns shares of the row rather than pixels,
and let a long value end in an ellipsis with the whole of it in the cell's
`title`. A cell clips; it never draws over its neighbour. Every cell of a
`node-table` therefore carries a `data-label`.

Two exceptions, both deliberate: the traffic log keeps its seven columns and
scrolls sideways below 1280 px, and the editor tables, whose cells are fields,
become cards only on a phone (680 px). `tests/test_table_cards_browser.py`
holds the breakpoints.

## Sortable tables

A table that the reader may sort **sorts on every column**, not on a chosen few:
a heading that is a link in one column and plain text in the next reads as a
bug. One mechanism serves every such table - `sorting.Table` for the order and
the links, `_sort.html`'s `heading` macro for the `<th>` - so Users, Proxies,
Certificates, WAF exceptions and Traffic logs cannot drift apart. A new sortable table declares its
columns as a `sorting.Table` beside its view code and draws its headings with the macro. Where a page
has one table per object, one choice sorts them all and the tables keep their own order.

- the default order is **the first column, in its first click's order** - A-Z
  for a table named after something, newest first for the traffic log; a row
  never moves because its data changed
- the order is chosen on the server with `?sort=<column>`, and `-<column>`
  turns it round; no script, so the whole-row link and the page's own
  refresh keep working
- the first click gives the order a reader most often wants: text from the
  top, states and health with the problems first, counts from the most, past
  times from the newest, expiry from the soonest; the second click turns it
- the chosen heading carries ▲ (A-Z, least or oldest first) or ▼, and
  `aria-sort`; the others carry nothing
- rows that tie keep the default order, and a missing value ("Never", "—") comes
  last in both directions: it is not a value to sort among values
- an unknown `sort` falls back to the remembered choice, then the default
- the choice is remembered in a cookie scoped to the page's path, so *Back*
  from a row's page, and the rows' own refresh, keep the order the reader left
- a checkbox column is not a column to sort on

## Assets are versioned

Every local asset URL carries `?v=<token>`, from `views.asset_token`. Without it
a release ships new markup against the stylesheet a browser already had, which
does not look like a caching problem - it looks like a layout bug in the new
page, and it costs a review round to find. Add the token to any new asset
reference.
