/**
 * Smoke tests for the owned + kept primitives.
 *
 * Two contracts asserted across the suite:
 *   1. NO element in any rendered tree carries a `rounded-{x}` class other
 *      than `rounded-none` (in practice we never emit one, so we look for
 *      the absence of any `rounded-` prefix that isn't `rounded-none`).
 *   2. NO element carries `shadow-*`, `blur-*`, `backdrop-*`, or
 *      `bg-gradient-*` classes.
 *
 * Computed styles in jsdom don't reflect Tailwind utilities (no PostCSS
 * pipeline runs), so we assert at the className level — the same surface
 * our ESLint rules guard at static-analysis time. This catches both lint
 * regressions and any inline `style` shortcut that bypasses Tailwind.
 */
import { describe, it, expect, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

import { Glyph, GLYPHS } from "../ui/Glyph";
import { Pagination } from "../ui/Pagination";
import { CommandPalette, type CommandGroup } from "../ui/CommandPalette";
import { Pill } from "../ui/Pill";
import { Button } from "../ui/Button";
import { Card, CardLabel, CardRow } from "../ui/Card";
import { Input } from "../ui/Input";
import { PageShell } from "../ui/PageShell";
import { ResponsiveTableShell } from "../ui/ResponsiveTableShell";
import { RecordCard, ResponsiveRecordList } from "../ui/ResponsiveRecordList";
import { StatTile } from "../ui/StatTile";
import {
  DataTable,
  TableBody,
  TableCell,
  TableExpandedRow,
  TableHead,
  TableHeaderCell,
  TableRow,
  TableRowTrigger,
  TableStatusRow,
} from "../ui/DataTable";
import { Drawer, DrawerTitle, DrawerDescription } from "../ui/Drawer";
import { QueryBar, parseQuery } from "../ui/QueryBar";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "../ui/Tabs";

const FORBIDDEN_CLASS_RE =
  /(?:^|[\s:])(rounded-(?!none\b)[a-z0-9-]+|shadow-[a-z0-9-]+|blur-[a-z0-9-]+|backdrop-[a-z0-9-]+|bg-gradient-[a-z0-9-]+)(?:$|\s)/;

function assertNoForbiddenClasses(container: HTMLElement) {
  // Walk every element including the container itself.
  const all = [container, ...Array.from(container.querySelectorAll("*"))];
  for (const el of all) {
    const cls = el.getAttribute("class") ?? "";
    if (FORBIDDEN_CLASS_RE.test(cls)) {
      throw new Error(
        `Forbidden Tailwind utility on <${el.tagName.toLowerCase()}>: ${cls}`,
      );
    }
    // Also catch inline style border-radius / box-shadow / filter overrides.
    const style = el.getAttribute("style") ?? "";
    if (/border-radius\s*:/.test(style) && !/border-radius\s*:\s*0/.test(style)) {
      throw new Error(`Inline non-zero border-radius on <${el.tagName.toLowerCase()}>: ${style}`);
    }
    if (/box-shadow\s*:/.test(style) || /filter\s*:\s*blur/.test(style) || /backdrop-filter/.test(style)) {
      throw new Error(`Inline shadow/blur/backdrop on <${el.tagName.toLowerCase()}>: ${style}`);
    }
  }
}

describe("/DESIGN.md hard rules — class-level smoke", () => {
  it.each([
    ["Glyph", <Glyph key="g" name="chevron" />],
    ["Pill EXPOSED", <Pill key="p1" kind="EXPOSED" />],
    ["Pill TOR", <Pill key="p2" kind="TOR" />],
    ["Pill CVE critical", <Pill key="p3" kind="CVE" severity="critical" />],
    ["Pill CVE medium", <Pill key="p4" kind="CVE" severity="medium" />],
    ["Pill OK", <Pill key="p5" kind="OK" />],
    ["Button secondary", <Button key="b1">cancel</Button>],
    ["Button l402", <Button key="b2" variant="l402">unlock</Button>],
    ["Card", <Card key="c1"><CardLabel>OPEN PORTS</CardLabel><CardRow>row</CardRow></Card>],
    ["Input", <Input key="i1" placeholder="x" />],
    ["PageShell", <PageShell key="ps1">page</PageShell>],
    [
      "ResponsiveTableShell",
      <ResponsiveTableShell key="rts1" minWidthClassName="min-w-[720px]" label="Demo table">
        <div>rows</div>
      </ResponsiveTableShell>,
    ],
    [
      "ResponsiveRecordList",
      <ResponsiveRecordList
        key="rrl1"
        items={[{ id: "1", name: "row" }]}
        getKey={(i) => i.id}
        label="Demo list"
        columnCount={1}
        loadingMessage="loading"
        errorMessage="error"
        emptyMessage="empty"
        desktopHeader={
          <tr>
            <TableHeaderCell label="NAME" />
          </tr>
        }
        renderDesktopRow={(i) => (
          <TableRow>
            <TableCell>{i.name}</TableCell>
          </TableRow>
        )}
        renderMobileCard={(i) => (
          <RecordCard header={<span>{i.name}</span>} fields={[{ label: "ID", value: i.id }]} />
        )}
      />,
    ],
    ["StatTile", <StatTile key="s1" label="EXPOSED" value={42} delta={{ value: "+3", direction: "rising-bad" }} />],
    [
      "DataTable with TableRow selected",
      <DataTable key="r1" caption="Selected row demo">
        <TableHead>
          <tr>
            <TableHeaderCell label="COL" sortable active sortDir="asc" onSort={() => {}} />
          </tr>
        </TableHead>
        <TableBody>
          <TableRow selected>
            <TableCell>row</TableCell>
          </TableRow>
        </TableBody>
      </DataTable>,
    ],
    [
      "TableRow interactive with trigger",
      <table key="r1b">
        <tbody>
          <TableRow onActivate={() => {}}>
            <TableCell>
              <TableRowTrigger onClick={() => {}}>row</TableRowTrigger>
            </TableCell>
          </TableRow>
        </tbody>
      </table>,
    ],
    [
      "TableExpandedRow alert",
      <table key="r2">
        <tbody>
          <TableExpandedRow state="alert" colSpan={2}>
            findings
          </TableExpandedRow>
        </tbody>
      </table>,
    ],
    ["QueryBar", <QueryBar key="q1" query="exposed=true risk=critical" matchCount={7} />],
    [
      "Tabs",
      <Tabs key="t1" defaultValue="a">
        <TabsList>
          <TabsTrigger value="a">A</TabsTrigger>
          <TabsTrigger value="b">B</TabsTrigger>
        </TabsList>
        <TabsContent value="a">a</TabsContent>
      </Tabs>,
    ],
  ])("%s renders without forbidden classes or inline shadows", (_name, element) => {
    const { container } = render(element);
    assertNoForbiddenClasses(container);
  });
});

describe("/DESIGN.md hard rules — light theme smoke", () => {
  it("a representative card renders no forbidden classes under data-theme=\"light\"", () => {
    const prev = document.documentElement.getAttribute("data-theme");
    document.documentElement.setAttribute("data-theme", "light");
    try {
      const { container } = render(
        <Card>
          <CardLabel>OPEN PORTS</CardLabel>
          <CardRow>row</CardRow>
        </Card>,
      );
      assertNoForbiddenClasses(container);
    } finally {
      if (prev === null) {
        document.documentElement.removeAttribute("data-theme");
      } else {
        document.documentElement.setAttribute("data-theme", prev);
      }
    }
  });
});

describe("Pill discriminated union", () => {
  it("EXPOSED maps to alert tone", () => {
    const { container } = render(<Pill kind="EXPOSED" />);
    const cls = container.firstElementChild?.className ?? "";
    expect(cls).toMatch(/text-alert/);
    expect(cls).toMatch(/bg-alert-bg/);
    expect(container.textContent).toBe("EXPOSED");
  });

  it("TOR maps to warn tone", () => {
    const { container } = render(<Pill kind="TOR" />);
    expect(container.firstElementChild?.className).toMatch(/text-warn/);
  });

  it("CVE critical maps to alert; CVE medium maps to warn", () => {
    const { container: critical } = render(<Pill kind="CVE" severity="critical" />);
    const { container: medium } = render(<Pill kind="CVE" severity="medium" />);
    expect(critical.firstElementChild?.className).toMatch(/text-alert/);
    expect(medium.firstElementChild?.className).toMatch(/text-warn/);
  });

  it("OK maps to ok tone", () => {
    const { container } = render(<Pill kind="OK" />);
    expect(container.firstElementChild?.className).toMatch(/text-ok/);
  });

  it("renders the controlled vocabulary word as text", () => {
    for (const kind of ["EXPOSED", "STALE", "TOR", "OK"] as const) {
      const { container } = render(<Pill kind={kind} />);
      expect(container.textContent).toBe(kind);
    }
    const { container: cve } = render(<Pill kind="CVE" severity="low" />);
    expect(cve.textContent).toBe("CVE");
  });
});

describe("Button variants", () => {
  it("secondary is the default", () => {
    const { getByRole } = render(<Button>x</Button>);
    expect(getByRole("button").getAttribute("data-variant")).toBe("secondary");
  });

  it("l402 prefixes the bolt glyph", () => {
    const { getByRole } = render(<Button variant="l402">unlock</Button>);
    const btn = getByRole("button");
    expect(btn.getAttribute("data-variant")).toBe("l402");
    // ⚡ glyph appears as a child span.
    expect(btn.textContent).toContain(GLYPHS.bolt);
  });

  it("l402 carries primary tokens (the only loud CTA)", () => {
    const { getByRole } = render(<Button variant="l402">x</Button>);
    const cls = getByRole("button").className;
    expect(cls).toMatch(/text-primary/);
    expect(cls).toMatch(/border-primary/);
    expect(cls).toMatch(/bg-l402-bg/);
  });

  it("secondary does NOT carry primary tokens", () => {
    const { getByRole } = render(<Button>x</Button>);
    const cls = getByRole("button").className;
    expect(cls).not.toMatch(/-primary/);
  });
});

describe("Glyph allow-list", () => {
  it("renders the unicode for each name", () => {
    const names: Array<keyof typeof GLYPHS> = [
      "chevron", "caret", "dot", "bolt", "search", "cross", "warn", "sep", "cmd",
    ];
    for (const n of names) {
      const { container } = render(<Glyph name={n} />);
      expect(container.textContent).toBe(GLYPHS[n]);
    }
  });

  it("renders role='img' with aria-label and no aria-hidden when aria-label is provided", () => {
    render(<Glyph name="warn" aria-label="Warning" />);
    const icon = screen.getByRole("img", { name: "Warning" });
    expect(icon.getAttribute("aria-hidden")).toBeNull();
    expect(icon.textContent).toBe(GLYPHS.warn);
  });

  it("renders aria-hidden='true' with no role when aria-label is omitted", () => {
    const { container } = render(<Glyph name="warn" />);
    const span = container.firstElementChild!;
    expect(span.getAttribute("aria-hidden")).toBe("true");
    expect(span.getAttribute("role")).toBeNull();
    expect(span.getAttribute("aria-label")).toBeNull();
  });
});

describe("Pagination", () => {
  it("exposes an accessible name on the rows-per-page select and formats known totals", () => {
    const onPageSizeChange = vi.fn();
    render(
      <Pagination
        page={1}
        pageSize={25}
        total={80}
        noun="results"
        onPrev={vi.fn()}
        onNext={vi.fn()}
        onPageSizeChange={onPageSizeChange}
      />,
    );
    const select = screen.getByLabelText("Rows per page") as HTMLSelectElement;
    expect(select.getAttribute("data-testid")).toBe("pagination-page-size");
    expect(screen.getByTestId("pagination-status").textContent).toBe("Page 1 of 4 · 80 results");
    expect((screen.getByTestId("pagination-prev") as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId("pagination-next") as HTMLButtonElement).disabled).toBe(false);
    fireEvent.change(select, { target: { value: "50" } });
    expect(onPageSizeChange).toHaveBeenCalledWith(50);
  });

  it("renders 'Page X' when total is null and disables next when itemsOnPage < pageSize", () => {
    const { rerender } = render(
      <Pagination
        page={2}
        pageSize={25}
        total={null}
        itemsOnPage={25}
        onPrev={vi.fn()}
        onNext={vi.fn()}
        onPageSizeChange={vi.fn()}
      />,
    );
    expect(screen.getByTestId("pagination-status").textContent).toBe("Page 2");
    expect((screen.getByTestId("pagination-next") as HTMLButtonElement).disabled).toBe(false);

    rerender(
      <Pagination
        page={2}
        pageSize={25}
        total={null}
        itemsOnPage={10}
        onPrev={vi.fn()}
        onNext={vi.fn()}
        onPageSizeChange={vi.fn()}
      />,
    );
    expect((screen.getByTestId("pagination-next") as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("CommandPalette ARIA combobox", () => {
  const GROUPS: CommandGroup[] = [
    {
      label: "STATS",
      items: [{ id: "stats.refresh", label: "stats: refresh", onRun: vi.fn() }],
    },
    {
      label: "NODES",
      items: [
        { id: "node.list", label: "node: list", onRun: vi.fn() },
        {
          id: "node.filter.country",
          label: "node: filter country <code>",
          requiresArg: true,
          argPlaceholder: "country code…",
          onRun: vi.fn(),
          onRunArg: vi.fn(),
        },
      ],
    },
  ];

  it("exposes WAI-ARIA 1.2 combobox, listbox, group, and option semantics with active descendant tracking", () => {
    render(
      <CommandPalette
        open
        onOpenChange={vi.fn()}
        groups={GROUPS}
        installShortcut={false}
      />,
    );
    const combobox = screen.getByRole("combobox", { name: "Search commands" });
    const listbox = screen.getByRole("listbox", { name: "Commands" });
    expect(combobox.getAttribute("aria-expanded")).toBe("true");
    expect(combobox.getAttribute("aria-autocomplete")).toBe("list");
    expect(combobox.getAttribute("aria-controls")).toBe(listbox.id);

    const groups = screen.getAllByRole("group");
    expect(groups).toHaveLength(2);
    expect(groups[0].getAttribute("aria-labelledby")).toBeTruthy();

    const options = screen.getAllByRole("option");
    expect(options).toHaveLength(3);
    expect(combobox.getAttribute("aria-activedescendant")).toBe(options[0].id);
    expect(options[0].getAttribute("aria-selected")).toBe("true");
    expect(options[1].getAttribute("aria-selected")).toBe("false");

    fireEvent.keyDown(combobox, { key: "ArrowDown" });
    expect(combobox.getAttribute("aria-activedescendant")).toBe(options[1].id);
    expect(options[0].getAttribute("aria-selected")).toBe("false");
    expect(options[1].getAttribute("aria-selected")).toBe("true");

    fireEvent.keyDown(combobox, { key: "ArrowUp" });
    expect(combobox.getAttribute("aria-activedescendant")).toBe(options[0].id);

    // Clearing matches removes aria-activedescendant so no dangling reference remains.
    fireEvent.change(combobox, { target: { value: "zzzz-no-match" } });
    expect(combobox.getAttribute("aria-activedescendant")).toBeNull();
  });

  it("labels the argument input with the active command name", () => {
    render(
      <CommandPalette
        open
        onOpenChange={vi.fn()}
        groups={GROUPS}
        installShortcut={false}
      />,
    );
    fireEvent.click(screen.getByRole("option", { name: "node: filter country <code>" }));
    const argInput = screen.getByRole("textbox", { name: "node: filter country <code>" });
    expect(argInput).toBeTruthy();
    expect(argInput.getAttribute("aria-labelledby")).toBeTruthy();
  });
});

describe("QueryBar grammar", () => {
  it("parseQuery extracts ordered key/value pairs", () => {
    expect(parseQuery("risk=critical country=DE")).toEqual([
      { key: "risk", value: "critical" },
      { key: "country", value: "DE" },
    ]);
  });

  it("parseQuery drops tokens without `=`", () => {
    expect(parseQuery("risk=critical bareword country=DE")).toEqual([
      { key: "risk", value: "critical" },
      { key: "country", value: "DE" },
    ]);
  });

  it("parseQuery preserves spaces inside double-quoted values", () => {
    expect(parseQuery('country="United States" risk=high')).toEqual([
      { key: "country", value: "United States" },
      { key: "risk", value: "high" },
    ]);
  });

  it("parseQuery handles a `=` inside a bareword value as part of the value", () => {
    expect(parseQuery("foo=bar=baz")).toEqual([{ key: "foo", value: "bar=baz" }]);
  });

  it("alert-coded value renders text-alert", () => {
    const { container } = render(<QueryBar query="exposed=true" />);
    const alertSpan = Array.from(container.querySelectorAll("span")).find(
      (s) => s.textContent === "true",
    );
    expect(alertSpan?.className).toMatch(/text-alert/);
  });

  it("ok-coded value renders text-ok", () => {
    const { container } = render(<QueryBar query="tor=false" />);
    const okSpan = Array.from(container.querySelectorAll("span")).find(
      (s) => s.textContent === "false",
    );
    expect(okSpan?.className).toMatch(/text-ok/);
  });
});

describe("StatTile delta direction", () => {
  it("rising-bad delta uses text-alert", () => {
    const { container } = render(
      <StatTile label="EXPOSED" value={42} delta={{ value: "+3", direction: "rising-bad" }} />,
    );
    const delta = Array.from(container.querySelectorAll("span")).find(
      (s) => s.textContent === "+3",
    );
    expect(delta?.className).toMatch(/text-alert/);
  });

  it("rising-good delta uses text-ok", () => {
    const { container } = render(
      <StatTile label="OK" value={100} delta={{ value: "+5", direction: "rising-good" }} />,
    );
    const delta = Array.from(container.querySelectorAll("span")).find(
      (s) => s.textContent === "+5",
    );
    expect(delta?.className).toMatch(/text-ok/);
  });
});

describe("TableRow selection state", () => {
  it("selected row carries the 2px primary left border on <tr>", () => {
    const { container } = render(
      <table>
        <tbody>
          <TableRow selected>
            <TableCell>row</TableCell>
          </TableRow>
        </tbody>
      </table>,
    );
    const row = container.querySelector("tr")!;
    expect(row.className).toMatch(/border-l-primary/);
    expect(row.className).toMatch(/border-l-2/);
    expect(row.className).toMatch(/bg-accent-bg/);
  });

  it("non-selected row does not carry primary", () => {
    const { container } = render(
      <table>
        <tbody>
          <TableRow>
            <TableCell>row</TableCell>
          </TableRow>
        </tbody>
      </table>,
    );
    expect(container.querySelector("tr")?.className).not.toMatch(/-primary/);
  });

  it("non-interactive TableRow has no button role or focus stop", () => {
    const { container } = render(
      <table>
        <tbody>
          <TableRow>
            <TableCell>static row</TableCell>
          </TableRow>
        </tbody>
      </table>,
    );
    const row = container.querySelector("tr") as HTMLElement;
    expect(row.getAttribute("role")).toBeNull();
    expect(row.getAttribute("tabindex")).toBeNull();
    expect(row.querySelector("button")).toBeNull();
  });

  it("interactive TableRow delegates non-interactive clicks and ignores nested button/link clicks", () => {
    const onActivate = vi.fn();
    const { getByTestId, getByRole } = render(
      <table>
        <tbody>
          <TableRow onActivate={onActivate} data-testid="interactive-row">
            <TableCell>
              <TableRowTrigger onClick={onActivate}>Open</TableRowTrigger>
            </TableCell>
            <TableCell>
              <a href="https://example.com">External</a>
            </TableCell>
            <TableCell data-testid="plain-cell">Plain</TableCell>
          </TableRow>
        </tbody>
      </table>,
    );

    // Clicking a plain cell delegates to onActivate once.
    fireEvent.click(getByTestId("plain-cell"));
    expect(onActivate).toHaveBeenCalledTimes(1);

    // Clicking the trigger button fires its own onClick once without row double-firing.
    const trigger = getByRole("button", { name: "Open" });
    expect(trigger.getAttribute("type")).toBe("button");
    expect(trigger.className).toContain("focus-visible:outline");
    fireEvent.click(trigger);
    expect(onActivate).toHaveBeenCalledTimes(2);

    // Clicking a sibling link does NOT trigger row activation.
    fireEvent.click(getByRole("link", { name: "External" }));
    expect(onActivate).toHaveBeenCalledTimes(2);
    expect(getByTestId("interactive-row").className).toContain("cursor-pointer");
  });

  it("TableExpandedRow renders <tr><td colSpan={...}> with state border", () => {
    const { container } = render(
      <table>
        <tbody>
          <TableExpandedRow state="alert" colSpan={6} id="panel-1">
            findings
          </TableExpandedRow>
        </tbody>
      </table>,
    );
    const row = container.querySelector("tr")!;
    const cell = row.querySelector("td")!;
    expect(row.getAttribute("data-state")).toBe("alert");
    expect(row.className).toMatch(/border-l-alert/);
    expect(row.className).toMatch(/border-l-2/);
    expect(cell.getAttribute("colspan")).toBe("6");
    expect(cell.textContent).toBe("findings");
  });
});

describe("DataTable semantic primitives", () => {
  it("renders native table, sr-only caption, colgroup, th[scope=col] with aria-sort only on sortable headers, and status row", () => {
    const onSort = vi.fn();
    render(
      <DataTable caption="Sample data table" colWidths={["w-[180px]", undefined]}>
        <TableHead>
          <tr>
            <TableHeaderCell
              label="HOST"
              sortable
              active
              sortDir="asc"
              onSort={onSort}
              sortTestId="sort-host"
            />
            <TableHeaderCell label="FLAGS" />
          </tr>
        </TableHead>
        <TableBody>
          <TableStatusRow colSpan={2}>· empty</TableStatusRow>
        </TableBody>
      </DataTable>,
    );

    const table = screen.getByRole("table", { name: "Sample data table" });
    expect(table.querySelector("caption")?.className).toContain("sr-only");
    expect(table.querySelectorAll("colgroup col")).toHaveLength(2);

    const headers = screen.getAllByRole("columnheader");
    expect(headers).toHaveLength(2);
    expect(headers[0].tagName).toBe("TH");
    expect(headers[0].getAttribute("scope")).toBe("col");
    expect(headers[0].getAttribute("aria-sort")).toBe("ascending");
    expect(headers[1].tagName).toBe("TH");
    expect(headers[1].getAttribute("scope")).toBe("col");
    expect(headers[1].getAttribute("aria-sort")).toBeNull();

    fireEvent.click(screen.getByTestId("sort-host"));
    expect(onSort).toHaveBeenCalledTimes(1);

    const statusCell = table.querySelector("tbody td")!;
    expect(statusCell.getAttribute("colspan")).toBe("2");
    expect(statusCell.textContent).toBe("· empty");
  });
});

describe("Drawer sliver accessibility", () => {
  it("renders full-width native buttons inside li with aria-current and focus-visible classes", () => {
    const onFirst = vi.fn();
    const onSecond = vi.fn();
    const { getByRole } = render(
      <Drawer
        open
        onOpenChange={() => {}}
        sliverItems={[
          { id: "1", label: "1.2.3.4:8333", active: true, onActivate: onFirst },
          { id: "2", label: "5.6.7.8:8333", active: false, onActivate: onSecond },
        ]}
      >
        <DrawerTitle>Title</DrawerTitle>
        <DrawerDescription>Description</DrawerDescription>
      </Drawer>,
    );

    const activeBtn = getByRole("button", { name: "1.2.3.4:8333" });
    const inactiveBtn = getByRole("button", { name: "5.6.7.8:8333" });
    expect(activeBtn.tagName).toBe("BUTTON");
    expect(activeBtn.getAttribute("type")).toBe("button");
    expect(activeBtn.closest("li")).toBeTruthy();
    expect(activeBtn.getAttribute("aria-current")).toBe("true");
    expect(inactiveBtn.getAttribute("aria-current")).toBeNull();
    expect(activeBtn.className).toContain("focus-visible:outline");
    expect(inactiveBtn.className).toContain("focus-visible:outline");

    fireEvent.click(inactiveBtn);
    expect(onSecond).toHaveBeenCalledTimes(1);
    expect(onFirst).not.toHaveBeenCalled();
  });
});
