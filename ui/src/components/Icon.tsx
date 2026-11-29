const paths = {
  nodes: "M4 5h16v5H4z M4 14h16v5H4z M7 7.5h2 M7 16.5h2",
  subscriptions: "M4 5a15 15 0 0 1 15 15 M4 11a9 9 0 0 1 9 9 M5 18a1 1 0 1 0 0 2 1 1 0 0 0 0-2",
  groups: "M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4 M6 16v-4h12v4",
  routing: "M5 20v-6c0-3 2-4 5-4h8 M14 6l4 4-4 4 M5 5v4",
  settings: "M9 4l1-2h4l1 2 2 1 2-.3 2 3.5-1.5 2v3l1.5 2-2 3.5-2-.3-2 1-1 2h-4l-1-2-2-1-2 .3-2-3.5 1.5-2v-3L3 8.2l2-3.5 2 .3z M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0",
  add: "M12 4v16 M4 12h16",
  probe: "M3 16a9 9 0 1 1 18 0 M12 15l5-6 M5 18h14",
  clean: "m14 4 6 6-10 10H6l-4-4z M9 9l7 7 M10 20h12",
  port: "M5 4h14v10H5z M8 14v4h8v-4 M10 18v2 M14 18v2 M8 8h1 M12 8h1 M16 8h1",
  theme: "M12 3a9 9 0 1 0 0 18h1a2 2 0 0 0 0-4h-1a2 2 0 0 1 0-4h3a5 5 0 0 0 0-10z M7 11h.01 M9 7h.01 M14 6h.01 M18 9h.01",
  power: "M12 2v10 M7 5a8 8 0 1 0 10 0",
  refresh: "M20 7v5h-5 M4 17v-5h5 M5 10a7 7 0 0 1 12-4l3 3 M19 14a7 7 0 0 1-12 4l-3-3",
  folder: "M3 6h7l2 2h9v11H3z",
  edit: "M4 20h4L19 9l-4-4L4 16z M13 7l4 4",
  copy: "M9 8h11v13H9z M5 16H4V3h11v2",
  delete: "M4 6h16 M9 6V3h6v3 M7 6l1 14h8l1-14 M10 10v6 M14 10v6",
  key: "M14 8a4 4 0 1 0-4 4L3 19v2h3l2-2v-2h2l2-2v-2",
  terminal: "M3 4h18v16H3z M6 8l3 3-3 3 M12 15h5",
} as const;

export function Icon(props: { name: keyof typeof paths }) {
  return <svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d={paths[props.name]} />
  </svg>;
}
