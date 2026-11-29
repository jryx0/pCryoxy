const paths = {
  nodes: "M4 5h16v5H4z M4 14h16v5H4z M7 7.5h2 M7 16.5h2",
  subscriptions: "M4 5a15 15 0 0 1 15 15 M4 11a9 9 0 0 1 9 9 M5 18a1 1 0 1 0 0 2 1 1 0 0 0 0-2",
  groups: "M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4 M6 16v-4h12v4",
  routing: "M5 20v-6c0-3 2-4 5-4h8 M14 6l4 4-4 4 M5 5v4",
  settings: "M9 4l1-2h4l1 2 2 1 2-.3 2 3.5-1.5 2v3l1.5 2-2 3.5-2-.3-2 1-1 2h-4l-1-2-2-1-2 .3-2-3.5 1.5-2v-3L3 8.2l2-3.5 2 .3z M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0",
  add: "M12 4v16 M4 12h16",
  probe: "M3 16a9 9 0 1 1 18 0 M12 15l5-6 M5 18h14",
  clean: "m14 4 6 6-10 10H6l-4-4z M9 9l7 7 M10 20h12",
} as const;

export function Icon(props: { name: keyof typeof paths }) {
  return <svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d={paths[props.name]} />
  </svg>;
}
