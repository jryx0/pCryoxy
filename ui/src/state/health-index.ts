// Scope positions to one batch. A list refresh may replace or reorder nodes.
export function applyHealthBatch<T extends { nodeId: string }>(
  nodes: readonly { id: string }[],
  items: readonly T[],
  apply: (index: number, item: T) => void,
): void {
  if (!items.length || !nodes.length) return;
  if (items.length === 1) {
    const index = nodes.findIndex(node => node.id === items[0].nodeId);
    if (index >= 0) apply(index, items[0]);
    return;
  }
  const positions = new Map<string, number>();
  for (let i = 0; i < nodes.length; i++) {
    const id = nodes[i].id;
    if (!positions.has(id)) positions.set(id, i);
  }
  for (const item of items) {
    const index = positions.get(item.nodeId);
    if (index !== undefined) apply(index, item);
  }
}
