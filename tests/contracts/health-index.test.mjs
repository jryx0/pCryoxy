import test from "node:test";
import assert from "node:assert/strict";
import { applyHealthBatch } from "../../ui/src/state/health-index.ts";

test("preserves first match, missing IDs and event order across refreshes", () => {
  const nodes = ["a", "b", "a"].map(id => ({ id }));
  for (const list of [nodes, nodes.slice(1), [], nodes.toReversed()]) {
    for (const ids of [[], ["a"], ["z"], ["a", "z", "b", "a"]]) {
      const items = ids.map((nodeId, seq) => ({ nodeId, seq }));
      const expected = items.map(i => [list.findIndex(n => n.id === i.nodeId), i.seq])
        .filter(([index]) => index >= 0);
      const actual = [];
      applyHealthBatch(list, items, (index, item) => actual.push([index, item.seq]));
      assert.deepEqual(actual, expected);
    }
  }
});

test("one node ID read per row for a full 10000-node batch", () => {
  let reads = 0;
  const nodes = Array.from({ length: 10000 }, (_, i) => ({
    get id() { reads++; return String(i); },
  }));
  const items = nodes.map((_, i) => ({ nodeId: String(i) })).reverse();
  let count = 0;
  applyHealthBatch(nodes, items, (index, item) => {
    assert.equal(String(index), item.nodeId);
    count++;
  });
  assert.equal(count, items.length);
  assert.equal(reads, nodes.length);
});
