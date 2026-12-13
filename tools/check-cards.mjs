import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const cards = new Map();
const main = [];
const table = readFileSync(new URL("../docs/02-任务卡总表.md", import.meta.url), "utf8");
const audit = readFileSync(new URL("../docs/audit.md", import.meta.url), "utf8");
for (const source of [table, audit]) {
  let primary = false;
  for (const line of source.split("\n")) {
    if (/^\| (卡号|子卡|编号) /.test(line)) primary = line.startsWith("| 卡号 ");
    if (!/^\| `?PC-/.test(line)) continue;
    const [idCell, , deps, state] = line.split("|").slice(1).map(s => s.replace(/[`*]/g, "").trim());
    const id = idCell.split("（")[0];
    assert(!cards.has(id), "重复 " + id);
    const legacy = source === table && /^PC-15a-ux\d+$/.test(id);
    const status = legacy ? deps : state;
    assert(["doing", "blocked", "todo", "done"].includes(status), id);
    const dependencies = legacy || deps === "—" ? [] : deps.split(/,\s*/);
    cards.set(id, { dependencies, status });
    if (primary && idCell === id) main.push(id);
  }
}
const seen = new Set(), active = new Set();
function visit(id) {
  assert(cards.has(id), "缺少 " + id);
  assert(!active.has(id), "依赖环 " + id);
  if (seen.has(id)) return;
  active.add(id);
  cards.get(id).dependencies.forEach(visit);
  active.delete(id);
  seen.add(id);
}
for (const id of cards.keys()) visit(id);
assert.equal(main.length, 41);
const summary = [false, true].map(p1 => {
  const ids = main.filter(id => id.startsWith("PC-P1-") === p1);
  return "P" + Number(p1) + " " + ids.length + " 张 " +
    ["done", "doing", "todo", "blocked"].map(s => s + " " + ids.filter(id => cards.get(id).status === s).length).join(" / ");
}).join("，");
console.log(summary);
assert(table.includes(summary), "请按上行更新任务表汇总");
