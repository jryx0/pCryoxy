import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// 2026-12-14 G 正式任务矩阵。每行首项为卡号，其余为直接前置（省略 PC-）。
// 身份和边在设计变更时一起修订。状态随集成推进，从生效表计算。
function matrix(lines) {
  return new Map(lines.trim().split("\n").map(line => {
    const [id, ...dependencies] = line.trim().split(/\s+/).map(key => "PC-" + key);
    return [id, dependencies];
  }));
}

const main = matrix(`
00
01 00
02 01
17 00 02
03 02 17
04 02 17
04b 04
04c 04b
06 01 02 03
07 02 06 04b 04c
00b 00 02 03 06 07 17
15a 02 00b
08a 02 07 00b
09 06 08a
14a 03 09 15a
14c 07 14a
15a-v2 15a 14c
00c 02 04c 00b
18a 00c 14c 17
18b 04c 18a
10 18b 14a-ready
19a 18b 19a-R2
19b 19a
20 00c 18b 02-fix1
21a 02 03 18a
21b 21a 10 19a 20 09-fix2 14a-perf1
12a 07 14a
12b 12a 10 19a
13a 07 14a
13b 13a 10 19a 12b
15b 15a-v2 20 21b 12b 13b 15b-events 15b-perf1
05 04c 00b
11 03 05 09 15a 09-fix2
12c 11 12a 13a
16a 15b 18b-lock
16b 16a 19b 12c 18b-fix1
P1-01 16a
P1-02 16a
P1-03 16a
P1-04a 16a
P1-04b 16b
`);

const repairs = matrix(`
00c-audit 00c
00b-mac1 00b 03
15b-perf1 14a
02-fix1 02
18b-fix1 18b
09-fix1 09
09-fix2 09-fix1
18b-lock 09-fix2
14a-ready 14a
08a-linux1 08a
19a-R2 18b 08a-linux1 14a-ready
14a-perf1 14a-ready 15b-perf1
15a-perf1 15a
15b-events 15a-perf1 02-fix1 09-fix2 15b-perf1
21a-perf1 21a 15b-perf1
00c-refactor1 19a-R2 18b-lock 14a-perf1 21b 12b 13b 15b-events
00c-refactor2 00c-refactor1
`);

const states = ["done", "doing", "todo", "blocked"];

// 按表头区分主卡、整改卡与封存的“子卡”表。只剥离整格代码和加粗标记。
function rows(text, header, width) {
  const result = [];
  let active = false;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line.startsWith("|")) continue;
    const cells = line.slice(1, -1).split("|").map(cell =>
      cell.trim().replace(/^`([^`]+)`$/, "$1").replace(/^\*\*(.+)\*\*$/, "$1"));
    if (cells[0] === header) {
      active = true;
      continue;
    }
    if (cells[0] === "子卡" && header === "卡号") active = false;
    if (!active || cells.every(cell => /^:?-{3,}:?$/.test(cell))) continue;
    assert(line.endsWith("|") && cells.length === width, `${header} 表格式错误，首列为 ${cells[0]}`);
    result.push(cells);
  }
  return result;
}

function references(cell, label) {
  const ids = cell === "—" ? [] : cell.split(",").map(value => value.trim());
  assert.equal(new Set(ids).size, ids.length, label + " 引用重复");
  return ids;
}

function addCards(cards, input, expected, label) {
  for (const [id, , deps, state] of input) {
    assert(!cards.has(id), "卡号重复 " + id);
    assert(expected.has(id), label + "身份错误 " + id);
    assert(states.includes(state), id + " 状态无效 " + state);
    cards.set(id, { dependencies: references(deps, id), state });
  }
  for (const id of expected.keys()) assert(cards.has(id), "缺少" + label + " " + id);
}

function checkGraph(cards) {
  const visited = new Set(), path = new Set();
  function visit(id) {
    if (visited.has(id)) return;
    assert(cards.has(id), "悬空依赖 " + [...path, id].join(" → "));
    assert(!path.has(id), "依赖环 " + [...path, id].join(" → "));
    path.add(id);
    cards.get(id).dependencies.forEach(visit);
    path.delete(id);
    visited.add(id);
  }
  for (const id of cards.keys()) visit(id);

  // 无环仍可能漏掉前置，或将其换成另一张存在的卡。
  for (const [id, expected] of [...main, ...repairs]) {
    const { dependencies } = cards.get(id);
    assert.deepEqual(new Set(dependencies), new Set(expected),
      id + " 直接依赖应为 " + (expected.join(", ") || "—"));
  }
}

// 只看历史核查之前的有效字段，历史提案中的旧版本、族号及 REQ-37 不生效。
function checkRequirements(text, cards) {
  const active = text.split(/^## 3\. 历史/m)[0];
  const versions = active.split("\n").filter(line => line.startsWith("- 当前有效版本"));
  assert.equal(versions.length, 1, "须有唯一的当前有效版本");
  assert.match(versions[0], /^- 当前有效版本 \*\*需求基线 v1\.3\*\*（2026-11-23-pCryoxy-需求确认基线-v1\.3-zhn-tbxg2iah-win\.md）/,
    "当前需求基线必须为 v1.3，且与原件一致");

  const seen = new Set();
  for (const [id, title, priority, cell, , note] of rows(active, "REQ", 6)) {
    const label = "REQ-" + id;
    assert(/^(0[1-9]|[12]\d|3[0-6])$/.test(id), "需求编号无效 " + label);
    assert(!seen.has(id), "需求重复 " + label);
    seen.add(id);
    if (id === "25") {
      assert(title === "已并入 REQ-03" && priority === "—" && cell === "—",
        "REQ-25 仅保留并入 REQ-03 的占位");
      continue;
    }
    if (id === "03") assert(note.includes("含原 REQ-25"), "REQ-03 须承接 REQ-25");
    assert(title && !title.includes("已并入") && cell !== "—", label + " 缺少独立需求或承接卡");
    for (const ref of references(cell, label)) {
      assert(cards.has(ref), label + " 无效承接卡 " + ref);
    }
  }
  for (let n = 1; n <= 36; n++) {
    const id = String(n).padStart(2, "0");
    assert(seen.has(id), "缺少 REQ-" + id);
  }
  for (const [ref] of active.matchAll(/\bPC-[\w-]+/g)) {
    assert(cards.has(ref), "需求正文无效卡号 " + ref);
  }
}

function summary(cards, ids) {
  return `${ids.length} 张 ` + states.map(state =>
    state + " " + ids.filter(id => cards.get(id).state === state).length).join(" / ");
}

function checkSummary(text, label, expected) {
  const prefix = label + "汇总由 `node tools/check-cards.mjs` 校验。";
  const lines = text.split("\n").filter(line => line.startsWith(prefix));
  assert.deepEqual(lines, [prefix + expected], label + "汇总应为 " + expected);
}

function check({ requirements, table, audit }) {
  const cards = new Map();
  const current = table.split(/^## 5\. /m)[0];
  const currentAudit = audit.split(/^## 历史/m)[0];
  assert(/^- 权威同步：.+需求基准为已生效《需求确认基线 v1\.3》/m.test(current), "任务表需求基准应为 v1.3");
  assert.equal(main.size, 41, "主卡矩阵应有 41 张");
  assert.equal(repairs.size, 17, "整改矩阵应有 17 张");
  addCards(cards, rows(current, "卡号", 5), main, "主卡");
  addCards(cards, rows(currentAudit, "编号", 6), repairs, "整改卡");
  checkGraph(cards);
  checkRequirements(requirements, cards);

  const mainCounts = [false, true].map(p1 => {
    const ids = [...main.keys()].filter(id => id.startsWith("PC-P1-") === p1);
    return "P" + Number(p1) + " " + summary(cards, ids);
  }).join("，");
  const repairCounts = "共 " + summary(cards, [...repairs.keys()]);
  checkSummary(current, "- 主卡", mainCounts);
  checkSummary(currentAudit, "整改", repairCounts);
  return [mainCounts, "整改" + repairCounts, `需求 v1.3，36 个编号，25 并入 03，${cards.size} 个节点无环`];
}

function selfTest(docs) {
  // 每个反例从同一份通过校验的输入开始，必须触发预期诊断。
  const cases = [
    ["requirements", "需求基线 v1.3**", "需求基线 v1.0**", /当前需求基线/],
    ["requirements", "| PC-21b |", "| PC-999 |", /无效承接卡 PC-999/],
    ["table", "PC-P1-04b", "PC-P1-99", /主卡身份错误 PC-P1-99/],
    ["table", "需求确认基线 v1.3", "需求确认基线 v1.0", /任务表需求基准/],
    ["requirements", /^\| 07 \|.*$/m, "", /缺少 REQ-07/],
    ["requirements", "| 36 |", "| 35 |", /需求重复 REQ-35/],
    ["requirements", "已并入 REQ-03", "已并入 REQ-04", /REQ-25 仅保留/],
    ["requirements", "含原 REQ-25", "含原 REQ-26", /REQ-03 须承接/],
    ["requirements", "| — | — |", "| — | PC-03 |", /REQ-25 仅保留/],
    ["requirements", "| PC-21b |", "| PC-21 |", /无效承接卡 PC-21/],
    ["requirements", "PC-21b, PC-15b", "PC-21b, PC-999", /无效承接卡 PC-999/],
    ["requirements", "| PC-21b |", "| — |", /缺少独立需求或承接卡/],
    ["table", /^\| `PC-10` \|.*$/m, "", /缺少主卡 PC-10/],
    ["table", "`PC-P1-04b`", "`PC-P1-04a`", /卡号重复 PC-P1-04a/],
    ["audit", /^\| PC-15b-events \|.*$/m, "", /缺少整改卡 PC-15b-events/],
    ["audit", "| PC-00b-mac1 |", "| PC-00c-audit |", /卡号重复 PC-00c-audit/],
    ["audit", "| PC-00b-mac1 |", "| PC-00b-mac2 |", /整改卡身份错误/],
    ["audit", "| PC-00c |", "| PC-999 |", /悬空依赖/],
    ["audit", "| PC-00c |", "| PC-00c-audit |", /依赖环/],
    ["audit", "| PC-00c |", "| PC-00c, PC-00c |", /引用重复/],
    ["audit", "PC-18b, PC-08a-linux1, PC-14a-ready", "PC-19a", /依赖环/],
    ["audit", "PC-18b, PC-08a-linux1, PC-14a-ready", "PC-18b, PC-14a-ready", /直接依赖/],
    ["table", "PC-18b, PC-19a-R2", "PC-18b, PC-14a-ready", /直接依赖/],
    ["table", /P0 36 张 done \d+/, "P0 36 张 done 37", /主卡汇总/],
    ["audit", /共 17 张 done \d+/, "共 17 张 done 18", /整改汇总/],
    ["audit", /PC-00c \| \w+ \|/, "PC-00c | approved |", /状态无效/],
  ];
  for (const [file, pattern, replacement, error] of cases) {
    const changed = docs[file].replace(pattern, replacement);
    assert.notEqual(changed, docs[file], "未命中变异位置 " + pattern);
    assert.throws(() => check({ ...docs, [file]: changed }), error, "反例失败 " + pattern);
  }
  console.log("内存变异负测全部通过，" + cases.length + " 项");
}

const read = file => readFileSync(new URL("../docs/" + file, import.meta.url), "utf8");
const docs = {
  requirements: read("01-需求总表.md"),
  table: read("02-任务卡总表.md"),
  audit: read("audit.md"),
};
console.log(check(docs).join("\n"));
if (process.argv.includes("--self-test")) selfTest(docs);
